#!/usr/bin/env python3
"""Resumable, batch-synced tar streamer for ipad_ramdiskd with auto USB reset.

Streams a PAX/ustar .tar file over direct USB-NCM IPv6 (--host) or iproxy in
entry-boundary batches (default 128 MiB / 2000 entries). After each batch it
waits for `OK UNTAR` + `SYNC` and checkpoints the exact file offset. If the
iPad's USB controller wedges (BrokenPipeError / TimeoutError), it automatically
runs `scripts/usbreset_12ac` (IOKit USBDeviceReEnumerate), waits for the link
to come back, remounts, and resumes from the last checkpoint with zero manual
replugging.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


def recv_line(sock: socket.socket) -> str:
    buf = bytearray()
    while not buf.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            break
        buf.extend(ch)
    return buf.decode("utf-8", errors="replace").rstrip("\r\n")


def run_until_exit(sock: socket.socket, cmd: str) -> tuple[int, str]:
    sock.sendall((cmd + "\n").encode("utf-8"))
    lines: list[str] = []
    while True:
        buf = bytearray()
        while not buf.endswith(b"\n"):
            ch = sock.recv(1)
            if not ch:
                break
            buf.extend(ch)
        if not buf:
            return 1, "\n".join(lines)
        line = buf.decode("utf-8", errors="replace").rstrip("\r\n")
        if line.startswith("EXIT "):
            return int(line.split()[1]), "\n".join(lines)
        if line.startswith("ERR "):
            return 1, line
        lines.append(line)


MAX_TAR_ENTRY_SIZE = (1 << 63) - 1
_VOLID_RE = re.compile(
    r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):([0-9]+)\.([0-9]{9})$"
)
_ZERO_UUID = "00000000-0000-0000-0000-000000000000"


def inspect_open_archive(f, tar_path: Path) -> tuple[int, str, bool]:
    """Inspect an already-opened tar fd: return (logical_end, signature, needs_decmpfs)."""
    tools_dir = str(Path(__file__).resolve().parent.parent / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from pack_decmpfs_tar import inspect_tar_archive

    st = os.fstat(f.fileno())
    f.seek(0)
    head = f.read(4096)
    digest = hashlib.sha256(head).hexdigest()[:16]
    sig = f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}:{digest}"
    try:
        needs_decmpfs, logical_end = inspect_tar_archive(f, label=str(tar_path))
    except (OSError, ValueError) as e:
        raise SystemExit(f"Invalid or unreadable tar archive {tar_path}: {e}")
    return logical_end, sig, needs_decmpfs


def lookup_volume_id(sock: socket.socket, mnt_dir: str) -> str | None:
    sock.sendall(f"VOLID {mnt_dir}\n".encode("utf-8"))
    resp = recv_line(sock)
    if not resp:
        raise ConnectionError("EOF while waiting for VOLID")
    if resp.startswith("OK VOLID "):
        vid = resp[len("OK VOLID "):].strip().lower()
        m = _VOLID_RE.match(vid)
        if m:
            u_str, sec_s, nsec_s = m.groups()
            if u_str != _ZERO_UUID and (int(sec_s) > 0 or int(nsec_s) > 0):
                return vid
    return None


def read_checkpoint(ckpt: Path, expected_sig: str) -> int:
    if not ckpt.exists():
        return 0
    parts = ckpt.read_text().strip().split()
    if len(parts) == 2 and parts[1] == expected_sig:
        try:
            off = int(parts[0])
            return off if off >= 0 else 0
        except ValueError:
            return 0
    print("  [checkpoint] archive or target volume changed since previous run; starting from byte 0.", flush=True)
    return 0


def connect_target(port: int, host: str | None = None, io_timeout: float = 45.0) -> tuple[socket.socket, subprocess.Popen | None, bool]:
    if host:
        last_err = None
        for _ in range(15):
            try:
                ai = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)[0]
                sock = socket.socket(ai[0], ai[1], ai[2])
                sock.settimeout(10.0)
                sock.connect(ai[4])
                sock.sendall(b"PING\n")
                pong = recv_line(sock)
                if pong.startswith("PONG"):
                    sock.settimeout(io_timeout)
                    return sock, None, ("decmpfs" in pong)
                sock.close()
                last_err = RuntimeError(f"bad PING reply: {pong!r}")
            except OSError as e:
                last_err = e
            time.sleep(1.0)
        raise ConnectionError(f"Could not connect to [{host}]:{port}: {last_err}")

    proc = subprocess.Popen(
        ["iproxy", str(port), "2222"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.8)
    last_err = None
    for _ in range(15):
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=10)
            sock.sendall(b"PING\n")
            pong = recv_line(sock)
            if pong.startswith("PONG"):
                sock.settimeout(io_timeout)
                return sock, proc, ("decmpfs" in pong)
            sock.close()
        except OSError as e:
            last_err = e
            time.sleep(0.5)
    proc.terminate()
    raise ConnectionError(f"Could not connect to ipad_ramdiskd on 127.0.0.1:{port}: {last_err or 'no answer'}")


def usb_soft_reset(reset_bin: Path) -> None:
    if reset_bin.is_file():
        print(f"  [auto-reset] running {reset_bin.name} ...", flush=True)
        subprocess.run([str(reset_bin)], check=False)
        time.sleep(2.5)
    else:
        time.sleep(2.0)


def parse_octal(b: bytes) -> int:
    i = 0
    n = len(b)
    while i < n and b[i] in (0, 32):
        i += 1
    if i < n and (b[i] & 0x80):
        v = b[i] & 0x7F
        i += 1
        while i < n:
            v = (v << 8) | b[i]
            i += 1
        return v
    v = 0
    while i < n and 48 <= b[i] <= 55:
        v = (v << 3) | (b[i] - 48)
        i += 1
    return v


MAX_META_SIZE = 4 * 1024 * 1024


def _verify_ustar_checksum(hdr: bytes) -> bool:
    if len(hdr) != 512:
        return False
    stored = parse_octal(hdr[148:156])
    unsigned_sum = sum(hdr[:148]) + 8 * 32 + sum(hdr[156:])
    if stored == unsigned_sum:
        return True
    signed_sum = sum(b if b < 128 else b - 256 for b in hdr[:148]) + 8 * 32 + sum(
        b if b < 128 else b - 256 for b in hdr[156:]
    )
    return stored == (signed_sum & 0xFFFFFFFF)


def _parse_strict_uint(raw: bytes) -> int | None:
    if not raw or not raw.isascii() or not raw.isdigit():
        return None
    return int(raw)


def parse_pax_size(ebuf: bytes) -> int | None:
    cur = 0
    end = len(ebuf)
    pax_size = None
    while cur < end:
        sp = ebuf.find(b" ", cur)
        if sp <= cur:
            raise SystemExit("Malformed PAX extended header (missing length delimiter)")
        rec_len = _parse_strict_uint(ebuf[cur:sp])
        if rec_len is None or rec_len < (sp - cur) + 4 or cur + rec_len > end:
            raise SystemExit("Malformed PAX extended header (invalid record length)")
        rec = ebuf[sp + 1 : cur + rec_len]
        if not rec.endswith(b"\n"):
            raise SystemExit("Malformed PAX extended header (missing newline terminator)")
        rec = rec[:-1]
        eq = rec.find(b"=")
        if eq <= 0:
            raise SystemExit("Malformed PAX extended header (missing key=value)")
        if rec[:eq] == b"size":
            val = _parse_strict_uint(rec[eq + 1 :])
            if val is None or val > MAX_TAR_ENTRY_SIZE:
                raise SystemExit(f"Malformed or out-of-range PAX size record: {rec[eq + 1 :]!r}")
            pax_size = val
        cur += rec_len
    return pax_size


def _peek_daemon_err(sock: socket.socket | None) -> str | None:
    if sock is None:
        return None
    try:
        prev_timeout = sock.gettimeout()
        sock.settimeout(0.1)
        try:
            data = sock.recv(512)
        finally:
            sock.settimeout(prev_timeout)
        if not data:
            return None
        for line in data.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line.startswith("ERR "):
                return line
    except OSError:
        return None
    return None


def send_paced(
    sock: socket.socket,
    data: bytes,
    chunk_sz: int,
    max_bps: float,
    state: dict,
) -> None:
    mv = memoryview(data)
    off = 0
    n = len(data)
    while off < n:
        end = min(off + chunk_sz, n)
        sock.sendall(mv[off:end])
        sent_now = end - off
        off = end
        state["batch_sent"] += sent_now
        state["total_sent"] += sent_now
        if max_bps > 0:
            target_t = state["batch_sent"] / max_bps
            sleep_s = target_t - (time.monotonic() - state["batch_t0"])
            if sleep_s > 0.002:
                time.sleep(sleep_s)
        if state["total_sent"] >= state["next_report"]:
            state["next_report"] += 64 * 1024 * 1024
            mb = state["total_sent"] / (1024 * 1024)
            total_mb = state["total_size"] / (1024 * 1024)
            elapsed = max(0.1, time.monotonic() - state["t0"])
            session_mb = (state["total_sent"] - state["start_off"]) / (1024 * 1024)
            rate = session_mb / elapsed
            pct = (100.0 * state["total_sent"] / state["total_size"]) if state["total_size"] > 0 else 0.0
            rem_s = int((total_mb - mb) / max(0.1, rate))
            eta = f"{rem_s // 60}m {rem_s % 60:02d}s" if rem_s >= 60 else f"{rem_s}s"
            print(
                f"    streamed {mb:.0f} / {total_mb:.0f} MiB "
                f"({pct:.1f}%, {rate:.1f} MiB/s, ~{eta} remaining)...",
                flush=True,
            )


def main() -> None:
    ap = argparse.ArgumentParser(description="Resumable batch-synced tar installer with auto USB reset")
    ap.add_argument("tar_file", type=Path)
    ap.add_argument("target_dev", help="e.g. /dev/disk1s9")
    ap.add_argument("--mnt", default="/mnt1")
    ap.add_argument("--host", default=None, help="Direct IPv6/IPv4 host (e.g. fe80::...%%anri1) to bypass usbmuxd")
    ap.add_argument("--port", type=int, default=2222)
    ap.add_argument("--mbps", type=float, default=float(os.environ.get("MACOSONIPAD_USB_MBPS", "0")))
    ap.add_argument("--chunk", type=int, default=int(os.environ.get("MACOSONIPAD_USB_CHUNK", "65536")))
    ap.add_argument("--batch-mb", type=int, default=int(os.environ.get("MACOSONIPAD_BATCH_MB", "128")))
    ap.add_argument("--batch-entries", type=int, default=int(os.environ.get("MACOSONIPAD_BATCH_ENTRIES", "2000")))
    ap.add_argument("--max-eps", type=float, default=float(os.environ.get("MACOSONIPAD_MAX_EPS", "0")))
    ap.add_argument("--max-retries", type=int, default=300)
    ap.add_argument("--reset", action="store_true", help="Ignore existing checkpoint and start from byte 0")
    args = ap.parse_args()

    tar_path: Path = args.tar_file
    total_size: int | None = None
    base_sig: str | None = None
    needs_decmpfs: bool | None = None
    dev_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.target_dev.strip("/"))
    ckpt = tar_path.parent / f".resume_{dev_tag}_{tar_path.name}.offset"
    reset_bin = Path(__file__).resolve().parent / "usbreset_12ac"

    if args.reset and ckpt.exists():
        ckpt.unlink()

    overall_t0 = time.monotonic()
    initial_off: int | None = None
    warned_no_volid = False

    max_bps = args.mbps * 1024 * 1024 if args.mbps > 0 else 0.0
    batch_limit = args.batch_mb * 1024 * 1024
    resets = 0
    batch_num = 0

    for attempt in range(args.max_retries + 1):
        sock = None
        proc = None
        try:
            with tar_path.open("rb") as f:
                cur_size, cur_sig, cur_needs = inspect_open_archive(f, tar_path)
                if base_sig is None:
                    total_size, base_sig, needs_decmpfs = cur_size, cur_sig, cur_needs
                elif (cur_size, cur_sig, cur_needs) != (total_size, base_sig, needs_decmpfs):
                    raise SystemExit(
                        f"Archive {tar_path} changed during installation; aborting to avoid corrupt resume."
                    )

                sock, proc, has_decmpfs = connect_target(args.port, args.host)
                if needs_decmpfs and not has_decmpfs:
                    raise SystemExit(
                        f"{tar_path.name} uses APFS decmpfs compression, but the booted ipad_ramdiskd does not support it.\n"
                        "Rebuild and boot the updated installer ramdisk (./start.sh rebuild && ./start.sh ramdisk), "
                        "or rebuild uncompressed with: MACOSONIPAD_APFS_COMPRESS=0 ./start.sh setup"
                    )
                run_until_exit(sock, f"UMOUNT {args.mnt}")
                rc, out = run_until_exit(sock, f"MOUNT {args.target_dev} {args.mnt}")
                if rc != 0:
                    raise ConnectionError(f"mount_apfs failed for {args.target_dev}: {out}")
                vol_id = lookup_volume_id(sock, args.mnt)
                if vol_id is None:
                    if needs_decmpfs:
                        try:
                            run_until_exit(sock, f"UMOUNT {args.mnt}")
                        except OSError:
                            pass
                        raise SystemExit(
                            f"Device did not return a valid volume UUID (VOLID) for {args.target_dev}; "
                            "refusing compressed resumable install without persistent volume identity."
                        )
                    if not warned_no_volid:
                        print(
                            f"  [warn] Device VOLID unavailable on {args.target_dev}; "
                            "ignoring on-disk checkpoints and starting from byte 0.",
                            flush=True,
                        )
                        warned_no_volid = True
                    try:
                        ckpt.unlink(missing_ok=True)
                    except OSError as e:
                        raise SystemExit(
                            f"Could not invalidate stale checkpoint {ckpt} before unverified replay: {e}"
                        )
                    expected_sig = None
                    start_off = 0
                else:
                    expected_sig = f"{base_sig}:{vol_id}"
                    start_off = read_checkpoint(ckpt, expected_sig)
                if initial_off is None:
                    initial_off = start_off
                if start_off >= total_size:
                    um_rc, um_out = run_until_exit(sock, f"UMOUNT {args.mnt}")
                    if um_rc != 0:
                        raise ConnectionError(f"Device UMOUNT failed for {args.mnt}: {um_out}")
                    if expected_sig is not None and ckpt.exists():
                        ckpt.unlink()
                    return
                if needs_decmpfs:
                    sock.sendall(f"PROBE_DECMPFS {args.mnt}\n".encode("utf-8"))
                    probe = recv_line(sock)
                    if not probe:
                        raise ConnectionError("EOF while waiting for PROBE_DECMPFS")
                    if probe != "OK DECMPFS":
                        try:
                            run_until_exit(sock, f"UMOUNT {args.mnt}")
                        except OSError:
                            pass
                        raise SystemExit(
                            f"RestoreRamDisk APFS decmpfs self-test failed on {args.target_dev}: {probe}\n"
                            "Rebuild uncompressed with: MACOSONIPAD_APFS_COMPRESS=0 ./start.sh setup"
                        )

                if attempt == 0:
                    print(
                        f"Streaming {tar_path.name} -> {args.target_dev} "
                        f"(from {start_off / (1024*1024):.1f} / {total_size / (1024*1024):.1f} MiB, "
                        f"batches: {args.batch_mb} MiB / {args.batch_entries} entries)...",
                        flush=True,
                    )
                else:
                    print(
                        f"  [resumed #{resets} @ {start_off / (1024*1024):.1f} / {total_size / (1024*1024):.1f} MiB]",
                        flush=True,
                    )

                next_rep = ((start_off // (64 * 1024 * 1024)) + 1) * (64 * 1024 * 1024)
                state = {
                    "t0": overall_t0,
                    "start_off": initial_off,
                    "total_sent": start_off,
                    "total_size": total_size,
                    "next_report": next_rep,
                    "batch_sent": 0,
                    "batch_t0": time.monotonic(),
                }

                f.seek(start_off)
                eof = False
                while not eof:
                    pos_before = f.tell()
                    hdr = f.read(512)
                    if len(hdr) == 0:
                        raise SystemExit(f"Truncated tar archive {tar_path}: missing end-of-archive zero blocks")
                    if len(hdr) < 512:
                        raise SystemExit(f"Truncated tar header ({len(hdr)} bytes) at offset {pos_before}")
                    if hdr == b"\x00" * 512:
                        hdr2 = f.read(512)
                        if len(hdr2) != 512 or hdr2 != b"\x00" * 512:
                            raise SystemExit(f"Truncated tar end-of-archive marker at offset {pos_before}")
                        break
                    f.seek(pos_before)

                    batch_num += 1
                    sock.sendall(f"UNTAR {args.mnt}\n".encode())
                    if recv_line(sock) != "READY":
                        raise ConnectionError(f"Device rejected UNTAR on batch {batch_num}")

                    state["batch_sent"] = 0
                    state["batch_t0"] = time.monotonic()
                    batch_bytes = 0
                    batch_entries = 0
                    pax_size: int | None = None
                    pending_meta = False

                    while True:
                        entry_pos = f.tell()
                        hdr = f.read(512)
                        if len(hdr) != 512:
                            raise SystemExit(f"Truncated tar header ({len(hdr)} bytes) at offset {entry_pos}")
                        if hdr == b"\x00" * 512:
                            if pending_meta:
                                raise SystemExit(f"Dangling PAX/GNU metadata before end-of-archive at offset {entry_pos}")
                            hdr2 = f.read(512)
                            if len(hdr2) != 512 or hdr2 != b"\x00" * 512:
                                raise SystemExit(f"Truncated tar end-of-archive marker at offset {entry_pos}")
                            eof = True
                            break

                        if not _verify_ustar_checksum(hdr):
                            raise SystemExit(f"Corrupt tar header checksum at offset {entry_pos}")
                        etype = chr(hdr[156])
                        size = (
                            pax_size
                            if (pax_size is not None and etype not in ("x", "L", "K", "g"))
                            else parse_octal(hdr[124:136])
                        )
                        if size > MAX_TAR_ENTRY_SIZE:
                            raise SystemExit(
                                f"Out-of-range tar entry size ({size}) at offset {entry_pos}"
                            )
                        if etype in ("x", "g", "L", "K") and size > MAX_META_SIZE:
                            raise SystemExit(
                                f"Oversized tar metadata header ({size} bytes > {MAX_META_SIZE}) at offset {entry_pos}"
                            )
                        pad = (512 - (size % 512)) % 512
                        payload_total = size + pad

                        send_paced(sock, hdr, args.chunk, max_bps, state)
                        batch_bytes += 512

                        if etype in ("x", "L", "K", "g"):
                            ebuf = f.read(payload_total)
                            if len(ebuf) != payload_total:
                                raise SystemExit("Unexpected EOF inside PAX/GNU header")
                            if etype == "x":
                                ps = parse_pax_size(ebuf[:size])
                                if ps is not None:
                                    pax_size = ps
                            send_paced(sock, ebuf, args.chunk, max_bps, state)
                            batch_bytes += payload_total
                            pending_meta = True
                            continue

                        rem = payload_total
                        while rem > 0:
                            blk = f.read(min(args.chunk, rem))
                            if not blk:
                                raise SystemExit("Unexpected EOF inside tar entry payload")
                            send_paced(sock, blk, args.chunk, max_bps, state)
                            rem -= len(blk)
                            batch_bytes += len(blk)

                        pax_size = None
                        pending_meta = False
                        batch_entries += 1

                        if args.max_eps > 0:
                            target_e = batch_entries / args.max_eps
                            sleep_e = target_e - (time.monotonic() - state["batch_t0"])
                            if sleep_e > 0.002:
                                time.sleep(sleep_e)

                        if (
                            batch_bytes >= batch_limit
                            or (args.batch_entries > 0 and batch_entries >= args.batch_entries)
                        ) and not pending_meta:
                            break

                    sock.sendall(b"\x00" * 1024)
                    resp = recv_line(sock)
                    if not resp:
                        raise ConnectionError(f"EOF waiting for UNTAR reply on batch {batch_num}")
                    if resp.startswith("ERR "):
                        raise SystemExit(f"Device UNTAR failed on batch {batch_num}: {resp}")
                    if not resp.startswith("OK"):
                        raise ConnectionError(f"Unexpected UNTAR reply on batch {batch_num}: {resp}")
                    sync_rc, sync_out = run_until_exit(sock, "SYNC")
                    if sync_rc != 0:
                        raise ConnectionError(f"Device SYNC failed after batch {batch_num}: {sync_out}")

                    cur_pos = f.tell()
                    if expected_sig is not None:
                        ckpt.write_text(f"{cur_pos} {expected_sig}\n")
                    print(
                        f"  [batch {batch_num} synced @ {cur_pos / (1024*1024):.1f} / {total_size / (1024*1024):.1f} MiB, {batch_entries} entries] {resp}",
                        flush=True,
                    )

                um_rc, um_out = run_until_exit(sock, f"UMOUNT {args.mnt}")
                if um_rc != 0:
                    raise ConnectionError(f"Device UMOUNT failed for {args.mnt}: {um_out}")
                if expected_sig is not None and ckpt.exists():
                    ckpt.unlink()
            elapsed = time.monotonic() - overall_t0
            print(f"DONE: {tar_path.name} -> {args.target_dev} in {elapsed:.1f}s (auto-resets: {resets})", flush=True)
            return
        except (OSError, ConnectionError) as e:
            err_line = _peek_daemon_err(sock)
            if err_line:
                raise SystemExit(f"Device aborted transfer: {err_line}")
            resets += 1
            print(f"  [usb drop #{resets}: {e}] auto-recovering...", flush=True)
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
                sock = None
            if proc:
                proc.terminate()
                proc = None
            usb_soft_reset(reset_bin)
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
            if proc:
                proc.terminate()

    raise SystemExit(f"Exceeded max retries ({args.max_retries}) for {tar_path.name}")


if __name__ == "__main__":
    main()
