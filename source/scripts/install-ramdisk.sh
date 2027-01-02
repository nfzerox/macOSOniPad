#!/usr/bin/env python3
"""install-ramdisk.sh / rescue client for ipad_ramdiskd over USB (iproxy 2222 2222).

Primary Day-1 internal APFS installer & permanent rescue tool (zero Linux required!).
Uses the iPad's own native iPadOS APFS driver inside the RestoreRamDisk
to create unencrypted macOS APFS volumes without ever mounting or touching
stock iPadOS volumes, then streams pre-staged macOS rootfs PAX tars straight over USB.

Examples:
  scripts/install-ramdisk.sh ping
  scripts/install-ramdisk.sh lsdev
  scripts/install-ramdisk.sh install-split sys.tar data.tar preboot.tar
  scripts/install-ramdisk.sh get /mnt/private/var/log/system.log ./system.log
  scripts/install-ramdisk.sh put ./fixed.plist /mnt/private/var/db/com.apple.xpc.launchd/disabled.plist
  scripts/install-ramdisk.sh exec /sbin/reboot
"""

from __future__ import annotations

import argparse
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
            # These two send EXIT after it. Left unread, it would answer the next command.
            if cmd.startswith(("LSVOL", "RMVOL")) and line != "ERR unknown command":
                lines.append(line)
                continue
            return 1, line
        lines.append(line)


def list_disks(sock: socket.socket) -> list[str]:
    sock.sendall(b"LSDEV\n")
    devs: list[str] = []
    while True:
        line = recv_line(sock)
        if not line or line == "END":
            break
        devs.append(line)
    return sorted(devs)


def connect_usbmux_direct() -> socket.socket:
    """Talk to usbmuxd directly and only accept a USB device in restore mode (0x12ac)."""
    import plistlib, struct

    def req(s: socket.socket, d: dict) -> dict:
        d = {"ClientVersionString": "macosonipad", "ProgName": "macosonipad", "kLibUSBMuxVersion": 3, **d}
        b = plistlib.dumps(d)
        s.sendall(struct.pack("<IIII", 16 + len(b), 1, 8, 1) + b)

        def rd(n: int) -> bytes:
            r = b""
            while len(r) < n:
                c = s.recv(n - len(r))
                if not c:
                    raise SystemExit("usbmuxd closed the connection")
                r += c
            return r

        return plistlib.loads(rd(struct.unpack("<I", rd(16)[:4])[0] - 16))

    def conn() -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        s.connect("/var/run/usbmuxd")
        return s

    devs = [
        d for d in req(conn(), {"MessageType": "ListDevices"}).get("DeviceList", [])
        if d["Properties"].get("ConnectionType") == "USB" and d["Properties"].get("ProductID") == 0x12AC
    ]
    if len(devs) != 1:
        raise SystemExit(f"Expected exactly one USB restore-mode device, found {len(devs)}{usb_hint() if not devs else ''}")
    s = conn()
    r = req(s, {"MessageType": "Connect", "DeviceID": devs[0]["DeviceID"], "PortNumber": socket.htons(2222)})
    if r.get("Number") != 0:
        raise SystemExit(f"usbmuxd connect failed: {r.get('Number')}")
    return s


def usb_hint() -> str:
    """Say whether this Mac sees the ramdisk over USB at all (Apple 05ac:12ac)."""
    if sys.platform != "darwin":
        return ""
    import plistlib

    try:
        out = subprocess.run(["ioreg", "-p", "IOUSB", "-l", "-a"], capture_output=True, timeout=10).stdout
        nodes = [plistlib.loads(out)]
    except Exception:
        return ""
    while nodes:
        node = nodes.pop()
        if node.get("idVendor") == 0x05AC and node.get("idProduct") == 0x12AC:
            return (
                "\nYour Mac sees the iPad over USB, but ipad_ramdiskd does not answer."
                "\n  - Wait a few seconds and try again."
                "\n  - Unplug other iPhones and iPads from this Mac."
                "\n  - If that does not help, boot the ramdisk again: ./start.sh ramdisk"
            )
        nodes += node.get("IORegistryEntryChildren", [])
    return (
        "\nYour Mac does not see the iPad over USB. If the iPad shows the Apple logo with a progress bar:"
        "\n  - Unplug the USB-C cable, wait 10 seconds and connect the iPad directly to this Mac (no hub, no RP2350)."
        "\n  - Unlock the Mac and allow the accessory if macOS asks."
        "\n  - Try the cable the other way round, or another USB-C port of the Mac."
        "\n  - If that does not help or the screen is black, boot the ramdisk again: ./start.sh ramdisk"
    )


def tar_uses_decmpfs(tar_or_dir: Path) -> bool:
    """Fail-closed check for a MACOSONIPAD.decmpfs.archive=1 global PAX header."""
    if tar_or_dir.is_dir():
        return False
    tools_dir = str(Path(__file__).resolve().parent.parent / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from pack_decmpfs_tar import inspect_decmpfs_archive

    try:
        return inspect_decmpfs_archive(tar_or_dir)
    except (OSError, ValueError) as e:
        raise SystemExit(f"Invalid or unreadable tar archive {tar_or_dir}: {e}")


def require_decmpfs_daemon(tars: list[Path], has_decmpfs: bool) -> list[bool]:
    flags = [tar_uses_decmpfs(t) for t in tars]
    if any(flags) and not has_decmpfs:
        raise SystemExit(
            "One or more rootfs archives use APFS decmpfs compression, but the booted ipad_ramdiskd does not support it.\n"
            "Rebuild and boot the updated installer ramdisk (./start.sh rebuild && ./start.sh ramdisk), "
            "or rebuild uncompressed with: MACOSONIPAD_APFS_COMPRESS=0 ./start.sh setup"
        )
    return flags


def cleanup_created_volumes(sock: socket.socket, devs: list[str]) -> None:
    for dev in reversed(devs):
        try:
            rc, out = run_until_exit(sock, f"RMVOL {dev}")
            if rc != 0:
                print(
                    f"Warning: failed to remove newly created volume {dev} during rollback (rc={rc}): {out}",
                    file=sys.stderr,
                )
        except OSError as e:
            print(
                f"Warning: failed to remove newly created volume {dev} during rollback: {e}",
                file=sys.stderr,
            )


def probe_decmpfs_on_dev(sock: socket.socket, target_dev: str, mnt_dir: str = "/mnt1") -> tuple[str, str, bool]:
    """Return (status, message, unmounted) where status is 'ok', 'unsupported', or 'io_error'."""
    rc, out = run_until_exit(sock, f"MOUNT {target_dev} {mnt_dir}")
    if rc != 0:
        return "io_error", f"mount_apfs failed for {target_dev}: {out}", True
    status = "ok"
    msg = ""
    unmounted = False
    try:
        sock.sendall(f"PROBE_DECMPFS {mnt_dir}\n".encode("utf-8"))
        probe = recv_line(sock)
        if not probe:
            status = "io_error"
            msg = f"Connection dropped (<EOF>) during APFS decmpfs self-test on {target_dev}"
        elif probe != "OK DECMPFS":
            status = "unsupported"
            msg = f"RestoreRamDisk APFS decmpfs self-test failed on {target_dev}: {probe}"
        else:
            msg = probe
    except OSError as e:
        status = "io_error"
        msg = f"USB I/O error during APFS decmpfs self-test on {target_dev}: {e}"
    finally:
        if status != "io_error":
            try:
                um_rc, um_out = run_until_exit(sock, f"UMOUNT {mnt_dir}")
                if um_rc == 0:
                    unmounted = True
                elif status == "ok":
                    status = "io_error"
                    msg = f"umount failed after decmpfs self-test on {mnt_dir} (rc={um_rc}): {um_out}"
                else:
                    msg = f"{msg}; additionally umount {mnt_dir} failed (rc={um_rc}): {um_out}"
            except OSError as e:
                if status == "ok":
                    status = "io_error"
                    msg = f"USB I/O error unmounting {mnt_dir} after decmpfs self-test: {e}"
                else:
                    msg = f"{msg}; additionally USB I/O error unmounting {mnt_dir}: {e}"
    return status, msg, unmounted


def connect_with_iproxy(port: int, start_iproxy: bool) -> tuple[socket.socket, subprocess.Popen | None, bool, bool]:
    if os.environ.get("MACOSONIPAD_USBMUX_DIRECT") == "1":
        s = connect_usbmux_direct()
        s.sendall(b"PING\n")
        pong = recv_line(s)
        if not pong.startswith("PONG"):
            raise SystemExit(f"ipad_ramdiskd did not answer: {pong!r}")
        return s, None, ("v2" in pong), ("decmpfs" in pong)
    proc = None
    if start_iproxy:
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
            sock.settimeout(None)
            sock.sendall(b"PING\n")
            pong = recv_line(sock)
            if pong.startswith("PONG"):
                return sock, proc, ("v2" in pong), ("decmpfs" in pong)
            sock.close()
        except OSError as e:
            last_err = e
            time.sleep(0.5)
    if proc:
        proc.terminate()
    raise SystemExit(f"Could not connect to ipad_ramdiskd on 127.0.0.1:{port}: {last_err or 'no answer'}{usb_hint()}")


def _set_cfg_var(txt: str, key: str, val: str, exported: bool = False) -> str:
    line = f'export {key}="{val}"' if exported else f'{key}="{val}"'
    pat = re.compile(rf"^(?:export\s+)?{re.escape(key)}=.*$", re.M)
    if pat.search(txt):
        return pat.sub(lambda _m: line, txt, count=1)
    if txt and not txt.endswith("\n"):
        txt += "\n"
    return txt + line + "\n"


def update_config_env(repo: Path, slice_name: str) -> None:
    cfg = repo / "config.env"
    if not cfg.exists():
        cfg.write_text((repo / "config.env.example").read_text())
    txt = cfg.read_text()
    txt = _set_cfg_var(txt, "ROOT_DEV", f"rd={slice_name}")
    txt = _set_cfg_var(txt, "SYSTEM_SPEC", f"/dev/{slice_name}")
    cfg.write_text(txt)
    print(f"Updated {cfg}: ROOT_DEV=rd={slice_name}, SYSTEM_SPEC=/dev/{slice_name}")


def update_config_env_split(
    repo: Path, sys_dev: str, data_dev: str, preboot_dev: str, vm_dev: str
) -> None:
    cfg = repo / "config.env"
    if not cfg.exists():
        cfg.write_text((repo / "config.env.example").read_text())
    sys_slice = sys_dev.replace("/dev/", "")
    txt = cfg.read_text()
    txt = _set_cfg_var(txt, "MACOSONIPAD_VOLUME_LAYOUT", "split", exported=True)
    txt = _set_cfg_var(txt, "ROOT_DEV", f"rd={sys_slice}")
    txt = _set_cfg_var(txt, "SYSTEM_SPEC", sys_dev)
    txt = _set_cfg_var(txt, "DATA_SPEC", data_dev)
    txt = _set_cfg_var(txt, "PREBOOT_SPEC", preboot_dev)
    txt = _set_cfg_var(txt, "VM_SPEC", vm_dev)
    cfg.write_text(txt)
    print(
        f"Updated {cfg}: MACOSONIPAD_VOLUME_LAYOUT=split, ROOT_DEV=rd={sys_slice}, "
        f"SYSTEM={sys_dev}, DATA={data_dev}, PREBOOT={preboot_dev}, VM={vm_dev}"
    )
    personal_dir = os.environ.get("PERSONAL_DIR")
    if not personal_dir:
        m_sd = re.search(r'^\s*(?:export\s+)?SCRATCH_DIR="?([^"\n]+)"?', txt, re.M)
        if m_sd and "$" not in m_sd.group(1):
            personal_dir = str(Path(m_sd.group(1)) / "personal")
    if personal_dir:
        pdir = Path(personal_dir)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / ".macos_installed").write_text(
            f"{sys_dev} (Data={data_dev} Preboot={preboot_dev} VM={vm_dev})\n"
        )


MACOS_VOLUME_NAMES = {"Macintosh HD", "Data", "Preboot", "VM", "macOS-iPad"}


def list_apfs_volumes(sock: socket.socket) -> list[dict]:
    """Query AppleAPFSVolume entries via native ipad_ramdiskd LSVOL (with ioreg fallback)."""
    vols: list[dict] = []
    rc, out = run_until_exit(sock, "LSVOL")
    if rc == 0 and ("VOL\t" in out or not out.strip()):
        for ln in out.splitlines():
            if not ln.startswith("VOL\t"):
                continue
            parts = ln.split("\t", 5)
            if len(parts) < 6:
                continue
            bsd = parts[1].strip()
            m_bsd = re.fullmatch(r"disk1s(\d+)", bsd)
            if not m_bsd:
                continue
            slice_num = int(m_bsd.group(1))
            role = int(parts[2])
            encrypted = (parts[3] != "0")
            used_bytes = int(parts[4])
            name = parts[5]
            vols.append({
                "dev": f"/dev/{bsd}",
                "bsd": bsd,
                "slice": slice_num,
                "name": name,
                "role": role,
                "encrypted": encrypted,
                "used_bytes": used_bytes,
                "is_macos_candidate": (slice_num >= 8 and role == 0 and not encrypted),
            })
        vols.sort(key=lambda v: v["slice"])
        return vols

    # Fallback for older ramdisks built without native LSVOL
    rc, out = run_until_exit(sock, "EXEC /usr/sbin/ioreg -rc AppleAPFSVolume -w 0")
    if rc != 0:
        raise SystemExit(f"LSVOL/ioreg AppleAPFSVolume failed (exit {rc}): {out}")
    blocks = re.split(r"\n(?=[ |]*\+-o )", out)
    for blk in blocks:
        m_bsd = re.search(r'"BSD Name"\s*=\s*"(disk1s(\d+))"', blk)
        if not m_bsd:
            continue
        bsd = m_bsd.group(1)
        slice_num = int(m_bsd.group(2))
        m_name = re.search(r'"FullName"\s*=\s*"([^"]*)"', blk)
        if not m_name:
            m_name = re.search(r'"Name"\s*=\s*"([^"]*)"', blk)
        name = m_name.group(1) if m_name else ""
        m_role = re.search(r'"RoleValue"\s*=\s*(\d+)', blk)
        role = int(m_role.group(1)) if m_role else -1
        m_enc = re.search(r'"Encrypted"\s*=\s*(Yes|No)', blk)
        encrypted = bool(m_enc) and m_enc.group(1) == "Yes"  # missing on unencrypted volumes
        m_used = re.search(r'"CapacityInUse"\s*=\s*(\d+)', blk)
        used_bytes = int(m_used.group(1)) if m_used else 0
        vols.append({
            "dev": f"/dev/{bsd}",
            "bsd": bsd,
            "slice": slice_num,
            "name": name,
            "role": role,
            "encrypted": encrypted,
            "used_bytes": used_bytes,
            "is_macos_candidate": (slice_num >= 8 and role == 0 and not encrypted),
        })
    vols.sort(key=lambda v: v["slice"])
    return vols


def free_space(sock: socket.socket) -> int | None:
    rc, out = run_until_exit(sock, "LSVOL")
    m = re.search(r"^SPACE\t\d+\t(\d+)$", out, re.M)
    return int(m.group(1)) if rc == 0 and m else None


def check_free_space(sock: socket.socket, tars: list[Path]) -> None:
    """Stop before creating volumes if macOS does not fit. Every install adds new volumes."""
    free = free_space(sock)
    if free is None:
        print("  Note: could not read the free space on the iPad, continuing without this check.")
        return
    old = [v for v in list_apfs_volumes(sock) if v["is_macos_candidate"]]
    need = sum(t.stat().st_size for t in tars) + 2 * 1024**3
    gb = 1000**3
    print(f"  Free space on the iPad: {free / gb:.1f} GB, needed: about {need / gb:.1f} GB")
    if old:
        print("  Volumes of earlier installs (they are kept, this install adds new ones):")
        for v in old:
            print(f"    {v['dev']:12s}  {v['name'] or '<unnamed>':18s}  {v['used_bytes'] / gb:5.1f} GB")
    if free < need:
        hint = "Delete the earlier installs with ./start.sh delete-install, or free up" if old else "Free up"
        raise SystemExit(f"Not enough free space on the iPad. {hint} space in iPadOS, then try again.")


def clear_install_markers(repo: Path) -> None:
    personal_dir = os.environ.get("PERSONAL_DIR")
    cfg = repo / "config.env"
    if not personal_dir and cfg.is_file():
        txt = cfg.read_text()
        m_sd = re.search(r'^\s*(?:export\s+)?SCRATCH_DIR="?([^"\n]+)"?', txt, re.M)
        if m_sd and "$" not in m_sd.group(1):
            personal_dir = str(Path(m_sd.group(1)) / "personal")
    if personal_dir:
        pdir = Path(personal_dir)
        for marker in (".macos_installed", ".nvme_stick_staged"):
            mp = pdir / marker
            if mp.exists():
                mp.unlink()


def create_apfs_volume(sock: socket.socket, volname: str) -> str:
    before = set(list_disks(sock))
    print(f"  Creating unencrypted APFS volume '{volname}' on /dev/disk1...")
    rc, out = run_until_exit(sock, f"MKVOL {volname}")
    if out.strip():
        print(out)
    if rc != 0:
        raise SystemExit(f"newfs_apfs failed for '{volname}' (exit {rc})")
    time.sleep(1.0)
    after = set(list_disks(sock))
    added = sorted(d for d in (after - before) if re.match(r"^/dev/disk1s\d+$", d))
    if len(added) != 1:
        raise SystemExit(f"Could not uniquely identify new slice for '{volname}' (added={added})")
    print(f"  -> {volname}: {added[0]}")
    return added[0]


def stream_tar_to_dev(
    sock: socket.socket,
    has_v2: bool,
    target_dev: str,
    tar_or_dir: Path,
    mnt_dir: str = "/mnt1",
    expected_decmpfs: bool = False,
) -> None:
    is_dir = tar_or_dir.is_dir()
    tar_fh = None
    logical_end = 0
    if not is_dir:
        tools_dir = str(Path(__file__).resolve().parent.parent / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from pack_decmpfs_tar import inspect_tar_archive

        tar_fh = tar_or_dir.open("rb")
        try:
            actual_decmpfs, logical_end = inspect_tar_archive(tar_fh, label=str(tar_or_dir))
            tar_fh.seek(0)
        except (OSError, ValueError) as e:
            tar_fh.close()
            raise SystemExit(f"Invalid or unreadable tar archive {tar_or_dir}: {e}")
        if actual_decmpfs != expected_decmpfs:
            tar_fh.close()
            exp_s = "decmpfs" if expected_decmpfs else "plain"
            act_s = "decmpfs" if actual_decmpfs else "plain"
            raise SystemExit(
                f"Archive {tar_or_dir} compression format changed after preflight "
                f"(expected {exp_s}, got {act_s}); aborting before mounting."
            )

    try:
        print(f"  Mounting {target_dev} -> {mnt_dir} ...")
        rc, out = run_until_exit(sock, f"MOUNT {target_dev} {mnt_dir}")
        if rc != 0:
            raise SystemExit(f"mount_apfs failed for {target_dev}: {out}")
        print(f"  Streaming {tar_or_dir} -> {mnt_dir} over USB...")
        skip_fb = os.environ.get("MACOSONIPAD_SKIP_FB_PROGRESS", "0") == "1"
        if is_dir or not has_v2 or skip_fb:
            sock.sendall(f"UNTAR {mnt_dir}\n".encode())
        else:
            sock.sendall(f"UNTAR {mnt_dir} {logical_end}\n".encode())
        if recv_line(sock) != "READY":
            raise SystemExit(f"Device rejected UNTAR for {target_dev}")

        sent = 0
        t0 = time.monotonic()
        chunk_sz = int(os.environ.get("MACOSONIPAD_USB_CHUNK", "262144"))
        max_mbps = float(os.environ.get("MACOSONIPAD_USB_MBPS", "0"))
        max_bps = max_mbps * 1024 * 1024 if max_mbps > 0 else 0.0
        next_report = 64 * 1024 * 1024
        if is_dir:
            tar_proc = subprocess.Popen(
                ["tar", "--format", "pax", "--no-read-sparse", "-b", "1", "-cf", "-", "-C", str(tar_or_dir), "."],
                stdout=subprocess.PIPE,
            )
            assert tar_proc.stdout is not None
            while True:
                blk = tar_proc.stdout.read(chunk_sz)
                if not blk:
                    break
                sock.sendall(blk)
                sent += len(blk)
                if max_bps > 0:
                    target_t = sent / max_bps
                    sleep_s = target_t - (time.monotonic() - t0)
                    if sleep_s > 0.002:
                        time.sleep(sleep_s)
                if sent >= next_report:
                    next_report += 64 * 1024 * 1024
                    mb = sent / (1024 * 1024)
                    rate = mb / max(0.1, time.monotonic() - t0)
                    print(f"    streamed {mb:.0f} MiB ({rate:.1f} MiB/s)...", flush=True)
            tar_rc = tar_proc.wait()
            if tar_rc != 0:
                raise SystemExit(f"Local tar failed while streaming {tar_or_dir} (exit {tar_rc})")
        else:
            assert tar_fh is not None
            total = logical_end
            rem = logical_end
            while rem > 0:
                blk = tar_fh.read(min(chunk_sz, rem))
                if not blk:
                    raise SystemExit(f"Unexpected EOF while streaming {tar_or_dir} ({rem} bytes remaining)")
                try:
                    sock.sendall(blk)
                except OSError as e:
                    daemon_msg = ""
                    try:
                        prev_t = sock.gettimeout()
                        sock.settimeout(0.2)
                        try:
                            raw = sock.recv(512)
                        finally:
                            sock.settimeout(prev_t)
                        if raw:
                            daemon_msg = raw.decode("utf-8", errors="replace").splitlines()[0].strip()
                    except OSError:
                        pass
                    if daemon_msg:
                        raise SystemExit(f"Device aborted UNTAR on {target_dev}: {daemon_msg}") from e
                    raise
                rem -= len(blk)
                sent += len(blk)
                if max_bps > 0:
                    target_t = sent / max_bps
                    sleep_s = target_t - (time.monotonic() - t0)
                    if sleep_s > 0.002:
                        time.sleep(sleep_s)
                if sent >= next_report:
                    next_report += 64 * 1024 * 1024
                    mb = sent / (1024 * 1024)
                    total_mb = total / (1024 * 1024)
                    elapsed = max(0.1, time.monotonic() - t0)
                    rate = mb / elapsed
                    pct = (100.0 * sent / total) if total > 0 else 0.0
                    rem_s = int((total_mb - mb) / max(0.1, rate))
                    eta = f"{rem_s // 60}m {rem_s % 60:02d}s" if rem_s >= 60 else f"{rem_s}s"
                    print(
                        f"    streamed {mb:.0f} / {total_mb:.0f} MiB "
                        f"({pct:.1f}%, {rate:.1f} MiB/s, ~{eta} remaining)...",
                        flush=True,
                    )
    finally:
        if tar_fh is not None:
            tar_fh.close()
    resp = recv_line(sock)
    print("  Device:", resp)
    if not resp.startswith("OK"):
        try:
            run_until_exit(sock, f"UMOUNT {mnt_dir}")
        except OSError:
            pass
        raise SystemExit(f"Device UNTAR failed on {target_dev}: {resp or '<EOF>'}")
    if has_v2:
        sync_rc, sync_out = run_until_exit(sock, "SYNC")
        if sync_rc != 0:
            try:
                run_until_exit(sock, f"UMOUNT {mnt_dir}")
            except OSError:
                pass
            raise SystemExit(f"Device SYNC failed on {target_dev} (rc={sync_rc}): {sync_out}")
    um_rc, um_out = run_until_exit(sock, f"UMOUNT {mnt_dir}")
    if um_rc != 0:
        raise SystemExit(f"Device UMOUNT failed for {mnt_dir} on {target_dev} (rc={um_rc}): {um_out}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Client for ipad_ramdiskd over USB/iproxy")
    ap.add_argument("--port", type=int, default=2222, help="Local TCP port (default: 2222)")
    ap.add_argument("--no-iproxy", action="store_true", help="Assume iproxy is already running")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("ping")
    sub.add_parser("lsdev")
    sub.add_parser("lsvol", help="List APFS volumes on /dev/disk1 with names, roles, and protection status")

    p_del = sub.add_parser(
        "delete-install",
        help="Delete macOS APFS volumes (disk1sN N>=8, role=0, unencrypted); never touches stock iPadOS",
    )
    p_del.add_argument(
        "--devs",
        nargs="+",
        default=None,
        help="Explicit /dev/disk1sN slice(s) to delete (still guarded by N>=8, role=0, unencrypted)",
    )
    p_del.add_argument(
        "--dry-run",
        action="store_true",
        help="Show which macOS volumes would be deleted without deleting them",
    )

    p_inst = sub.add_parser("install", help="Create unencrypted macOS-iPad APFS volume & stream rootfs tar")
    p_inst.add_argument("tar_or_dir", type=Path, help="Pre-staged macOS rootfs .tar file (or staged directory)")
    p_inst.add_argument("--volname", default="macOS-iPad")
    p_inst.add_argument("--existing-dev", default=None, help="Reuse existing /dev/disk1s<N> instead of creating a new volume")
    p_inst.add_argument("--no-config-update", action="store_true", help="Do not overwrite ROOT_DEV/SYSTEM_SPEC in config.env")

    p_split = sub.add_parser(
        "install-split",
        help="Create Macintosh HD / Data / Preboot / VM APFS volumes & stream split rootfs tarballs",
    )
    p_split.add_argument("system_tar", type=Path, help="Staged Macintosh HD (.system.tar)")
    p_split.add_argument("data_tar", type=Path, help="Staged Data (.data.tar)")
    p_split.add_argument("preboot_tar", type=Path, help="Staged Preboot (.preboot.tar)")
    p_split.add_argument("--existing-sys", default=None)
    p_split.add_argument("--existing-data", default=None)
    p_split.add_argument("--existing-preboot", default=None)
    p_split.add_argument("--existing-vm", default=None)

    p_mnt = sub.add_parser("mount")
    p_mnt.add_argument("dev")
    p_mnt.add_argument("dir", nargs="?", default="/mnt1")

    p_umnt = sub.add_parser("umount")
    p_umnt.add_argument("dir", nargs="?", default="/mnt1")

    p_get = sub.add_parser("get")
    p_get.add_argument("remote")
    p_get.add_argument("local", type=Path)

    p_put = sub.add_parser("put")
    p_put.add_argument("local", type=Path)
    p_put.add_argument("remote")

    p_exec = sub.add_parser("exec")
    p_exec.add_argument("argv", nargs=argparse.REMAINDER)

    args = ap.parse_args()
    repo = Path(__file__).resolve().parent.parent
    sock, iproxy_proc, has_v2, has_decmpfs = connect_with_iproxy(args.port, not args.no_iproxy)
    try:
        if args.cmd == "ping":
            print("OK: connected to ipad_ramdiskd")
        elif args.cmd == "lsdev":
            for d in list_disks(sock):
                print(d)
        elif args.cmd == "lsvol":
            vols = list_apfs_volumes(sock)
            if not vols:
                print("(no AppleAPFSVolume entries found on disk1)")
            for v in vols:
                gb = v["used_bytes"] / (1024**3)
                tag = "macOS install" if v["is_macos_candidate"] else "stock iPadOS (protected)"
                enc = "encrypted" if v["encrypted"] else "unencrypted"
                print(f"  {v['dev']:12s}  {v['name'] or '<unnamed>':18s}  role=0x{v['role']:03x}  {enc:11s}  {gb:5.2f} GB  [{tag}]")
            free = free_space(sock)
            if free is not None:
                print(f"  Free space: {free / 1000**3:.1f} GB")
        elif args.cmd == "delete-install":
            vols = list_apfs_volumes(sock)
            by_dev = {v["dev"]: v for v in vols}
            if args.devs:
                targets = []
                for d in args.devs:
                    v = by_dev.get(d)
                    if not v:
                        raise SystemExit(f"Volume {d} not found on /dev/disk1")
                    if not v["is_macos_candidate"]:
                        raise SystemExit(
                            f"REFUSED: {d} ('{v['name']}', role=0x{v['role']:x}, encrypted={v['encrypted']}) "
                            f"is a protected stock iPadOS volume!"
                        )
                    targets.append(v)
            else:
                targets = [
                    v for v in vols
                    if v["is_macos_candidate"] and (v["name"] in MACOS_VOLUME_NAMES or not v["name"])
                ]
            if not targets:
                print("No macOS APFS install volumes found on /dev/disk1 (nothing to delete).")
                clear_install_markers(repo)
                return
            for v in targets:
                gb = v["used_bytes"] / (1024**3)
                print(f"  Target: {v['dev']} ('{v['name']}', {gb:.2f} GB, role=0, unencrypted)")
            if args.dry_run:
                print("(dry-run: no volumes deleted)")
                return
            # Delete in reverse slice order (VM -> Preboot -> Data -> Macintosh HD)
            for v in sorted(targets, key=lambda x: x["slice"], reverse=True):
                print(f"  Deleting {v['dev']} ('{v['name']}')...")
                try:
                    rc, out = run_until_exit(sock, f"RMVOL {v['dev']}")
                except OSError:
                    rc, out = 1, ""
                if out.strip():
                    print("   ", out.strip())
                elif rc != 0:
                    raise SystemExit(
                        f"The iPad stopped answering while deleting {v['dev']}, it probably restarted."
                        "\nBoot the ramdisk again (./start.sh ramdisk) and check what is left:"
                        " source/scripts/install-ramdisk.sh lsvol"
                    )
                if rc != 0:
                    raise SystemExit(f"Failed to delete {v['dev']} (exit {rc})")
            if has_v2:
                run_until_exit(sock, "SYNC")
            clear_install_markers(repo)
            print("Done. Existing macOS APFS volumes deleted; stock iPadOS is untouched.")
        elif args.cmd == "mount":
            rc, out = run_until_exit(sock, f"MOUNT {args.dev} {args.dir}")
            print(out)
            sys.exit(rc)
        elif args.cmd == "umount":
            rc, out = run_until_exit(sock, f"UMOUNT {args.dir}")
            print(out)
            sys.exit(rc)
        elif args.cmd == "exec":
            if not args.argv:
                raise SystemExit("exec requires a command")
            rc, out = run_until_exit(sock, "EXEC " + " ".join(args.argv))
            print(out)
            sys.exit(rc)
        elif args.cmd == "get":
            sock.sendall(f"GET {args.remote}\n".encode())
            hdr = recv_line(sock)
            if not hdr.startswith("OK "):
                raise SystemExit(hdr)
            sz = int(hdr.split()[1])
            rem = sz
            with args.local.open("wb") as f:
                while rem > 0:
                    chunk = sock.recv(min(65536, rem))
                    if not chunk:
                        raise SystemExit("Truncated transfer")
                    f.write(chunk)
                    rem -= len(chunk)
            print(f"Downloaded {sz} bytes -> {args.local}")
        elif args.cmd == "put":
            data = args.local.read_bytes()
            sock.sendall(f"PUT {args.remote} {len(data)}\n".encode())
            if recv_line(sock) != "READY":
                raise SystemExit("Device rejected PUT")
            sock.sendall(data)
            print(recv_line(sock))
        elif args.cmd == "install-split":
            sys_decmpfs, data_decmpfs, preboot_decmpfs = require_decmpfs_daemon(
                [args.system_tar, args.data_tar, args.preboot_tar], has_decmpfs
            )
            if data_decmpfs or preboot_decmpfs:
                raise SystemExit(
                    "APFS decmpfs archives are only supported for the System (Macintosh HD) volume in install-split; "
                    "Data and Preboot archives must be uncompressed."
                )
            needs_decmpfs = sys_decmpfs
            print(
                "Note: The progress bar on the iPad screen stays static during ramdisk install "
                "(this is expected). Watch live transfer progress in this terminal window."
            )
            print("[1/5] Provisioning real-Mac APFS split volumes (Macintosh HD, Data, Preboot, VM)...")
            if not (args.existing_sys and args.existing_data):
                check_free_space(sock, [args.system_tar, args.data_tar, args.preboot_tar])
            created_vols: list[str] = []
            sys_dev = args.existing_sys
            if not sys_dev:
                sys_dev = create_apfs_volume(sock, "Macintosh HD")
                created_vols.append(sys_dev)
            if needs_decmpfs:
                probe_status, msg, unmounted = probe_decmpfs_on_dev(sock, sys_dev)
                if probe_status != "ok":
                    if probe_status == "unsupported":
                        if unmounted:
                            cleanup_created_volumes(sock, created_vols)
                        elif created_vols:
                            print(
                                f"Warning: skipped automatic RMVOL for {', '.join(created_vols)} because unmount was not confirmed.",
                                file=sys.stderr,
                            )
                        raise SystemExit(
                            f"{msg}\n"
                            "Rebuild uncompressed with: MACOSONIPAD_APFS_COMPRESS=0 ./start.sh setup"
                        )
                    if created_vols:
                        print(
                            f"Note: created volume(s) {', '.join(created_vols)} may still exist after disconnect.",
                            file=sys.stderr,
                        )
                    raise SystemExit(f"{msg}\nReconnect ramdisk and retry.")
                print("  Verified APFS decmpfs support on target volume (LZVN inline + rsrc).")
            data_dev = args.existing_data
            if not data_dev:
                data_dev = create_apfs_volume(sock, "Data")
                created_vols.append(data_dev)
            preboot_dev = args.existing_preboot
            if not preboot_dev:
                preboot_dev = create_apfs_volume(sock, "Preboot")
                created_vols.append(preboot_dev)
            vm_dev = args.existing_vm
            if not vm_dev:
                vm_dev = create_apfs_volume(sock, "VM")
                created_vols.append(vm_dev)

            print(f"[2/5] Installing Macintosh HD ({sys_dev})...")
            stream_tar_to_dev(sock, has_v2, sys_dev, args.system_tar, expected_decmpfs=needs_decmpfs)

            print(f"[3/5] Installing Data ({data_dev})...")
            stream_tar_to_dev(sock, has_v2, data_dev, args.data_tar, expected_decmpfs=False)

            print(f"[4/5] Installing Preboot ({preboot_dev})...")
            stream_tar_to_dev(sock, has_v2, preboot_dev, args.preboot_tar, expected_decmpfs=False)

            print("[5/5] Updating config.env with split volume specs...")
            update_config_env_split(repo, sys_dev, data_dev, preboot_dev, vm_dev)
            print("Done. Run scripts/build-bootset.sh and ./start.sh boot to boot macOS.")
        elif args.cmd == "install":
            (needs_decmpfs,) = require_decmpfs_daemon([args.tar_or_dir], has_decmpfs)
            if args.tar_or_dir.is_file() and args.tar_or_dir.stat().st_size >= 64 * 1024 * 1024:
                print(
                    "Note: The progress bar on the iPad screen stays static during ramdisk install "
                    "(this is expected). Watch live transfer progress in this terminal window."
                )
            created_vols = []
            if args.existing_dev:
                target_dev = args.existing_dev
            else:
                target_dev = create_apfs_volume(sock, args.volname)
                created_vols.append(target_dev)
            if needs_decmpfs:
                probe_status, msg, unmounted = probe_decmpfs_on_dev(sock, target_dev)
                if probe_status != "ok":
                    if probe_status == "unsupported":
                        if unmounted:
                            cleanup_created_volumes(sock, created_vols)
                        elif created_vols:
                            print(
                                f"Warning: skipped automatic RMVOL for {', '.join(created_vols)} because unmount was not confirmed.",
                                file=sys.stderr,
                            )
                        raise SystemExit(
                            f"{msg}\n"
                            "Rebuild uncompressed with: MACOSONIPAD_APFS_COMPRESS=0 ./start.sh setup"
                        )
                    if created_vols:
                        print(
                            f"Note: created volume(s) {', '.join(created_vols)} may still exist after disconnect.",
                            file=sys.stderr,
                        )
                    raise SystemExit(f"{msg}\nReconnect ramdisk and retry.")
                print("  Verified APFS decmpfs support on target volume (LZVN inline + rsrc).")
            slice_name = target_dev.replace("/dev/", "")
            stream_tar_to_dev(sock, has_v2, target_dev, args.tar_or_dir, expected_decmpfs=needs_decmpfs)
            if not args.no_config_update:
                update_config_env(repo, slice_name)
            print("Done. Run scripts/build-bootset.sh and ./start.sh boot to boot macOS.")
    finally:
        sock.close()
        if iproxy_proc:
            iproxy_proc.terminate()


if __name__ == "__main__":
    main()
