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
        raise SystemExit(f"Expected exactly one USB restore-mode device, found {len(devs)}")
    s = conn()
    r = req(s, {"MessageType": "Connect", "DeviceID": devs[0]["DeviceID"], "PortNumber": socket.htons(2222)})
    if r.get("Number") != 0:
        raise SystemExit(f"usbmuxd connect failed: {r.get('Number')}")
    return s


def connect_with_iproxy(port: int, start_iproxy: bool) -> tuple[socket.socket, subprocess.Popen | None, bool]:
    if os.environ.get("MACOSONIPAD_USBMUX_DIRECT") == "1":
        s = connect_usbmux_direct()
        s.sendall(b"PING\n")
        pong = recv_line(s)
        if not pong.startswith("PONG"):
            raise SystemExit(f"ipad_ramdiskd did not answer: {pong!r}")
        return s, None, ("v2" in pong)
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
                return sock, proc, ("v2" in pong)
            sock.close()
        except OSError as e:
            last_err = e
            time.sleep(0.5)
    if proc:
        proc.terminate()
    raise SystemExit(f"Could not connect to ipad_ramdiskd on 127.0.0.1:{port}: {last_err}")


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
        encrypted = (m_enc.group(1) == "Yes") if m_enc else True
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
    sock: socket.socket, has_v2: bool, target_dev: str, tar_or_dir: Path, mnt_dir: str = "/mnt1"
) -> None:
    print(f"  Mounting {target_dev} -> {mnt_dir} ...")
    rc, out = run_until_exit(sock, f"MOUNT {target_dev} {mnt_dir}")
    if rc != 0:
        raise SystemExit(f"mount_apfs failed for {target_dev}: {out}")
    print(f"  Streaming {tar_or_dir} -> {mnt_dir} over USB...")
    if tar_or_dir.is_dir() or not has_v2:
        sock.sendall(f"UNTAR {mnt_dir}\n".encode())
    else:
        total_hint = tar_or_dir.stat().st_size
        sock.sendall(f"UNTAR {mnt_dir} {total_hint}\n".encode())
    if recv_line(sock) != "READY":
        raise SystemExit(f"Device rejected UNTAR for {target_dev}")

    sent = 0
    t0 = time.monotonic()
    if tar_or_dir.is_dir():
        tar_proc = subprocess.Popen(
            ["tar", "--format", "pax", "-cf", "-", "-C", str(tar_or_dir), "."],
            stdout=subprocess.PIPE,
        )
        assert tar_proc.stdout is not None
        while True:
            blk = tar_proc.stdout.read(262144)
            if not blk:
                break
            sock.sendall(blk)
            sent += len(blk)
            if sent % (64 * 1024 * 1024) < 262144:
                mb = sent / (1024 * 1024)
                rate = mb / max(0.1, time.monotonic() - t0)
                print(f"    streamed {mb:.0f} MiB ({rate:.1f} MiB/s)...", flush=True)
        tar_rc = tar_proc.wait()
        if tar_rc != 0:
            raise SystemExit(f"Local tar failed while streaming {tar_or_dir} (exit {tar_rc})")
    else:
        total = tar_or_dir.stat().st_size
        with tar_or_dir.open("rb") as f:
            while True:
                blk = f.read(262144)
                if not blk:
                    break
                sock.sendall(blk)
                sent += len(blk)
                if sent % (64 * 1024 * 1024) < 262144:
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
    resp = recv_line(sock)
    print("  Device:", resp)
    if not resp.startswith("OK"):
        run_until_exit(sock, f"UMOUNT {mnt_dir}")
        raise SystemExit(f"Device UNTAR failed on {target_dev}: {resp or '<EOF>'}")
    if has_v2:
        run_until_exit(sock, "SYNC")
    run_until_exit(sock, f"UMOUNT {mnt_dir}")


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
    sock, iproxy_proc, has_v2 = connect_with_iproxy(args.port, not args.no_iproxy)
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
                rc, out = run_until_exit(sock, f"RMVOL {v['dev']}")
                if out.strip():
                    print("   ", out.strip())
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
            print(
                "Note: The progress bar on the iPad screen stays static during ramdisk install "
                "(this is expected). Watch live transfer progress in this terminal window."
            )
            print("[1/5] Provisioning real-Mac APFS split volumes (Macintosh HD, Data, Preboot, VM)...")
            sys_dev = args.existing_sys or create_apfs_volume(sock, "Macintosh HD")
            data_dev = args.existing_data or create_apfs_volume(sock, "Data")
            preboot_dev = args.existing_preboot or create_apfs_volume(sock, "Preboot")
            vm_dev = args.existing_vm or create_apfs_volume(sock, "VM")

            print(f"[2/5] Installing Macintosh HD ({sys_dev})...")
            stream_tar_to_dev(sock, has_v2, sys_dev, args.system_tar)

            print(f"[3/5] Installing Data ({data_dev})...")
            stream_tar_to_dev(sock, has_v2, data_dev, args.data_tar)

            print(f"[4/5] Installing Preboot ({preboot_dev})...")
            stream_tar_to_dev(sock, has_v2, preboot_dev, args.preboot_tar)

            print("[5/5] Updating config.env with split volume specs...")
            update_config_env_split(repo, sys_dev, data_dev, preboot_dev, vm_dev)
            print("Done. Run scripts/build-bootset.sh and ./start.sh boot to boot macOS.")
        elif args.cmd == "install":
            if args.tar_or_dir.is_file() and args.tar_or_dir.stat().st_size >= 64 * 1024 * 1024:
                print(
                    "Note: The progress bar on the iPad screen stays static during ramdisk install "
                    "(this is expected). Watch live transfer progress in this terminal window."
                )
            if args.existing_dev:
                target_dev = args.existing_dev
            else:
                target_dev = create_apfs_volume(sock, args.volname)
            slice_name = target_dev.replace("/dev/", "")
            stream_tar_to_dev(sock, has_v2, target_dev, args.tar_or_dir)
            if not args.no_config_update:
                update_config_env(repo, slice_name)
            print("Done. Run scripts/build-bootset.sh and ./start.sh boot to boot macOS.")
    finally:
        sock.close()
        if iproxy_proc:
            iproxy_proc.terminate()


if __name__ == "__main__":
    main()
