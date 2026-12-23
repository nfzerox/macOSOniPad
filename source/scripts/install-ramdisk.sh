#!/usr/bin/env python3
"""install-ramdisk.sh / rescue client for ipad_ramdiskd over USB (iproxy 2222 2222).

Primary Day-1 internal APFS installer & permanent rescue tool (zero Linux required!).
Uses the iPad's own native iPadOS APFS driver inside the RestoreRamDisk
to create an unencrypted `macOS-iPad` APFS volume without ever mounting or touching
stock iPadOS volumes, then streams a pre-staged macOS 27.3 rootfs tar straight over USB.

Examples:
  scripts/install-ramdisk.sh ping
  scripts/install-ramdisk.sh lsdev
  scripts/install-ramdisk.sh install "$SCRATCH_DIR/staged_macos27.3.tar"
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


def connect_with_iproxy(port: int, start_iproxy: bool) -> tuple[socket.socket, subprocess.Popen | None]:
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
        tar_proc.wait()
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
                    rate = mb / max(0.1, time.monotonic() - t0)
                    print(f"    streamed {mb:.0f} / {total / (1024*1024):.0f} MiB ({rate:.1f} MiB/s)...", flush=True)
    print("  Device:", recv_line(sock))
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
        elif args.cmd == "mount":
            rc, out = run_until_exit(sock, f"MOUNT {args.dev} {args.dir}")
            print(out)
            sys.exit(rc)
        elif args.cmd == "umount":
            rc, out = run_until_exit(sock, f"UMOUNT {args.dir}")
            print(out)
            sys.exit(rc)
        elif args.cmd == "exec":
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
            print("DONE! Run scripts/build-bootset.sh and ./start.sh macos to boot macOS 27.3!")
        elif args.cmd == "install":
            if args.existing_dev:
                target_dev = args.existing_dev
            else:
                target_dev = create_apfs_volume(sock, args.volname)
            slice_name = target_dev.replace("/dev/", "")
            stream_tar_to_dev(sock, has_v2, target_dev, args.tar_or_dir)
            if not args.no_config_update:
                update_config_env(repo, slice_name)
            print("DONE! Run scripts/build-bootset.sh and scripts/boot.sh to boot macOS 27.3!")
    finally:
        sock.close()
        if iproxy_proc:
            iproxy_proc.terminate()


if __name__ == "__main__":
    main()
