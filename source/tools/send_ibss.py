#!/usr/bin/env python3
"""Upload patched iBSS to a PWND DFU device (checks 05ac:1227 PWND BEFORE RP2350 status device 2e8a:4747,
so moving the iPad directly to the Mac's USB-C DFU port works even while RP2350 remains plugged in!)."""

import argparse
import re
import sys
import time
from pathlib import Path

import usb.core
import usb.util

APPLE = 0x05AC
CHUNK_FS = 192
CHUNK_HS = 0x800


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def expects_ace_wake(serial: str) -> bool:
    m_cpid = re.search(r"CPID:([0-9A-Fa-f]+)", serial)
    m_bdid = re.search(r"BDID:([0-9A-Fa-f]+)", serial)
    if not (m_cpid and m_bdid):
        return False
    repo_root = str(Path(__file__).resolve().parent.parent)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)
    try:
        from patcher.boards import detect_board_by_ids

        return detect_board_by_ids(m_cpid.group(1), m_bdid.group(1)).soc in ("A12X", "A12Z")
    except Exception:
        return False


def find_pwnd_dfu():
    for d in usb.core.find(find_all=True, idVendor=APPLE, idProduct=0x1227):
        try:
            s = d.serial_number or ""
        except Exception:
            s = ""
        if "PWND:[" in s:
            return d, s
    return None, ""


def find_status_dev():
    return usb.core.find(idVendor=0x2E8A, idProduct=0x4747)


def read_status_log(dev) -> str:
    try:
        data = dev.ctrl_transfer(0xC0, 0x47, 0x3838, 0x3838, 4096, 2000)
        return bytes(data).decode("utf-8", "replace")
    except Exception as exc:
        return f"<log read failed: {exc!r}>"


def wait_pwned(timeout: float):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        # ALWAYS check for a live PWND DFU device FIRST (handles direct Mac USB-C move while RP2350 is still attached!)
        d, s = find_pwnd_dfu()
        if d is not None:
            speed_name = "HS (USB 2.0)" if d.speed == usb.util.SPEED_HIGH else "FS (USB 1.1)"
            log(f"pwned DFU ({speed_name}): {s.split(' ECID')[0]} ... PWND")
            ace = re.search(r" ACE:(\S)(\S)(\S)", s)  # rp2350/ace_wake.S (n=addr ACK, m=reg ACK, x=GPIO levels)
            if ace:
                n, m, x = ace[1], ace[2], ace[3]
                state = "not woken" if n == "-" else f"answered addr {n}/8, reg {m}/8 (levels={x})"
                hint = ", the iPad will probably not charge in macOS" if n in "-0" else ""
                log(f"USB-C controller: {state}{hint}")
            elif expects_ace_wake(s):
                log(
                    "USB-C controller: RP2350 firmware does not include A12X/A12Z ace_wake; "
                    "the iPad will not charge in macOS (rebuild & reflash via ./start.sh flash-rp2350)"
                )
            if d.speed == usb.util.SPEED_HIGH:
                return d, None
            # Over RP2350 passthrough, wait 2s to let enumeration settle
            usb.util.dispose_resources(d)
            time.sleep(2)
            d2, _ = find_pwnd_dfu()
            if d2 is not None:
                return d2, None
            continue

        st = find_status_dev()
        if st is not None:
            try:
                slog = read_status_log(st)
            finally:
                usb.util.dispose_resources(st)
            if "exploit FAILED" in slog:
                return None, slog
            # If RP2350 succeeded and is simply waiting after user moved cable to Mac DFU port, keep waiting briefly
        time.sleep(0.5)
    return None, None


def dfu_boot(dev, image: bytes) -> None:
    chunk = CHUNK_HS if dev.speed == usb.util.SPEED_HIGH else CHUNK_FS
    t = time.monotonic()
    for off in range(0, len(image), chunk):
        dev.ctrl_transfer(0x21, 1, 0, 0, image[off : off + chunk], 5000)
    dev.ctrl_transfer(0x21, 1, 0, 0, None, 1000)
    log(f"iBSS uploaded: {len(image)} bytes, chunk {chunk}, {time.monotonic() - t:.2f} s")
    for req in (8, 6):
        try:
            dev.ctrl_transfer(0x21, req, 0, 0, None, 1000)
            log(f"request {req}: ack")
        except usb.core.USBError as exc:
            log(f"request {req}: {exc!r} (expected for 6)")
            break
    usb.util.dispose_resources(dev)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ibss", type=Path)
    ap.add_argument("--pwned-timeout", type=float, default=120)
    args = ap.parse_args()
    image = args.ibss.read_bytes()
    log(f"waiting up to {args.pwned_timeout:.0f} s for 05ac:1227 PWND...")
    dev, slog = wait_pwned(args.pwned_timeout)
    if dev is None:
        if slog:
            print(slog)
            log("status_device: exploit failed")
            return 3
        log("no pwned DFU device")
        return 2
    try:
        dfu_boot(dev, image)
    except usb.core.USBError as exc:
        log(f"USB error during the upload: {exc!r}")
        return 4
    return 0


if __name__ == "__main__":
    import os

    rc = main()
    sys.stdout.flush()
    sys.stderr.flush()
    # The iPad has just left the bus. libusb_exit(), called by pyusb at exit, can deadlock with the hotplug thread of
    # libusb that handles this, and the start would wait forever. There is nothing left to clean up, so leave directly.
    os._exit(rc)
