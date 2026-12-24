#!/usr/bin/env python3
"""Interactive and scripted shell driver over Apple USB-C SBU UART (/dev/cu.debug-console).

Usage:
  uart_shell.py exec "<shell command>" [--timeout 20] [--device /dev/cu.debug-console]
  uart_shell.py interactive [--device /dev/cu.debug-console]
"""
from __future__ import annotations

import argparse
import base64
import os
import random
import select
import sys
import termios
import time
import tty


def open_uart(dev: str, baud: int = termios.B115200) -> int:
    fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    attrs = termios.tcgetattr(fd)
    attrs[0] = 0
    attrs[1] = 0
    attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] = 0
    attrs[4] = baud
    attrs[5] = baud
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def drain(fd: int, wait_s: float = 0.15) -> bytes:
    out = bytearray()
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            continue
        try:
            chunk = os.read(fd, 8192)
        except BlockingIOError:
            continue
        if chunk:
            out.extend(chunk)
    return bytes(out)


def write_slow(fd: int, data: bytes) -> None:
    """Write 1 byte at a time with 6ms pacing so SBU UART RX FIFO never drops bytes."""
    for b in data:
        while True:
            try:
                os.write(fd, bytes([b]))
                break
            except BlockingIOError:
                time.sleep(0.005)
        time.sleep(0.006)


def cmd_exec(dev: str, cmd: str, timeout: float) -> int:
    fd = open_uart(dev)
    try:
        # Clear any partial line (e.g. stray quote/prompt/overflow) with Ctrl-U + Ctrl-C + CR
        os.write(fd, b"\x15\x03")
        time.sleep(0.1)
        os.write(fd, b"\r")
        tail = drain(fd, 0.25)
        # If dash is stuck in a PS2 (`> `) continuation prompt, send Ctrl-D so launchd respawns a fresh shell
        if tail.rstrip(b"\r\n").endswith(b">"):
            os.write(fd, b"\x04")
            time.sleep(0.35)
            os.write(fd, b"\r")
            drain(fd, 0.25)
        tok = f"U{random.randint(100000, 999999)}"
        start_m = f"__S_{tok}__"
        end_m = f"__E_{tok}__"
        # Base64-encode cmd in <=360-byte chunks (well below BSD tty MAX_CANON=1024)
        # into a temp script and run it in a background subshell with a POSIX watchdog
        # so syntax errors or hung pipelines NEVER wedge the foreground UART dash shell.
        wd_secs = max(2, int(timeout) - 2)
        b64 = base64.b64encode(cmd.encode("utf-8")).decode("ascii")
        lines = [f'echo "__S_""{tok}__"; : > /tmp/.u_{tok}.b64']
        for i in range(0, len(b64), 360):
            lines.append(f'printf "%s" "{b64[i:i+360]}" >> /tmp/.u_{tok}.b64')
        lines.append(
            f'/usr/bin/base64 -d -i /tmp/.u_{tok}.b64 -o /tmp/.u_{tok}.sh; '
            f'( /bin/sh /tmp/.u_{tok}.sh ) & _p=$!; '
            f'( sleep {wd_secs}; pkill -9 -P $_p 2>/dev/null; kill -9 $_p 2>/dev/null ) & _w=$!; '
            f'wait $_p 2>/dev/null; _r=$?; '
            f'kill -9 $_w 2>/dev/null; wait $_w 2>/dev/null; '
            f'rm -f /tmp/.u_{tok}.b64 /tmp/.u_{tok}.sh; '
            f'echo "__E_""{tok}__"$_r'
        )
        for line in lines:
            write_slow(fd, (line + "\r").encode("utf-8"))
            time.sleep(0.05)

        buf = bytearray()
        t0 = time.monotonic()
        end_marker_bytes = end_m.encode("ascii")
        while time.monotonic() - t0 < timeout:
            r, _, _ = select.select([fd], [], [], 0.1)
            if not r:
                continue
            try:
                chunk = os.read(fd, 8192)
            except BlockingIOError:
                continue
            if not chunk:
                continue
            buf.extend(chunk)
            # Check for end marker followed by exit code and newline
            idx = buf.rfind(end_marker_bytes)
            if idx != -1:
                after = buf[idx + len(end_marker_bytes) :]
                nl = after.find(b"\n")
                if nl != -1:
                    code_s = after[:nl].strip().decode("ascii", "replace")
                    # Extract body between start marker line and end marker
                    text = buf.decode("latin1", "replace")
                    s_pos = text.find(start_m + "\r")
                    if s_pos == -1:
                        s_pos = text.find(start_m + "\n")
                    if s_pos != -1:
                        body_start = text.find("\n", s_pos) + 1
                    else:
                        body_start = 0
                    e_pos = text.rfind(end_m)
                    body = text[body_start:e_pos] if e_pos != -1 else text[body_start:]
                    sys.stdout.write(body)
                    sys.stdout.flush()
                    try:
                        return int(code_s)
                    except ValueError:
                        return 0
        # Timed out — dump whatever we received
        sys.stdout.write(buf.decode("latin1", "replace"))
        sys.stdout.flush()
        sys.stderr.write(f"\n[uart_shell] Timed out after {timeout:.1f}s waiting for completion marker\n")
        return 124
    finally:
        os.close(fd)


def cmd_interactive(dev: str) -> int:
    fd = open_uart(dev)
    stdin_fd = sys.stdin.fileno()
    old_tty = termios.tcgetattr(stdin_fd)
    sys.stderr.write(f"[uart_shell] Connected to {dev} (115200 8N1). Press Ctrl-] to exit.\n")
    try:
        tty.setraw(stdin_fd)
        while True:
            r, _, _ = select.select([fd, stdin_fd], [], [], 0.1)
            if fd in r:
                try:
                    d = os.read(fd, 4096)
                except BlockingIOError:
                    d = b""
                if d:
                    os.write(sys.stdout.fileno(), d)
            if stdin_fd in r:
                d = os.read(stdin_fd, 64)
                if not d or b"\x1d" in d:  # Ctrl-]
                    break
                write_slow(fd, d)
    finally:
        termios.tcsetattr(stdin_fd, termios.TCSADRAIN, old_tty)
        os.close(fd)
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="SBU UART shell helper")
    sub = p.add_subparsers(dest="mode", required=True)
    pe = sub.add_parser("exec", help="Execute a shell command on the iPad over UART")
    pe.add_argument("cmd", help="Shell command string")
    pe.add_argument("--timeout", type=float, default=20.0)
    pe.add_argument("--device", default="/dev/cu.debug-console")

    pi = sub.add_parser("interactive", help="Interactive UART terminal (Ctrl-] to quit)")
    pi.add_argument("--device", default="/dev/cu.debug-console")

    args = p.parse_args()
    if args.mode == "exec":
        return cmd_exec(args.device, args.cmd, args.timeout)
    return cmd_interactive(args.device)


if __name__ == "__main__":
    raise SystemExit(main())
