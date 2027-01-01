#!/usr/bin/env python3
"""Add the optional stick replug wrapper to an RP2350 CMake work tree."""

import argparse
import os
from pathlib import Path
import shutil
import sys


AUTO_BOARDS = ("waveshare_rp2350_usb_a", "waveshare_rp2350_usb_c")
MODE_ENV = "MACOSONIPAD_STICK_REPLUG_WRAP"
WRAPPER = Path(__file__).resolve().parents[1] / "rp2350" / "stick_replug_wrap.c"


def install(work_src, target):
    if not WRAPPER.is_file():
        raise FileNotFoundError(f"missing wrapper: {WRAPPER}")

    cmake = work_src / "CMakeLists.txt"
    contents = cmake.read_text(encoding="utf-8")
    shutil.copy2(WRAPPER, work_src / WRAPPER.name)

    commands = (
        f"target_sources({target} PRIVATE stick_replug_wrap.c)",
        f"target_link_options({target} PRIVATE -Wl,--wrap=boot_run)",
    )
    existing = {line.strip() for line in contents.splitlines()}
    missing = [command for command in commands if command not in existing]
    if missing:
        with cmake.open("a", encoding="utf-8") as output:
            if contents and not contents.endswith("\n"):
                output.write("\n")
            output.write("\n".join(missing) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work_src", type=Path)
    parser.add_argument("target_name")
    args = parser.parse_args()

    board = os.environ.get("RP2350_BOARD", "waveshare_rp2350_usb_a")
    mode = os.environ.get(MODE_ENV, "auto").lower()
    if mode in ("", "auto"):
        enabled = board in AUTO_BOARDS
    elif mode in ("0", "no", "off", "false"):
        enabled = False
    elif mode in ("1", "yes", "on", "true"):
        enabled = True
    else:
        print(f"error: invalid {MODE_ENV} value: {mode!r}", file=sys.stderr)
        return 1

    if not enabled:
        print("[*] stick_replug_wrap: disabled")
        return 0

    try:
        install(args.work_src, args.target_name)
    except (OSError, UnicodeError) as error:
        print(f"error: stick_replug_wrap: {error}", file=sys.stderr)
        return 1

    print(f"[*] stick_replug_wrap: enabled zero-shift white-LED replug wrapper for {board}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
