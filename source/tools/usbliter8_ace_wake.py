#!/usr/bin/env python3
"""Keep the USB-C controller (ACE) of A12X/A12Z iPads alive when usbliter8 starts the ROM a second time.

usage: usbliter8_ace_wake.py <usbliter8-t8027 source tree>

usbliter8 ends with a second start of SecureROM. On A12X/A12Z iPads the ACE hangs while the ROM brings up
USB again, and the iPad then cannot charge until it is force restarted. This adds rp2350/ace_wake.S to the
T8027 payload and writes the result to resources/shellcode_t8027.h. The routine goes into the copy of the
ROM, behind the trampoline (only if the ROM is empty there), and is called from the hook in which the
payload adds PWND to the serial number, that is shortly before the ROM switches USB on.

The payload then ends the serial number string of the iPad with " ACE:nmx":
  n, m   of 8 rounds in which the ACE answered to its address and to the register number, "--": not called
  x      levels before the first round, 4 bits as the character 0x30 + x: 1 = DFU status (GPIO 203),
         2 = SDA (204), 4 = SCL (205), 8 = interrupt of the ACE (211), low = it wants something

The payload is compiled from the sources in the tree. The unmodified sources are built first: only if they
give exactly the published payload, this compiler is trusted with the modified one.

MACOSONIPAD_ACE_WAKE: auto (default) = only for A12X/A12Z boards ($BOARD), 1 = always, 0 = never
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ACE_WAKE = ROOT / "rp2350" / "ace_wake.S"

IMAGE_MAX = 0x800   # start.S copies the boot trampoline of the ROM to this offset, payload and handler end before
TRAMP_MAX = 0x400   # the handler goes to 0x400 behind the start of the trampoline
DATA_SIZE = 0x10    # __DATA must stay at the very end: exploit.c writes the size of the handler there

# Same flags as t8027_shellcode/make.sh; flatten() replaces vmacho
CLANG = ["xcrun", "clang", "-arch", "arm64", "-Os", "-Wl,-preload", "-Wl,-segalign,0x10",
         "-Wl,-order_file,symorder.txt", "-nostdlib", "-fno-vectorize"]

START_S = [
    # w21 = 0: the ROM is empty where the wake routine goes. x22 = size of the trampoline without it
    ("""    bl  _rom_patchup

""", """    bl  _rom_patchup

    ldr x1, =section$start$__TEXT$__tramp
    ldr x22, =_ace_wake
    sub x22, x22, x1
    ldr x0, =(ROM_NEW_PA + ROM_SIZE + TRAMP_OFF)
    add x0, x0, x22
    ldr x1, =(ROM_NEW_PA + ROM_SIZE + HANDLER_OFF)
    mov w21, #0
1:  ldr w2, [x0], #4
    orr w21, w21, w2
    cmp x0, x1
    b.lo 1b

"""),
    ("""    sub x2, x2, x1
    add x1, x1, x0
""", """    sub x2, x2, x1
    cmp w21, #0
    csel x2, x2, x22, eq
    add x1, x1, x0
"""),
    ("""    mov x19, x0

    ldr x8, =MEMCPY
    blr x8

""", """    mov x19, x0

    ldr x8, =MEMCPY
    blr x8

    cmp w21, #0
    cset w1, eq
    ldr w0, ace_ready_off
    str w1, [x19, x0]

"""),
    ("""    mov x0, x19
    br  x20

""", """    mov x0, x19
    br  x20

.balign 4
ace_ready_off:
    .4byte ace_ready - _tramp

"""),
    # The hook runs in the second start: add the levels, wake the ACE, add the digits
    ("""    mov w2, #127
    mov w3, #127
    ldr x8, strlcpy_addr
    blr x8

""", """    mov w2, #127
    mov w3, #127
    ldr x8, strlcpy_addr
    blr x8

    ldr w8, ace_ready
    cbz w8, 2f
    mov x20, x0
1:  ldrb w1, [x19], #1
    cbnz w1, 1b
    ldr x9, ace_levels
    ldr w0, [x9]
    ldr w1, [x9, #4]
    ldr w2, [x9, #8]
    ldr w3, [x9, #32]
    and w0, w0, #1
    bfi w0, w1, #1, #1
    bfi w0, w2, #2, #1
    bfi w0, w3, #3, #1
    add w0, w0, #0x30
    sturb w0, [x19, #-2]
    bl  _ace_wake
    sturb w0, [x19, #-4]
    lsr w0, w0, #8
    sturb w0, [x19, #-3]
    mov x0, x20
2:
"""),
    ("""pwnd_str:
    .asciz " PWND:[usbliter8]"
""", """ace_levels:
    .8byte 0x23C10032C      // GPIO 203

ace_ready:
    .4byte 0

pwnd_str:
    .asciz " PWND:[usbliter8] ACE:---"
"""),
]

# The second start takes 28 ms longer now, so look for the iPad 28 ms later
EXPLOIT_C = ("""    if (r->second_transfer_rc == 0) {
        sleep_ms(286);
    }
""", """    if (r->second_transfer_rc == 0) {
        sleep_ms(286 + 28); // macOSOniPad: the ROM also wakes the USB-C controller, ace_wake.S
    }
""")


def die(msg: str) -> None:
    sys.exit(f"[-] ace_wake: {msg}")


def wanted() -> bool:
    mode = os.environ.get("MACOSONIPAD_ACE_WAKE", "auto").strip().lower() or "auto"
    if mode in ("0", "no", "off"):
        return False
    if mode in ("1", "yes", "on"):
        return True
    if mode != "auto":
        die(f"MACOSONIPAD_ACE_WAKE={mode}: use auto, 1 or 0")
    sys.path.insert(0, str(ROOT))
    from patcher.boards import get_board
    return get_board(os.environ.get("BOARD") or "j417").soc in ("A12X", "A12Z")


def parse_header(path: Path) -> bytes:
    text = path.read_text()
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})\b", text[text.index("{"):text.index("}")]))


def make_header(name: str, data: bytes) -> str:
    hexes = [f"0x{x:02x}" for x in data]
    rows = [", ".join(hexes[i:i + 12]) for i in range(0, len(hexes), 12)]
    return (f"const unsigned char {name}[] = {{\n  " + ",\n  ".join(rows)
            + f"\n}};\nunsigned int {name}_len = {len(data)};\n")


def flatten(macho: Path) -> tuple[bytes, dict[str, tuple[int, int]]]:
    """Memory image of a preload Mach-O, and {section: (offset, size)}"""
    d = macho.read_bytes()
    magic, _, _, _, ncmds = struct.unpack_from("<5I", d)
    if magic != 0xFEEDFACF:
        die(f"{macho.name} is not a 64-bit Mach-O")
    off, segs, sects = 32, [], {}
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            name = d[off + 8:off + 24].rstrip(b"\0").decode()
            addr, _, fileoff, filesize = struct.unpack_from("<4Q", d, off + 24)
            if filesize and name != "__LINKEDIT":
                segs.append((addr, fileoff, filesize))
            for i in range(struct.unpack_from("<I", d, off + 64)[0]):
                s = off + 72 + 80 * i
                sects[d[s:s + 16].rstrip(b"\0").decode()] = struct.unpack_from("<QQ", d, s + 32)
        off += size
    base = min(s[0] for s in segs)
    image = bytearray(max(s[0] + s[2] for s in segs) - base)
    for addr, fileoff, filesize in segs:
        image[addr - base:addr - base + filesize] = d[fileoff:fileoff + filesize]
    return bytes(image), {k: (a - base, n) for k, (a, n) in sects.items()}


def build(src: Path, *sources: str) -> tuple[bytes, dict[str, tuple[int, int]]]:
    out = src / "payload.macho"
    r = subprocess.run([*CLANG, *sources, "-o", str(out)], cwd=src, capture_output=True, text=True)
    if r.returncode:
        die(f"clang failed:\n{r.stderr}")
    return flatten(out)


def replace_once(text: str, old: str, new: str, where: str) -> str:
    if text.count(old) != 1:
        die(f"{where}: expected exactly one match for:\n{old}")
    return text.replace(old, new)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    tree = Path(sys.argv[1])
    header, handler = tree / "resources/shellcode_t8027.h", tree / "resources/handler_t8027.h"
    exploit = tree / "exploit.c"
    if not wanted():
        print("[*] ace_wake: not used for this board, the T8027 payload stays as published")
        return

    published = parse_header(header)
    if make_header("shellcode_t8027", published) != header.read_text():
        die(f"unexpected format of {header}")
    with tempfile.TemporaryDirectory(prefix="ace-wake.") as tmp:
        stock, new = Path(tmp, "stock"), Path(tmp, "new")
        shutil.copytree(tree / "t8027_shellcode", stock)
        shutil.copytree(tree / "t8027_shellcode", new)
        if build(stock, "start.S", "patch.c", "tt.c")[0] != published:
            die("this compiler does not reproduce the published T8027 payload, so the modified one would be\n"
                "    untested in more than the added part. Use another Xcode version, or build without the fix\n"
                "    (MACOSONIPAD_ACE_WAKE=0): the exploit works, but the iPad cannot charge in macOS.")
        start = (new / "start.S").read_text()
        for old, repl in START_S:
            start = replace_once(start, old, repl, "start.S")
        (new / "start.S").write_text(start)
        shutil.copy(ACE_WAKE, new / "ace_wake.S")
        image, sects = build(new, "start.S", "patch.c", "tt.c", "ace_wake.S")

    room = IMAGE_MAX - ((len(parse_header(handler)) + 15) & ~15)
    if set(sects) != {"__text", "__tramp", "__data"} or sects["__data"] != (len(image) - DATA_SIZE, DATA_SIZE):
        die(f"unexpected layout of the payload: {sects}")
    if image[-DATA_SIZE:] != struct.pack("<4I", 0xDEADDEAD, 0, 0, 0) or sects["__tramp"][1] > TRAMP_MAX:
        die(f"unexpected contents of the payload: {sects}")
    if len(image) > room:
        die(f"the payload is too large: {len(image)} bytes, {room} available")

    header.write_text(make_header("shellcode_t8027", image))
    exploit.write_text(replace_once(exploit.read_text(), *EXPLOIT_C, "exploit.c"))
    print(f"[*] ace_wake: the T8027 payload now wakes the USB-C controller ({len(published)} -> {len(image)} bytes, "
          f"{room - len(image)} free)")


if __name__ == "__main__":
    main()
