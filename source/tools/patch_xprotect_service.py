#!/usr/bin/env python3
"""Enable macOS New Gatekeeper path in XprotectService while SIP is disabled.

With full SIP disabled (`csr_active_config = 0xfef`, including
`CSR_ALLOW_UNRESTRICTED_FS = 0x2`), `XprotectService` (`-[XPAssessment init...]`)
sees `csr_check(CSR_ALLOW_UNRESTRICTED_FS) == 0`, sets `_newGatekeeperEnabled = NO`,
and falls back to legacy pre-macOS-13 `XPDylibEvaluation`, which rejects official
Apple Xcode.app (`XCUIAutomation.framework` 9x `../` `LC_RPATH`) with
`XProtectBadDylibs (5)` -> "Apple could not verify Xcode is free of malware".

This patches that single `csr_check(0x2)` call in every slice (`arm64e`,
`arm64e.x1`, `x86_64`) to return `1` (`EPERM`, i.e. FS protection active for
Gatekeeper assessment only) so `_newGatekeeperEnabled = YES` while keeping full
SIP disabled (`0xfef`) system-wide, and refreshes the SHA-256 code-directory page
hashes in-place (preserving `Platform identifier=27`, entitlements, and bundle
resources). The patched binary's cdhashes are added to `StaticTrustCache.img4`.
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import sys

FAT_MAGIC = 0xCAFEBABE
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

MOV_W0_2 = 0x52800040
MOV_W0_1 = 0x52800020
CMP_W0_0 = 0x7100001F
CSET_W8_NE = 0x1A9F07E8


def _find_section_and_cs(slice_buf: bytearray):
    if struct.unpack_from("<I", slice_buf, 0)[0] != MH_MAGIC_64:
        raise ValueError("Slice is not 64-bit Mach-O")
    cputype, cpusubtype, _, ncmds = struct.unpack_from("<IIII", slice_buf, 4)
    off = 32
    text_sect = None
    cs = None
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", slice_buf, off)
        if cmd == 0x19 and slice_buf[off + 8 : off + 24].rstrip(b"\0") == b"__TEXT":
            nsects = struct.unpack_from("<I", slice_buf, off + 64)[0]
            so = off + 72
            for _ in range(nsects):
                sname = slice_buf[so : so + 16].rstrip(b"\0")
                if sname == b"__text":
                    _, sect_size, sect_off = struct.unpack_from("<QQI", slice_buf, so + 32)
                    text_sect = (sect_off, sect_size)
                so += 80
        elif cmd == 0x1D:  # LC_CODE_SIGNATURE
            cs = struct.unpack_from("<II", slice_buf, off + 8)
        off += sz
    if text_sect is None:
        raise ValueError("Missing __TEXT,__text section")
    if cs is None:
        raise ValueError("Missing LC_CODE_SIGNATURE")
    return cputype, cpusubtype, text_sect, cs


def _patch_arm64_slice(slice_buf: bytearray, text_off: int, text_size: int) -> tuple[int, bool]:
    hits: list[tuple[int, bool]] = []
    for pos in range(text_off, text_off + text_size - 20, 4):
        w0, w1, w2, w3, w4 = struct.unpack_from("<5I", slice_buf, pos)
        if w0 != MOV_W0_2 or w2 != CMP_W0_0 or w3 != CSET_W8_NE:
            continue
        # strb w8, [xN, #0x70] -> imm12 = 0x70 -> (0x70 << 10) = 0x1C000
        if (w4 & 0xFFFFFC1F) != 0x3901C008:
            continue
        if (w1 & 0xFC000000) == 0x94000000:  # bl _csr_check
            hits.append((pos + 4, False))
        elif w1 == MOV_W0_1:  # already patched
            hits.append((pos + 4, True))
    if len(hits) != 1:
        raise ValueError(f"Expected 1 arm64 csr_check(0x2) site, found {len(hits)}")
    patch_off, already = hits[0]
    if not already:
        struct.pack_into("<I", slice_buf, patch_off, MOV_W0_1)
    return patch_off, already


def _patch_x86_64_slice(slice_buf: bytearray, text_off: int, text_size: int) -> tuple[int, bool]:
    text = bytes(slice_buf[text_off : text_off + text_size])
    hits: list[tuple[int, bool]] = []
    pos = 0
    while True:
        idx = text.find(b"\xbf\x02\x00\x00\x00", pos)  # movl $0x2, %edi
        if idx < 0 or idx + 17 > len(text):
            break
        pos = idx + 1
        op = text[idx + 5 : idx + 10]
        tail = text[idx + 10 : idx + 17]
        # testl %eax, %eax (85 c0) + setne 0x70(%r14) (41 0f 95 46 70) or setne 0x70(%reg)
        if tail[:2] != b"\x85\xc0":
            continue
        if not (
            (tail[2:5] == b"\x41\x0f\x95" and tail[6] == 0x70)
            or (tail[2:4] == b"\x0f\x95" and tail[5] == 0x70)
        ):
            continue
        if op[0] == 0xE8:  # callq _csr_check
            hits.append((text_off + idx + 5, False))
        elif op == b"\xb8\x01\x00\x00\x00":  # movl $1, %eax (already patched)
            hits.append((text_off + idx + 5, True))
    if len(hits) != 1:
        raise ValueError(f"Expected 1 x86_64 csr_check(0x2) site, found {len(hits)}")
    patch_off, already = hits[0]
    if not already:
        slice_buf[patch_off : patch_off + 5] = b"\xb8\x01\x00\x00\x00"
    return patch_off, already


def _refresh_cd_hashes(orig: bytes, patched: bytearray, cs_off: int, dirty_offsets: list[int]) -> list[str]:
    magic, _, cnt = struct.unpack_from(">III", patched, cs_off)
    if magic != 0xFADE0CC0:
        raise ValueError(f"No embedded SuperBlob at {cs_off:#x}")
    cdhashes: list[str] = []
    for i in range(cnt):
        _, rel_off = struct.unpack_from(">II", patched, cs_off + 12 + 8 * i)
        cd = cs_off + rel_off
        if struct.unpack_from(">I", patched, cd)[0] != 0xFADE0C02:
            continue
        cd_len = struct.unpack_from(">I", patched, cd + 4)[0]
        hoff, _, _, _, limit = struct.unpack_from(">5I", patched, cd + 16)
        hsz, htype, _, pgshift = patched[cd + 36 : cd + 40]
        if (hsz, htype) != (32, 2):
            raise ValueError(f"Unexpected CodeDirectory hash type ({hsz}, {htype})")
        pg = 1 << pgshift
        for p in sorted({o // pg for o in dirty_offsets}):
            h_pos = cd + hoff + 32 * p
            end = min((p + 1) * pg, limit)
            expected = hashlib.sha256(orig[p * pg : end]).digest()
            if bytes(patched[h_pos : h_pos + 32]) != expected:
                raise ValueError(f"CodeDirectory page {p} hash mismatch before patching")
            patched[h_pos : h_pos + 32] = hashlib.sha256(patched[p * pg : end]).digest()
        cdhashes.append(hashlib.sha256(patched[cd : cd + cd_len]).hexdigest()[:40])
    if not cdhashes:
        raise ValueError("No SHA-256 CodeDirectory found")
    return cdhashes


def _patch_one_slice(orig: bytes) -> tuple[bytes, list[str], bool]:
    buf = bytearray(orig)
    cputype, cpusubtype, (text_off, text_size), (cs_off, _) = _find_section_and_cs(buf)
    if cputype == CPU_TYPE_ARM64:
        patch_off, already = _patch_arm64_slice(buf, text_off, text_size)
        dirty = [patch_off]
        arch_label = f"arm64e(sub={cpusubtype:#x})"
    elif cputype == CPU_TYPE_X86_64:
        patch_off, already = _patch_x86_64_slice(buf, text_off, text_size)
        dirty = [patch_off, patch_off + 4]
        arch_label = "x86_64"
    else:
        raise ValueError(f"Unsupported cputype {cputype:#x}")
    cdhashes = _refresh_cd_hashes(orig, buf, cs_off, [] if already else dirty)
    state = "already patched" if already else f"patched @ {patch_off:#x}"
    print(f"  [{arch_label}] {state}, cdhash={cdhashes[0]}")
    return bytes(buf), cdhashes, already


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="Path to XprotectService Mach-O binary")
    ap.add_argument("-o", "--output", required=True, help="Output path (may equal input)")
    args = ap.parse_args()

    raw = open(args.input, "rb").read()
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    out = bytearray(raw)
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        for i in range(nfat):
            _, _, s_off, s_size, _ = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            patched_slice, _, _ = _patch_one_slice(raw[s_off : s_off + s_size])
            out[s_off : s_off + s_size] = patched_slice
    elif struct.unpack_from("<I", raw, 0)[0] == MH_MAGIC_64:
        patched_slice, _, _ = _patch_one_slice(raw)
        out[:] = patched_slice
    else:
        sys.exit(f"Unsupported binary magic in {args.input}")

    open(args.output, "wb").write(out)


if __name__ == "__main__":
    main()
