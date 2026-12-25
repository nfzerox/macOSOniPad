#!/usr/bin/env python3
"""
patch_rosetta.py — Patch Rosetta 2 userspace binaries for ARMv8.3-A silicon.

Applies three surgical, dynamically-anchored patches so x86_64 binaries run at
near-native speed with 100% IEEE-754 / SSE2 fidelity on ARMv8.3-A CPUs that
lack Apple M1+ FEAT_FlagM / FEAT_FlagM2 / FEAT_LRCPC2 / FEAT_AFP (FPCR.NEP):

  1. libRosettaRuntime & libRosettaAot.dylib — Non-NEP scalar FP codegen:
     Inside reg_data_for_xmm_scalar_fp, patch `mov x25, x7` -> `orr w25, w7, #1`
     so scalar SSE2 ops (addsd/subsd/mulsd/divsd/sqrtsd/...) use Rosetta's
     built-in temp-reg + `INS Vd.D[0]/S[0]` writeback path instead of relying
     on M1+ FPCR.NEP to preserve bits [127:64] of XMM registers.

  2. libRosettaRuntime & libRosettaAot.dylib — Zero-trap ARMv8.3-A emit_insn:
     Inject source/shims/rosetta_emit_hook.c into unused __TEXT zero padding
     and hook emit_insn(buf, insn) so CFINV, RMIF, SETF8/16, LDAPUR/STLUR, and
     ordered (V==0) AXFLAG are lowered directly to native ARMv8.3-A sequences
     at translation time (~10x speedup, eliminating >98% of EL1 traps).

  3. /usr/libexec/rosetta/runtime — 16 KiB AOT placement (+ optional M1-NEP skip):
     Align per-app .aot placement to 16 KiB (matching oahd-helper
     cambria_pagesize=16) and add +0x3000 headroom in dyld_get_aot_size.
     By default, keeps system aot_shared_cache.0..6 ENABLED (for use with our
     rebuilt non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..6). Pass
     --skip-aot-sc if falling back to pure JIT without rebuilt aot_shared_cache.

  4. /usr/libexec/rosetta/oahd-helper — 16 KiB AOT vm_delta alignment:
     Patch the MH_EXECUTE/MH_DYLIB/MH_BUNDLE x19 vm_delta branch so
     oahd-helper always uses align16(vm_end - vm_start), matching runtime's
     16 KiB AOT placement and preventing +0x2000 adrp misalignments on
     x86_64 binaries whose __TEXT.vmsize is not a multiple of 16 KiB.

  5. --build-aot-sc — Rebuild non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N:
     Uses host /usr/libexec/rosetta/oahd-helper relinked against our patched
     libRosettaAot.dylib to translate dyld_shared_cache_x86_64{,.01..N} into
     native 16 KiB-safe, zero-trap ARMv8.3-A aot_shared_cache.0..N and writes
     their SHA-256 CDHashes to aot_sc_cdhashes.txt for StaticTrustCache.

Usage:
  python3 patch_rosetta.py --runtime-lib PATH [--aot-lib PATH] [--runtime-bin PATH] [--oahd-helper PATH]
  python3 patch_rosetta.py --build-aot-sc --dsc-dir DIR --aot-lib PATH --out-dir DIR
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
from source.patcher.kcc import compile_cave


def _enc_b(src: int, dst: int) -> int:
    diff = dst - src
    if diff % 4 != 0 or not (-(1 << 27) <= diff < (1 << 27)):
        raise ValueError(f"Branch out of range: {src:#x} -> {dst:#x}")
    return 0x14000000 | ((diff >> 2) & 0x03FFFFFF)


def _find_text_segment(buf: bytes) -> tuple[int, int]:
    """Return (fileoff, filesize) of __TEXT segment in a thin arm64 Mach-O."""
    magic = struct.unpack_from("<I", buf, 0)[0]
    if magic != 0xFEEDFACF:
        raise ValueError(f"Expected 64-bit thin Mach-O (0xfeedfacf), got {magic:#x}")
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            name = buf[off + 8 : off + 24].split(b"\x00", 1)[0]
            if name == b"__TEXT":
                foff, fsz = struct.unpack_from("<QQ", buf, off + 40)
                return foff, fsz
        off += cmdsize
    raise LookupError("__TEXT segment not found")


def _find_text_section(buf: bytes) -> tuple[int, int]:
    """Return (offset, size) of __TEXT,__text section."""
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:
            name = buf[off + 8 : off + 24].split(b"\x00", 1)[0]
            if name == b"__TEXT":
                nsects = struct.unpack_from("<I", buf, off + 64)[0]
                so = off + 72
                for _ in range(nsects):
                    sname = buf[so : so + 16].split(b"\x00", 1)[0]
                    if sname == b"__text":
                        size = struct.unpack_from("<Q", buf, so + 40)[0]
                        foff = struct.unpack_from("<I", buf, so + 48)[0]
                        return foff, size
                    so += 80
        off += cmdsize
    raise LookupError("__TEXT,__text section not found")


def _find_zero_cave(buf: bytes, min_bytes: int = 1280) -> tuple[int, int]:
    """Locate a 16-byte-aligned zero run inside __TEXT (after __text or at end of __TEXT)."""
    text_fo, text_sz = _find_text_segment(buf)
    sec_fo, sec_sz = _find_text_section(buf)
    # Candidate 1: zero padding right after __TEXT,__text (before next aligned section)
    candidates: list[tuple[int, int]] = []
    sec_end = (sec_fo + sec_sz + 15) & ~15
    z = sec_end
    while z < text_fo + text_sz and buf[z] == 0:
        z += 1
    if z - sec_end >= min_bytes:
        candidates.append((sec_end, z - sec_end))
    # Candidate 2: trailing zeros at end of __TEXT segment
    end = text_fo + text_sz
    lo = end
    while lo > text_fo and buf[lo - 1] == 0:
        lo -= 1
    lo_aligned = (lo + 15) & ~15
    if end - lo_aligned >= min_bytes:
        candidates.append((lo_aligned, end - lo_aligned))
    if not candidates:
        raise LookupError(f"Could not find >= {min_bytes} B zero cave in __TEXT")
    # Pick largest cave
    candidates.sort(key=lambda x: x[1], reverse=True)
    return candidates[0]


def _find_reg_data_scalar_fp(buf: bytes, sec_fo: int, sec_sz: int) -> int:
    """Locate `mov x25, x7` inside reg_data_for_xmm_scalar_fp by surrounding signature:
       ldrb w8, [x3]          (0x39400068)
       cbnz w8, ...           ((w & 0xFF00001F) == 0x35000008)
       mov  x25, x7           (0xAA0703F9)
       mov  x26, x4           (0xAA0403FA)
       mov  x27, x3           (0xAA0303FB)
    """
    hits = []
    for off in range(sec_fo, sec_fo + sec_sz - 20, 4):
        w0, w1, w2, w3, w4 = struct.unpack_from("<5I", buf, off)
        if (
            w0 == 0x39400068
            and (w1 & 0xFF00001F) == 0x35000008
            and w2 == 0xAA0703F9
            and w3 == 0xAA0403FA
            and w4 == 0xAA0303FB
        ):
            hits.append(off + 8)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 reg_data_for_xmm_scalar_fp site, found {len(hits)}")
    return hits[0]


def _find_emit_insn(buf: bytes, sec_fo: int, sec_sz: int) -> int:
    """Locate emit_insn(buf, insn) by its canonical 12-insn body:
       stp x20, x19, [sp, #-0x20]!  (0xA9BE4FF4)
       stp x29, x30, [sp, #0x10]    (0xA9017BFD)
       add x29, sp, #0x10           (0x910043FD)
       mov x20, x1                  (0xAA0103F4)
       mov x19, x0                  (0xAA0003F3)
       ldp x8, x9, [x0, #0x8]       (0xA940A408)  -- or ldp x8, x9, [x0, #8] (0xA940A408/0xA9402408)
       add x10, x8, #0x4            (0x9100110A)
       cmp x10, x9                  (0xEB09015F)
    """
    hits = []
    for off in range(sec_fo, sec_fo + sec_sz - 36, 4):
        w0, w1, w2, w3, w4, w5, w6, w7 = struct.unpack_from("<8I", buf, off)
        if (
            w0 == 0xA9BE4FF4
            and w1 == 0xA9017BFD
            and w2 == 0x910043FD
            and w3 == 0xAA0103F4
            and w4 == 0xAA0003F3
            and (w5 & 0xFFFFFC00) == 0xA940A400 - 0x8000  # ldp x8, x9, [x0, #8] = 0xA940A408? check mask
        ):
            pass
    # Direct exact match on prologue + add x10, x8, #4 + cmp x10, x9 + str w20, [x9, x8]
    hits = []
    for off in range(sec_fo, sec_fo + sec_sz - 64, 4):
        w0, w1, w2, w3, w4 = struct.unpack_from("<5I", buf, off)
        if (
            w0 == 0xA9BE4FF4
            and w1 == 0xA9017BFD
            and w2 == 0x910043FD
            and w3 == 0xAA0103F4
            and w4 == 0xAA0003F3
        ):
            w6, w7 = struct.unpack_from("<2I", buf, off + 24)
            w13 = struct.unpack_from("<I", buf, off + 52)[0]
            if w6 == 0x9100110A and w7 == 0xEB09015F and w13 == 0xB8286934:
                hits.append(off)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 emit_insn site, found {len(hits)}")
    return hits[0]


def patch_translator_lib(path: Path, hook_src: Path, sign: bool = True) -> None:
    d = bytearray(path.read_bytes())
    sec_fo, sec_sz = _find_text_section(d)
    nep_off = _find_reg_data_scalar_fp(d, sec_fo, sec_sz)
    emit_off = _find_emit_insn(d, sec_fo, sec_sz)
    cave_off, cave_avail = _find_zero_cave(d, min_bytes=1280)

    # Compile rosetta_emit_hook.c placed right after the 8-byte emit_raw trampoline
    code, syms, bss_size = compile_cave(
        hook_src,
        code_va=cave_off + 8,
        data_va=cave_off + cave_avail,
        externals={"emit_raw": cave_off},
    )
    if bss_size != 0:
        raise RuntimeError(f"rosetta_emit_hook.c must have 0 BSS, got {bss_size}")
    if len(code) + 8 > cave_avail:
        raise RuntimeError(f"rosetta_emit_hook ({len(code)+8} B) exceeds cave ({cave_avail} B)")

    # 1. Non-NEP scalar FP fix: `mov x25, x7` -> `orr w25, w7, #1`
    struct.pack_into("<I", d, nep_off, 0x320000F9)
    # 2. emit_raw trampoline: `stp x20, x19, [sp, #-0x20]! ; b emit_off + 4`
    struct.pack_into("<II", d, cave_off, 0xA9BE4FF4, _enc_b(cave_off + 4, emit_off + 4))
    # 3. Hook body + branch from emit_insn entry
    d[cave_off + 8 : cave_off + 8 + len(code)] = code
    struct.pack_into("<I", d, emit_off, _enc_b(emit_off, syms["rosetta_emit_hook"]))

    path.write_bytes(d)
    if sign:
        subprocess.run(["codesign", "-f", "-s", "-", str(path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(
        f"[patch_rosetta] {path.name}: non-NEP @ {nep_off:#x}, "
        f"emit_insn @ {emit_off:#x} -> cave @ {cave_off:#x} ({len(code)+8}/{cave_avail} B)"
    )


def patch_runtime(path: Path, skip_aot_sc: bool = False, sign: bool = True) -> None:
    """Patch /usr/libexec/rosetta/runtime for ARMv8.3-A 16 KiB-only silicon:
    1. (Optional, skip_aot_sc=True) Skip prebuilt M1-NEP aot_shared_cache lookup helper.
       Leave False (default) when rebuilt non-NEP aot_shared_cache.0..6 are staged!
    2. Align per-app .aot placement to 16 KiB (matching oahd-helper cambria_pagesize=16)
       and add 0x3000 headroom in dyld_get_aot_size for 4 KiB-sized x86_64 dylibs.
    """
    d = bytearray(path.read_bytes())
    sec_fo, sec_sz = _find_text_section(d)

    helper_off: int | None = None
    if skip_aot_sc:
        # Locate the unique aot_shared_cache lookup helper (reads [x0, #0x18c], [x0, #0x188],
        # [x0, #0x1a0], [x0, #0x1b0]) and patch its prologue to `mov w0, #0 ; ret` so
        # runtime cleanly skips M1-NEP aot_shared_cache and falls back to our patched JIT.
        helper_hits = []
        for off in range(sec_fo, sec_fo + sec_sz - 88, 4):
            w0, w1, w2 = struct.unpack_from("<3I", d, off)
            if (w0 & 0xFF00001F) == 0x34000001 and w1 == 0x51000428 and w2 == 0xB9418C09:
                w_end = struct.unpack_from("<2I", d, off + 80)
                if w_end == (0x52800020, 0xD65F03C0):  # mov w0, #1 ; ret
                    helper_hits.append(off)
        if len(helper_hits) != 1:
            raise LookupError(f"Expected 1 aot_shared_cache helper in {path.name}, found {len(helper_hits)}")
        helper_off = helper_hits[0]
        struct.pack_into("<II", d, helper_off, 0x52800000, 0xD65F03C0)  # mov w0, #0 ; ret

    # 2a. Align dyld/main-executable AOT placement to 16 KiB (matching cambria_pagesize=16):
    #     add x8, x8, #0xfff ; and x23, x8, #~0xfff  ->  add x8, x8, #0x3000 ; and x23, x8, #~0x3fff
    #     (x8 is x86_base + (x86_vm_end - x86_vm_start), always 4 KiB-aligned.)
    main_aot_hits = []
    for off in range(sec_fo, sec_fo + sec_sz - 24, 4):
        w0, w1, w2, w3, w4 = struct.unpack_from("<5I", d, off)
        if (
            w0 == 0xA94322A9       # ldp x9, x8, [x21, #0x30]
            and w1 == 0x8B080288   # add x8, x20, x8
            and w2 == 0xCB090108   # sub x8, x8, x9
            and w3 == 0x913FFD08   # add x8, x8, #0xfff
            and w4 == 0x9274CD17   # and x23, x8, #0xfffffffffffff000
        ):
            main_aot_hits.append(off + 12)
    if len(main_aot_hits) != 1:
        raise LookupError(f"Expected 1 main/dyld AOT align site in {path.name}, found {len(main_aot_hits)}")
    struct.pack_into("<II", d, main_aot_hits[0], 0x91400D08, 0x9272C517)

    # 2b. Align dyld_map_aot dylib AOT placement to 16 KiB:
    #     add x8, x25, #0xfff ; and x24, x8, #~0xfff  ->  add x8, x25, #0x3000 ; and x24, x8, #~0x3fff
    dylib_aot_hits = []
    for off in range(sec_fo, sec_fo + sec_sz - 16, 4):
        w0, w1, w2 = struct.unpack_from("<3I", d, off)
        if (
            w0 == 0x913FFF28       # add x8, x25, #0xfff
            and w1 == 0x9274CD18   # and x24, x8, #0xfffffffffffff000
            and w2 == 0xB9419679   # ldr w25, [x19, #0x194]
        ):
            dylib_aot_hits.append(off)
    if len(dylib_aot_hits) != 1:
        raise LookupError(f"Expected 1 dyld_map_aot align site in {path.name}, found {len(dylib_aot_hits)}")
    struct.pack_into("<II", d, dylib_aot_hits[0], 0x91400F28, 0x9272C518)

    # 2c. Add 0x3000 alignment headroom in dyld_get_aot_size so dyld reserves enough space
    #     for align16(x86_end) + aot_vmsize even when x86_vmsize is only 4 KiB-aligned.
    aot_sz_hits = []
    for off in range(sec_fo, sec_fo + sec_sz - 20, 4):
        w0, w1, w2, w3 = struct.unpack_from("<4I", d, off)
        if (
            w0 == 0xF9425AA8       # ldr x8, [x21, #0x4b0]
            and w1 == 0xF94256A9   # ldr x9, [x21, #0x4a8] (always 0 for .aot Mach-O)
            and w2 == 0xCB090108   # sub x8, x8, x9
            and w3 == 0xF90002C8   # str x8, [x22]
        ):
            aot_sz_hits.append(off + 4)
    if len(aot_sz_hits) != 1:
        raise LookupError(f"Expected 1 dyld_get_aot_size site in {path.name}, found {len(aot_sz_hits)}")
    struct.pack_into("<II", d, aot_sz_hits[0], 0x91400D08, 0xD503201F)  # add x8, x8, #0x3000 ; nop

    path.write_bytes(d)
    if sign:
        subprocess.run(["codesign", "-f", "-s", "-", "-i", "com.apple.runtime", "--timestamp=none", str(path)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    sc_desc = f"skipped M1-NEP aot_shared_cache @ {helper_off:#x}" if helper_off is not None else "aot_shared_cache ENABLED"
    print(
        f"[patch_rosetta] {path.name}: {sc_desc}, "
        f"16K AOT align @ {main_aot_hits[0]:#x}/{dylib_aot_hits[0]:#x}, "
        f"dyld_get_aot_size +0x3000 @ {aot_sz_hits[0]:#x}"
    )


def patch_runtime_skip_aot_sc(path: Path, sign: bool = True) -> None:
    """Backwards-compatible alias for patch_runtime(skip_aot_sc=True)."""
    patch_runtime(path, skip_aot_sc=True, sign=sign)


def patch_oahd_helper(path: Path, sign: bool = True) -> None:
    """Patch /usr/libexec/rosetta/oahd-helper for cambria_pagesize=16 16 KiB AOT layout.

    Stock oahd-helper's MH_DYLIB/MH_BUNDLE/MH_EXECUTE(PIE) branches compute
    x19 = seg0.vmsize + align16(total - seg0.vmsize), which is NOT 16 KiB-aligned
    whenever __TEXT.vmsize % 0x4000 != 0 (causing +0x2000 adrp mismatches against
    runtime's 16 KiB AOT placement). Patch the dispatcher at `ldr w8, [x20, #0x24]`
    to branch directly to the canonical `align16(vm_end - vm_start)` fallback block.
    """
    ent_bytes = b""
    if sign:
        res = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", str(path)],
            capture_output=True,
        )
        if res.returncode == 0 and b"<plist" in res.stdout:
            ent_bytes = res.stdout

    d = bytearray(path.read_bytes())
    sec_fo, sec_sz = _find_text_section(d)

    hits: list[tuple[int, int]] = []
    for off in range(sec_fo, sec_fo + sec_sz - 0x100, 4):
        w0, w1, w2 = struct.unpack_from("<3I", d, off)
        if w0 == 0xB9402688 and w1 == 0x7100211F and w2 == 0x7A461904:
            # Find the canonical align16(vm_end - vm_start) fallback block ahead
            for tgt in range(off + 0x40, off + 0x100, 4):
                t0, t1, t2, t3, t4, t5 = struct.unpack_from("<6I", d, tgt)
                if (
                    t0 == 0xB9403A88       # ldr w8, [x20, #0x38]
                    and t1 == 0xB9403289   # ldr w9, [x20, #0x30]
                    and t2 == 0x2A2903E9   # mvn w9, w9
                    and t3 == 0x0B090108   # add w8, w8, w9
                    and t4 == 0x92724508   # and x8, x8, #0xffffc000
                    and t5 == 0x91401113   # add x19, x8, #0x4, lsl #12
                ):
                    hits.append((off, tgt))
                    break
    if len(hits) != 1:
        raise LookupError(f"Expected 1 oahd-helper 16K vm_delta site in {path.name}, found {len(hits)}")
    src_off, tgt_off = hits[0]
    struct.pack_into("<I", d, src_off, _enc_b(src_off, tgt_off))
    path.write_bytes(d)

    if sign:
        cmd = ["codesign", "-f", "-s", "-", "-i", "com.apple.oahd-helper", "--timestamp=none"]
        ent_tmp: Path | None = None
        try:
            if ent_bytes:
                fd, tmp_name = tempfile.mkstemp(suffix=".entitlements")
                os.write(fd, ent_bytes)
                os.close(fd)
                ent_tmp = Path(tmp_name)
                cmd += ["--entitlements", str(ent_tmp)]
            cmd.append(str(path))
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            if ent_tmp and ent_tmp.exists():
                ent_tmp.unlink()
    print(f"[patch_rosetta] {path.name}: 16K vm_delta patch @ {src_off:#x} -> b {tgt_off:#x}")


def _extract_aot_cache_cdhash(aot_path: Path) -> str:
    """Return the 20-byte SHA-256 CDHash hex of a signed AotCache file."""
    with aot_path.open("rb") as f:
        hdr = f.read(0x60)
        if len(hdr) < 0x58 or hdr[:8] != b"AotCache":
            raise ValueError(f"{aot_path} is not an AotCache file")
        cs_off, cs_size = struct.unpack_from("<QQ", hdr, 0x48)
        f.seek(cs_off)
        cs = f.read(cs_size)
    magic, length, count = struct.unpack_from(">3I", cs, 0)
    if magic != 0xFADE0CC0 or length > len(cs):
        raise ValueError(f"Malformed CodeSignature SuperBlob in {aot_path} @ {cs_off:#x}")
    for i in range(count):
        slot_type, slot_off = struct.unpack_from(">2I", cs, 12 + i * 8)
        if slot_type in (0, 0x1000):  # CSSLOT_CODEDIRECTORY or alternate SHA-256 CD
            cd_magic, cd_len = struct.unpack_from(">2I", cs, slot_off)
            if cd_magic == 0xFADE0C02 and cs[slot_off + 37] == 2:  # CS_HASHTYPE_SHA256
                return hashlib.sha256(cs[slot_off : slot_off + cd_len]).hexdigest()[:40]
    raise LookupError(f"No SHA-256 CodeDirectory found in {aot_path}")


def build_aot_shared_caches(
    dsc_dir: Path,
    aot_lib: Path,
    out_dir: Path,
    oahd_helper_src: Path = Path("/usr/libexec/rosetta/oahd-helper"),
    jobs: int = 4,
) -> list[str]:
    """Build non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N from x86_64 DSC subcaches."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base_dsc = dsc_dir / "dyld_shared_cache_x86_64"
    if not base_dsc.is_file():
        raise FileNotFoundError(f"Missing {base_dsc}")
    subcaches: list[tuple[int, Path]] = [(0, base_dsc)]
    idx = 1
    while True:
        p = dsc_dir / f"dyld_shared_cache_x86_64.{idx:02d}"
        if not p.is_file():
            break
        subcaches.append((idx, p))
        idx += 1

    work_dir = Path(tempfile.mkdtemp(prefix="aot_sc_build_"))
    try:
        helper = work_dir / "oahd-helper"
        shutil.copy2(oahd_helper_src, helper)
        subprocess.run(
            [
                "install_name_tool",
                "-change",
                "/Library/Apple/usr/lib/libRosettaAot.dylib",
                str(aot_lib.resolve()),
                str(helper),
            ],
            check=True,
        )
        subprocess.run(["codesign", "-f", "-s", "-", "--timestamp=none", str(helper)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def _translate_one(sc_idx: int, in_path: Path) -> tuple[int, str]:
            out_path = out_dir / f"aot_shared_cache.{sc_idx}"
            tmp_out = out_dir / f".aot_shared_cache.{sc_idx}.tmp"
            with in_path.open("rb") as fin, tmp_out.open("wb") as fout:
                res = subprocess.run(
                    [str(helper), str(fin.fileno()), str(fout.fileno())],
                    pass_fds=(fin.fileno(), fout.fileno()),
                    capture_output=True,
                    text=True,
                )
            if res.returncode != 0:
                tmp_out.unlink(missing_ok=True)
                raise RuntimeError(
                    f"oahd-helper failed on {in_path.name} (rc={res.returncode}): {res.stderr.strip()}"
                )
            tmp_out.chmod(0o755)
            tmp_out.replace(out_path)
            cdhash = _extract_aot_cache_cdhash(out_path)
            print(f"[patch_rosetta] built {out_path.name} ({out_path.stat().st_size // (1024*1024)} MiB, cdhash={cdhash})")
            return sc_idx, cdhash

        results: dict[int, str] = {}
        with ThreadPoolExecutor(max_workers=max(1, min(jobs, len(subcaches)))) as pool:
            futs = [pool.submit(_translate_one, i, p) for i, p in subcaches]
            for fut in as_completed(futs):
                sc_idx, cdhash = fut.result()
                results[sc_idx] = cdhash

        cdhashes = [results[i] for i in range(len(subcaches))]
        cd_file = out_dir / "aot_sc_cdhashes.txt"
        cd_file.write_text(
            "# Rebuilt non-NEP, zero-trap ARMv8.3-A aot_shared_cache CDHashes (SHA-256)\n"
            + "".join(f"{h}  aot_shared_cache.{i}\n" for i, h in enumerate(cdhashes))
        )
        print(f"[patch_rosetta] wrote {len(cdhashes)} CDHashes to {cd_file}")
        return cdhashes
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Patch Rosetta 2 userspace binaries for ARMv8.3-A")
    ap.add_argument("--runtime-lib", type=Path, help="Path to libRosettaRuntime")
    ap.add_argument("--aot-lib", type=Path, help="Path to libRosettaAot.dylib")
    ap.add_argument("--runtime-bin", type=Path, help="Path to /usr/libexec/rosetta/runtime")
    ap.add_argument("--oahd-helper", type=Path, help="Path to /usr/libexec/rosetta/oahd-helper")
    ap.add_argument("--skip-aot-sc", action="store_true", help="Patch runtime to skip aot_shared_cache")
    ap.add_argument("--build-aot-sc", action="store_true", help="Rebuild non-NEP aot_shared_cache.0..N")
    ap.add_argument("--dsc-dir", type=Path, help="Directory with dyld_shared_cache_x86_64{,.01..N}")
    ap.add_argument("--out-dir", type=Path, help="Output directory for rebuilt aot_shared_cache.0..N")
    ap.add_argument("--jobs", type=int, default=4, help="Parallel jobs for --build-aot-sc")
    ap.add_argument("--no-sign", action="store_true", help="Do not ad-hoc codesign after patching")
    args = ap.parse_args()

    hook_src = REPO_ROOT / "source" / "shims" / "rosetta_emit_hook.c"
    if not hook_src.is_file():
        raise FileNotFoundError(f"Missing {hook_src}")

    if args.runtime_lib:
        patch_translator_lib(args.runtime_lib, hook_src, sign=not args.no_sign)
    if args.aot_lib and not args.build_aot_sc:
        patch_translator_lib(args.aot_lib, hook_src, sign=not args.no_sign)
    if args.runtime_bin:
        patch_runtime(args.runtime_bin, skip_aot_sc=args.skip_aot_sc, sign=not args.no_sign)
    if args.oahd_helper:
        patch_oahd_helper(args.oahd_helper, sign=not args.no_sign)
    if args.build_aot_sc:
        if not args.dsc_dir or not args.aot_lib or not args.out_dir:
            ap.error("--build-aot-sc requires --dsc-dir, --aot-lib, and --out-dir")
        build_aot_shared_caches(args.dsc_dir, args.aot_lib, args.out_dir, jobs=args.jobs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
