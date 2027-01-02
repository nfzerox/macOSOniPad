#!/usr/bin/env python3
"""Dynamic, build-agnostic in-place patcher for macOS dyld_shared_cache subcaches.

Resolves every target function and instruction VA dynamically from the target DSC
(no hardcoded build VAs!), verifies exact ARM64 pre-images, patches in-place,
recomputes SHA-256 page hashes inside each modified subcache's CS_CodeDirectory,
and writes the updated 20-byte cdhashes for TrustCache v2 merging:

  1. libsystem_platform.dylib (subcache .01):
       Replace _OSAtomicFifoEnqueue & _OSAtomicFifoDequeue with self-contained per-queue
       ldaxr/stlxr spinlocks (68 B / 72 B) so iPadOS commpage_pfz_base == 0 never aborts.
  (IOSurface, IOGPU, and IOGPU::newUserClient macOS -> iPadOS selector/type translation is
   handled uniformly in-kernel for both arm64e and x86_64, leaving subcache .05 stock Apple.)
  2. libobjc.A.dylib + libswiftCore.dylib (subcache .01):
       - Narrow 47-bit ISA_MASK (#0x7ffffffffff8) -> 43-bit (#0x7fffffffff8) for A12/A13 T0SZ=21.
  6. SkyLight.framework (subcache .01):
       - _WSInitialize: tolerate missing legacy IOHIDSystem without -virtualonly (skip
         open_event_driver on empty iterator and jump past legacy IOHIDSetEventsEnable right
         after initializing sCGXEventTap[0], landing directly on _CGSMouseStateCreate).
       - __EVGSetMouseLocation: change 1/256.0 (0x3f70000000000000) -> 1.0 (0x3ff0000000000000)
         so the evg==NULL path (no legacy IOHIDSystem) does not divide cursor coordinates by 256
         on every pointer event (which snapped the cursor back to (0, 0)).
       (Portrait touch rotation is handled natively at the hidd level by TouchRotateServiceFilter.plugin
        so stock SkyLight, Assistive Control.app, and all IOHIDEventSystemClient apps work uniformly.
        Audit sessions & /dev/auditsessions are implemented natively in-kernel via auditsessions_cave.c.)
  7. TCC.framework (subcache .01):
       - _tcc_authorization_check_audit_token_with_indirect_object: guard NULL return from
         _tcc_service_singleton_for_CF_name (iPadOS-only HID TCC services) via a 20-byte cave
         in subcache .01 trailing padding, returning 0 (denied) instead of crashing inside
         _tcc_object_encode_to_dictionary.
  8. IOKit.framework (subcache .01):
       - _IOHIDCopyHIDParameterFromEventSystem / _IOHIDSetHIDParameterToEventSystem: when
         io_connect_t handle == 0 (no legacy IOHIDSystem), bypass IOConnectGetService and route
         directly to IOHIDEventSystemClientCopyProperty / SetProperty via caves in .01 padding.
       - _IOHIDSetParameter / _IOHIDSetCFTypeParameter: when handle == 0, return KERN_SUCCESS
         instead of failing in IOConnectSetCFProperty(0, ...). Restores NSEvent.doubleClickInterval,
         trackpad/mouse double-click, and tracking/scroll speed slider persistence.
  9. CoreBrightness.framework (subcache .15):
       - -[KeyboardBacklight builtIn]: return 1 (YES) so Magic Keyboard backlight (IOAccessoryIDBusHIDDevice)
         is exposed as built-in to System Settings -> Keyboard and Control Center.
  10. PhotoLibraryServicesCore.framework (subcache .13):
       - _PLDeviceSupportsASTC: return 1 (YES) instead of macOS hardcoded 0.
       - ___51+[PLDeviceConfiguration defaultDeviceConfiguration]_block_invoke: pass supportsASTC=YES.
       - +[PLThumbnailManagerCore supportedThumbnailFormatIDsForDeviceConfiguration:]: route Mac
         thumbnail selection to the native hardware ASTC format list [5005, 4531, 3316, 3355]
         (MTLPixelFormatASTC_4x4_LDR = 204) instead of BC7 (152), which AGXA12/A13 do not support
         and which causes Photos.app to abort in -[MTLTextureDescriptorInternal validateWithDevice:].
  11. AirPlaySupport.framework:
       - ___APSHas4K60444SenderSupport_block_invoke: default senderSupports4k60444 to 0 instead
         of 1 so AirPlay Mirroring uses 4:2:0 instead of 'xf44' (10-bit 4:4:4), which A12Z
         VCPRealtimeEncoder rejects with err=-12904 (causing black screen on Apple TV).
  12. Espresso.framework:
       - _e5rt_e5_compiler_options_set_compute_device_types_mask: when mask != 0, ensure CPU
         fallback bit (0x1) is set so strict ANE-only (0x4) E5 MIL models (e.g. TextRecognition)
         that contain H13+ ops unsupported on A12Z H11 ANE fall back cleanly instead of failing
         with E5RT Code 2 (fixes mediaanalysisd 76% CPU / 2 GB RAM crash loop and Live Text OCR).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path


def enc_movz_w(rd: int, imm16: int) -> int:
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def enc_cbz_w(rt: int, src_va: int, dst_va: int) -> int:
    delta = (dst_va - src_va) // 4
    if not (-(1 << 18) <= delta < (1 << 18)) or (dst_va - src_va) % 4 != 0:
        raise ValueError(f"cbz target out of range: {src_va:#x} -> {dst_va:#x}")
    return 0x34000000 | ((delta & 0x7FFFF) << 5) | (rt & 31)


def enc_b(src_va: int, dst_va: int) -> int:
    delta = (dst_va - src_va) // 4
    if not (-(1 << 25) <= delta < (1 << 25)) or (dst_va - src_va) % 4 != 0:
        raise ValueError(f"b target out of range: {src_va:#x} -> {dst_va:#x}")
    return 0x14000000 | (delta & 0x03FFFFFF)


def enc_bl(src_va: int, dst_va: int) -> int:
    delta = (dst_va - src_va) // 4
    if not (-(1 << 25) <= delta < (1 << 25)) or (dst_va - src_va) % 4 != 0:
        raise ValueError(f"bl target out of range: {src_va:#x} -> {dst_va:#x}")
    return 0x94000000 | (delta & 0x03FFFFFF)


def _decode_branch26_target(src_va: int, word: int) -> int:
    imm26 = word & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return src_va + imm26 * 4


def enc_cmp_w_imm(rn: int, imm12: int) -> int:
    return 0x7100001F | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5)


def enc_b_cond(cond: int, src_va: int, dst_va: int) -> int:
    delta = (dst_va - src_va) // 4
    if not (-(1 << 18) <= delta < (1 << 18)) or (dst_va - src_va) % 4 != 0:
        raise ValueError(f"b.cond target out of range: {src_va:#x} -> {dst_va:#x}")
    return 0x54000000 | ((delta & 0x7FFFF) << 5) | (cond & 0xF)


# Verified 4-thread unit-tested ARM64 machine code for OSAtomicFifoEnqueue (68 B) & Dequeue (72 B)
FIFO_ENQUEUE_WORDS = [
    0xB4000200,  # cbz   x0, +0x40 (ret)
    0xB40001E1,  # cbz   x1, +0x3c (ret)
    0xF822683F,  # str   xzr, [x1, x2]
    0x91004003,  # add   x3, x0, #0x10
    0x52800024,  # mov   w4, #1
    0x885FFC65,  # 1: ldaxr w5, [x3]
    0x35FFFFE5,  # cbnz  w5, 1b
    0x8805FC64,  # stlxr w5, w4, [x3]
    0x35FFFFA5,  # cbnz  w5, 1b
    0xF9400405,  # ldr   x5, [x0, #8]
    0xB4000065,  # cbz   x5, 2f
    0xF82268A1,  # str   x1, [x5, x2]
    0x14000002,  # b     3f
    0xF9000001,  # 2: str x1, [x0]
    0xF9000401,  # 3: str x1, [x0, #8]
    0x889FFC7F,  # stlr  wzr, [x3]
    0xD65F03C0,  # 4: ret
]

FIFO_DEQUEUE_WORDS = [
    0xB4000200,  # cbz   x0, 3f
    0x91004003,  # add   x3, x0, #0x10
    0x52800024,  # mov   w4, #1
    0x885FFC65,  # 1: ldaxr w5, [x3]
    0x35FFFFE5,  # cbnz  w5, 1b
    0x8805FC64,  # stlxr w5, w4, [x3]
    0x35FFFFA5,  # cbnz  w5, 1b
    0xF9400002,  # ldr   x2, [x0]
    0xB40000A2,  # cbz   x2, 2f
    0xF8616845,  # ldr   x5, [x2, x1]
    0xF9000005,  # str   x5, [x0]
    0xB5000045,  # cbnz  x5, 2f
    0xF900041F,  # str   xzr, [x0, #8]
    0x889FFC7F,  # 2: stlr wzr, [x3]
    0xAA0203E0,  # mov   x0, x2
    0xD65F03C0,  # ret
    0xD2800000,  # 3: mov x0, #0
    0xD65F03C0,  # ret
]

# (IOSurface / IOGPU / IOAccelerator selector tables removed — unified in-kernel in rosetta_cave.c)


def _parse_subcache_mappings(path: Path) -> tuple[list[tuple[int, int, int]], int, int]:
    with open(path, "rb") as f:
        hdr = f.read(0x200)
        if not hdr.startswith(b"dyld_v1"):
            raise ValueError(f"{path} is not a dyld shared cache")
        mo, mc = struct.unpack_from("<II", hdr, 0x10)
        cs_off, cs_sz = struct.unpack_from("<QQ", hdr, 0x28)
        f.seek(mo)
        maps = []
        for _ in range(mc):
            addr, size, foff, _maxp, _initp = struct.unpack("<QQQII", f.read(32))
            maps.append((addr, addr + size, foff))
    return maps, cs_off, cs_sz


def _index_subcaches(dsc_dir: Path) -> list[tuple[Path, list[tuple[int, int, int]], int, int]]:
    out = []
    for p in sorted(dsc_dir.glob("dyld_shared_cache_arm64e*")):
        bn = p.name
        if bn.startswith("._") or bn.endswith((".a2s", ".symbols", ".map", ".txt", ".atlas")):
            continue
        if not p.is_file():
            continue
        with open(p, "rb") as f:
            if not f.read(7).startswith(b"dyld_v1"):
                continue
        maps, cs_off, cs_sz = _parse_subcache_mappings(p)
        out.append((p, maps, cs_off, cs_sz))
    return out


def _find_dsc_image_text_range(ref_dsc: Path, subcaches: list[tuple[Path, list[tuple[int, int, int]], int, int]], image_path: str) -> tuple[int, int]:
    """Return (text_start_va, text_end_va) for an image inside the DSC without spawning external tools."""
    data = ref_dsc.read_bytes()
    images_off, images_cnt = struct.unpack_from("<II", data, 0x18)
    if images_cnt == 0:
        images_off, images_cnt = struct.unpack_from("<II", data, 0x1C0)
    target_va = None
    for i in range(images_cnt):
        addr, _modt, _ino, poff, _pad = struct.unpack_from("<QQQII", data, images_off + i * 32)
        end = data.find(b"\x00", poff)
        if data[poff:end].decode("utf-8", "ignore") == image_path:
            target_va = addr
            break
    if target_va is None:
        raise LookupError(f"Image {image_path} not found in {ref_dsc}")
    p, foff = _locate_va(subcaches, target_va)
    with open(p, "rb") as f:
        f.seek(foff)
        hdr = f.read(0x4000)
    magic, _ct, _cst, _ft, ncmds, _szcmds, _flags, _res = struct.unpack_from("<IIIIIIII", hdr, 0)
    if magic != 0xFEEDFACF:
        raise AssertionError(f"Expected MH_MAGIC_64 at {target_va:#x} ({image_path}), got {magic:#x}")
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", hdr, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = hdr[pos + 8 : pos + 24].rstrip(b"\x00").decode("ascii", "ignore")
            vmaddr, vmsize = struct.unpack_from("<QQ", hdr, pos + 24)
            if segname == "__TEXT":
                return (vmaddr, vmaddr + vmsize)
        pos += cmdsize
    raise LookupError(f"No __TEXT segment in {image_path} @ {target_va:#x}")


def _locate_va(subcaches, va: int) -> tuple[Path, int]:
    for p, maps, _cs_off, _cs_sz in subcaches:
        for a, b, foff in maps:
            if a <= va < b:
                return p, foff + (va - a)
    raise LookupError(f"VA {va:#x} not found in any staged subcache")


def _otool_bin() -> str:
    """Prefer Apple's /usr/bin/otool so Conda/older cctools on PATH cannot break arm64e disassembly."""
    return "/usr/bin/otool" if Path("/usr/bin/otool").is_file() else "otool"


def _disasm_dsc_image(ref_dsc: Path, image_path: str, ipsw_bin: str) -> dict[str, list[tuple[int, str]]]:
    tmp = Path(tempfile.mkdtemp(prefix="macosonipad_pdsc_"))
    try:
        subprocess.run(
            [ipsw_bin, "dyld", "extract", str(ref_dsc), image_path, "-o", str(tmp)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        extracted = tmp / Path(image_path).name
        out = subprocess.check_output([_otool_bin(), "-tv", str(extracted)], text=True, stderr=subprocess.DEVNULL)
        funcs: dict[str, list[tuple[int, str]]] = {}
        cur: str | None = None
        for line in out.splitlines():
            if line.endswith(":") and not line.startswith(("0", "\t", " ")):
                cur = line[:-1]
                funcs.setdefault(cur, [])
                continue
            if cur is None:
                continue
            parts = line.split("\t", 1)
            if len(parts) == 2:
                try:
                    va = int(parts[0], 16)
                    funcs[cur].append((va, parts[1].strip()))
                except ValueError:
                    pass
        return funcs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _disasm_dsc_func(ref_dsc: Path, image_path: str, symbol: str, ipsw_bin: str) -> list[tuple[int, str]]:
    """Extract a single image from ref_dsc and disassemble just one symbol with verbose annotations."""
    tmp = Path(tempfile.mkdtemp(prefix="macosonipad_pdsc_"))
    try:
        subprocess.run(
            [ipsw_bin, "dyld", "extract", str(ref_dsc), image_path, "-o", str(tmp)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        extracted = tmp / Path(image_path).name
        proc = subprocess.Popen(
            [_otool_bin(), "-tV", "-p", symbol, str(extracted)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        insns: list[tuple[int, str]] = []
        seen = False
        assert proc.stdout is not None
        for line in proc.stdout:
            s = line.rstrip("\n")
            if s.endswith(":") and not s.startswith(("0", "\t", " ")):
                if seen:
                    break
                if s[:-1] == symbol:
                    seen = True
                continue
            if not seen:
                continue
            parts = s.split("\t", 1)
            if len(parts) == 2:
                try:
                    insns.append((int(parts[0], 16), parts[1].strip()))
                except ValueError:
                    pass
        proc.stdout.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if not insns:
            raise LookupError(f"Symbol {symbol} not found in {image_path}")
        return insns
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _find_mov_w1_in_func(
    funcs: dict[str, list[tuple[int, str]]],
    fn_name: str,
    sel: int,
    fallback_sel: int | None = None,
    exclude_vas: set[int] | None = None,
) -> int:
    insns = funcs.get(fn_name)
    if not insns:
        raise LookupError(f"Function {fn_name} not found in extracted DSC image")
    excl = exclude_vas or set()

    def _search(val: int) -> list[int]:
        want = f"mov\tw1, #{val:#x}"
        idxs = [i for i, (va, text) in enumerate(insns) if text == want and va not in excl]
        # Filter to IOConnectCall*Method (6+ args, touches x2/w2..x7/w7 at the same call site)
        # so 2-arg calls like os_log_type_enabled(log, 0x11) are never matched on fresh OR re-run passes.
        arg_regs = ("\tw2,", "\tx2,", "\tw3,", "\tx3,", "\tw4,", "\tx4,", "\tw5,", "\tx5,", "\tw6,", "\tx6,", "\tw7,", "\tx7,")
        filtered = []
        for idx in idxs:
            has_extra_args = False
            for j in range(idx + 1, min(len(insns), idx + 14)):
                t = insns[j][1]
                if t.startswith(("bl\t", "b\t", "blr\t", "br\t")):
                    break
                if any(r in t for r in arg_regs):
                    has_extra_args = True
                    break
            if not has_extra_args:
                for j in range(idx - 1, max(-1, idx - 10), -1):
                    t = insns[j][1]
                    if t.startswith(("bl\t", "b\t", "blr\t", "br\t", "cbz\t", "cbnz\t", "b.")):
                        break
                    if any(r in t for r in arg_regs):
                        has_extra_args = True
                        break
            if has_extra_args:
                filtered.append(idx)
        return [insns[i][0] for i in filtered]

    hits = _search(sel)
    if not hits and fallback_sel is not None:
        hits = _search(fallback_sel)
    if len(hits) != 1:
        raise LookupError(f"{fn_name}: expected 1 `mov w1, #{sel:#x}`, found {len(hits)}: {[hex(h) for h in hits]}")
    return hits[0]


def _find_bl_after_mov_w1(funcs: dict[str, list[tuple[int, str]]], fn_name: str, sel: int) -> int:
    insns = funcs.get(fn_name)
    if not insns:
        raise LookupError(f"Function {fn_name} not found")
    want = f"mov\tw1, #{sel:#x}"
    hits = []
    for idx, (va, text) in enumerate(insns):
        if text == want:
            for j in range(idx + 1, min(len(insns), idx + 12)):
                t2 = insns[j][1]
                if t2.startswith("bl\t") or t2 in ("mov\tw0, #0x1", "mov\tw0, #0x0"):
                    hits.append(insns[j][0])
                    break
    if len(hits) != 1:
        raise LookupError(f"{fn_name}: expected 1 BL after `{want}`, found {len(hits)}")
    return hits[0]


def _update_subcache_codesign(path: Path, cs_off: int, cs_sz: int, dirty_offsets: set[int]) -> bytes:
    with open(path, "r+b") as f:
        f.seek(cs_off)
        sb = bytearray(f.read(cs_sz))
        magic, _sb_len, count = struct.unpack_from(">III", sb, 0)
        if magic != 0xFADE0CC0:
            raise ValueError(f"{path.name}: expected CS_SuperBlob 0xfade0cc0, got {magic:#x}")

        cd_off = None
        for i in range(count):
            btype, boff = struct.unpack_from(">II", sb, 12 + i * 8)
            if btype == 0:  # CSSLOT_CODEDIRECTORY
                cd_off = boff
                break
        if cd_off is None:
            raise ValueError(f"{path.name}: no CSSLOT_CODEDIRECTORY in CS_SuperBlob")

        (
            cmagic, clen, _cver, _cflags, hash_off, _ident_off,
            _n_spec, n_code, code_lim, hash_size, hash_type, _plat, page_shift
        ) = struct.unpack_from(">IIIIIIIIIbbbb", sb, cd_off)
        if cmagic != 0xFADE0C02 or hash_type != 2 or hash_size != 32:
            raise ValueError(f"{path.name}: unexpected CodeDirectory")

        page_sz = 1 << page_shift
        dirty_pages = sorted({off // page_sz for off in dirty_offsets})
        for pg in dirty_pages:
            if pg >= n_code:
                raise ValueError(f"{path.name}: modified page {pg} >= nCodeSlots {n_code}")
            pg_off = pg * page_sz
            pg_len = min(page_sz, code_lim - pg_off)
            f.seek(pg_off)
            digest = hashlib.sha256(f.read(pg_len)).digest()
            slot_pos = cd_off + hash_off + pg * hash_size
            sb[slot_pos : slot_pos + hash_size] = digest

        f.seek(cs_off + cd_off)
        f.write(sb[cd_off : cd_off + clen])
        f.flush()

        for pg in dirty_pages:
            pg_off = pg * page_sz
            pg_len = min(page_sz, code_lim - pg_off)
            f.seek(pg_off)
            if bytes(sb[cd_off + hash_off + pg * hash_size : cd_off + hash_off + (pg + 1) * hash_size]) != hashlib.sha256(f.read(pg_len)).digest():
                raise AssertionError(f"{path.name}: page {pg} SHA-256 verification failed!")

        cdhash = hashlib.sha256(sb[cd_off : cd_off + clen]).digest()[:20]
        print(f"  [CS] {path.name}: re-hashed {len(dirty_pages)}x{page_sz // 1024}KiB pages -> cdhash={cdhash.hex()}")
        return cdhash


def patch_dsc_dir(
    dsc_dir: Path,
    cdhash_out: Path | None = None,
    ref_dsc: Path | None = None,
    ipsw_bin: str | None = None,
    narrow_isa_mask: bool = False,
) -> dict[str, str]:
    ipsw = ipsw_bin or os.environ.get("DSC_IPSW") or shutil.which("ipsw") or "/opt/homebrew/bin/ipsw"
    subcaches = _index_subcaches(dsc_dir)
    if not subcaches:
        raise FileNotFoundError(f"No dyld_shared_cache_arm64e* files found in {dsc_dir}")
    ref = ref_dsc if ref_dsc is not None else (dsc_dir / "dyld_shared_cache_arm64e")

    print(f"Patching macOS dyld_shared_cache subcaches in {dsc_dir} (dynamic VA resolution)...")
    dirty_by_file: dict[Path, set[int]] = {}
    meta_by_file = {p: (cs_off, cs_sz) for p, _maps, cs_off, cs_sz in subcaches}
    handles: dict[Path, object] = {}

    def get_fh(p: Path):
        if p not in handles:
            handles[p] = open(p, "r+b")
        return handles[p]

    def mark_dirty(p: Path, foff: int, length: int) -> None:
        s = dirty_by_file.setdefault(p, set())
        for off in range(foff, foff + length, 4096):
            s.add(off)
        s.add(foff + length - 1)

    def patch_u32_va(va: int, exp: int | None, new: int, label: str, bl_ok: bool = False) -> None:
        p, foff = _locate_va(subcaches, va)
        f = get_fh(p)
        f.seek(foff)
        cur = struct.unpack("<I", f.read(4))[0]
        if cur == new:
            pass
        elif (exp is not None and cur == exp) or (bl_ok and (cur & 0xFC000000) == 0x94000000):
            f.seek(foff)
            f.write(struct.pack("<I", new))
        else:
            raise AssertionError(f"{label} @ {va:#x}: unexpected {cur:#010x} (expected {exp})")
        mark_dirty(p, foff, 4)

    try:
        # 1. libsystem_platform.dylib: _OSAtomicFifoEnqueue / Dequeue
        plat_funcs = _disasm_dsc_image(ref, "/usr/lib/system/libsystem_platform.dylib", ipsw)
        for name, words in [
            ("_OSAtomicFifoEnqueue", FIFO_ENQUEUE_WORDS),
            ("_OSAtomicFifoDequeue", FIFO_DEQUEUE_WORDS),
        ]:
            va = plat_funcs[name][0][0]
            p, foff = _locate_va(subcaches, va)
            f = get_fh(p)
            f.seek(foff)
            cur = list(struct.unpack(f"<{len(words)}I", f.read(len(words) * 4)))
            if cur == words:
                print(f"  [SKIP] {name} @ {va:#x} already patched")
            else:
                if (cur[0] & 0x9F00001F) != 0x90000008 or (cur[1] & 0xFFC003FF) != 0x91000108:
                    raise AssertionError(f"Unexpected prologue at {name} ({va:#x}): {cur[0]:#x} {cur[1]:#x}")
                f.seek(foff)
                f.write(struct.pack(f"<{len(words)}I", *words))
                print(f"  [OK] {name:24s} @ {va:#x} ({len(words) * 4} B per-queue spinlock)")
            mark_dirty(p, foff, len(words) * 4)

        # IOSurface + IOGPU selector/type translation is handled uniformly in-kernel
        # (rosetta_cave.c) for both arm64e and x86_64, so subcache .05 stays pristine stock Apple.

        # 2. libobjc.A.dylib + libswiftCore.dylib: narrow 47-bit ISA/FAST_DATA mask
        #    (#0x7ffffffffff8, bits 46..3) -> 43-bit (#0x7fffffffff8, bits 42..3) ONLY for
        #    39/43-bit VA SoCs (e.g. A12 T8020 where TCR_EL1.T0SZ=25/21 puts PAC bits below bit 47).
        #    A12X/A12Z (T8027) runs full 47-bit VA (T0SZ=17, matching A12Z Mac DTK) with NanoZone
        #    at 0x6000_0000_0000 (bits 45..46 set), so narrowing ISA_MASK there corrupts NanoZone
        #    ObjC class pointers (e.g. Geekbench 5 SIGSEGV in libobjc!originalMetaclassOf).
        if narrow_isa_mask:
            for img_path in ("/usr/lib/libobjc.A.dylib", "/usr/lib/swift/libswiftCore.dylib"):
                t_start, t_end = _find_dsc_image_text_range(ref, subcaches, img_path)
                p_img, foff_img = _locate_va(subcaches, t_start)
                t_len = t_end - t_start
                f_img = get_fh(p_img)
                f_img.seek(foff_img)
                buf = bytearray(f_img.read(t_len))
                patched_cnt = 0
                already_cnt = 0
                first_already_off: int | None = None
                for o in range(0, t_len, 4):
                    w = struct.unpack_from("<I", buf, o)[0]
                    op_masked = w & 0x9FFFFC00
                    # Matches 64-bit AND (0x92), ORR/MOV (0xb2), ANDS (0xf2) with N=1, immr=61, imms=43 (#0x7ffffffffff8)
                    if op_masked == 0x927DAC00 and (w >> 24) in (0x92, 0xB2, 0xF2):
                        struct.pack_into("<I", buf, o, w - 0x1000)  # imms 43 -> 39 (#0x7fffffffff8)
                        mark_dirty(p_img, foff_img + o, 4)
                        patched_cnt += 1
                    elif op_masked == 0x927D9C00 and (w >> 24) in (0x92, 0xB2, 0xF2):
                        if first_already_off is None:
                            first_already_off = foff_img + o
                        already_cnt += 1
                if patched_cnt:
                    f_img.seek(foff_img)
                    f_img.write(buf)
                    print(f"  [OK] {Path(img_path).name:24s}: narrowed {patched_cnt} 47-bit ISA_MASK -> 43-bit (#0x7fffffffff8)")
                elif already_cnt:
                    assert first_already_off is not None
                    mark_dirty(p_img, first_already_off, 4)
                    print(f"  [SKIP] {Path(img_path).name:22s}: already 43-bit ({already_cnt} sites)")
                else:
                    raise LookupError(f"Found 0 47-bit ISA_MASK sites in {img_path} ({t_start:#x}..{t_end:#x})")
        else:
            for img_path in ("/usr/lib/libobjc.A.dylib", "/usr/lib/swift/libswiftCore.dylib"):
                t_start, t_end = _find_dsc_image_text_range(ref, subcaches, img_path)
                p_img, foff_img = _locate_va(subcaches, t_start)
                t_len = t_end - t_start
                f_img = get_fh(p_img)
                f_img.seek(foff_img)
                buf = bytearray(f_img.read(t_len))
                restored_cnt = 0
                already47_cnt = 0
                for o in range(0, t_len, 4):
                    w = struct.unpack_from("<I", buf, o)[0]
                    op_masked = w & 0x9FFFFC00
                    if op_masked == 0x927D9C00 and (w >> 24) in (0x92, 0xB2, 0xF2):
                        struct.pack_into("<I", buf, o, w + 0x1000)  # restore imms 39 -> 43 (#0x7ffffffffff8)
                        mark_dirty(p_img, foff_img + o, 4)
                        restored_cnt += 1
                    elif op_masked == 0x927DAC00 and (w >> 24) in (0x92, 0xB2, 0xF2):
                        already47_cnt += 1
                if restored_cnt:
                    f_img.seek(foff_img)
                    f_img.write(buf)
                    print(f"  [OK] {Path(img_path).name:24s}: restored {restored_cnt} 43-bit -> 47-bit ISA_MASK (#0x7ffffffffff8)")
                else:
                    print(f"  [OK] {Path(img_path).name:24s}: stock 47-bit ISA_MASK ({already47_cnt} sites)")

        # 6. SkyLight.framework: _WSInitialize — tolerate missing legacy IOHIDSystem without -virtualonly
        #    so sCGXEventTap[0] = paciza(sHIDContinuation) and CGSMouseStateCreate still initialize.
        ws_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight",
            "_WSInitialize",
            ipsw,
        )
        # Site 1: `tbnz wN, #0x0, <skip_va>` -> literal "IOHIDSystem" -> `cbz wR, <err_va>` => `cbz wR, <skip_va>`
        site1_va = site1_reg = skip_va = None
        for i, (va, text) in enumerate(ws_insns):
            if '"IOHIDSystem"' not in text:
                continue
            for j in range(max(0, i - 20), i):
                m = re.match(r"tbnz\tw\d+,\s*#0x0,\s*(0x[0-9a-fA-F]+)", ws_insns[j][1])
                if m:
                    skip_va = int(m.group(1), 16)
                    break
            if skip_va is None:
                continue
            for k in range(i + 1, min(len(ws_insns), i + 24)):
                m = re.match(r"cbz\tw(\d+),\s*(0x[0-9a-fA-F]+)", ws_insns[k][1])
                if m:
                    reg = int(m.group(1))
                    tgt = int(m.group(2), 16)
                    if tgt == skip_va or tgt > ws_insns[k][0] + 0x200:
                        site1_va = ws_insns[k][0]
                        site1_reg = reg
                        break
            if site1_va is not None:
                break
        if site1_va is None or site1_reg is None or skip_va is None:
            raise LookupError("Could not locate _WSInitialize IOHIDSystem cbz site in SkyLight")
        p_s1, foff_s1 = _locate_va(subcaches, site1_va)
        f_s1 = get_fh(p_s1)
        f_s1.seek(foff_s1)
        cur_s1 = struct.unpack("<I", f_s1.read(4))[0]
        new_s1 = enc_cbz_w(site1_reg, site1_va, skip_va)
        if cur_s1 != new_s1:
            if (cur_s1 & 0xFF00001F) != (0x34000000 | site1_reg):
                raise AssertionError(f"_WSInitialize site1 @ {site1_va:#x}: unexpected {cur_s1:#010x}")
            f_s1.seek(foff_s1)
            f_s1.write(struct.pack("<I", new_s1))
        mark_dirty(p_s1, foff_s1, 4)
        print(f"  [OK] SkyLight _WSInitialize site1  @ {site1_va:#x}: cbz w{site1_reg}, {skip_va:#x} ({new_s1:#010x})")

        # Site 2: right after `_CGXSetStaticCursors` ... `paciza xR; stp xR, xzr, [xD]` (sCGXEventTap[0]),
        #         replace `adrp` (IOHIDSetEventsEnable) with `b _CGSMouseStateCreate_bl`.
        mouse_va = None
        for va, text in ws_insns:
            if re.match(r"bl\t_CGSMouseStateCreate\b", text):
                if mouse_va is not None:
                    raise LookupError("Multiple `bl _CGSMouseStateCreate` calls in _WSInitialize")
                mouse_va = va
        if mouse_va is None:
            raise LookupError("Could not locate `bl _CGSMouseStateCreate` in _WSInitialize")

        site2_hits: list[int] = []
        for i in range(len(ws_insns) - 2):
            if "_CGXSetStaticCursors" not in ws_insns[i][1]:
                continue
            for j in range(i + 1, min(len(ws_insns) - 2, i + 16)):
                m_pac = re.match(r"paciza\t(x\d+)$", ws_insns[j][1])
                if m_pac and ws_insns[j + 1][1].startswith(f"stp\t{m_pac.group(1)}, xzr, [x"):
                    site2_hits.append(ws_insns[j + 2][0])
                    break
        if len(site2_hits) != 1:
            raise LookupError(f"Expected 1 _WSInitialize sCGXEventTap[0] site, found {len(site2_hits)}")
        site2_va = site2_hits[0]
        p_s2, foff_s2 = _locate_va(subcaches, site2_va)
        f_s2 = get_fh(p_s2)
        f_s2.seek(foff_s2)
        cur_s2 = struct.unpack("<I", f_s2.read(4))[0]
        new_s2 = enc_b(site2_va, mouse_va)
        if cur_s2 != new_s2:
            if (cur_s2 & 0x9F000000) != 0x90000000:
                raise AssertionError(f"_WSInitialize site2 @ {site2_va:#x}: unexpected {cur_s2:#010x} (expected adrp)")
            f_s2.seek(foff_s2)
            f_s2.write(struct.pack("<I", new_s2))
        mark_dirty(p_s2, foff_s2, 4)
        print(f"  [OK] SkyLight _WSInitialize site2  @ {site2_va:#x}: b {mouse_va:#x} ({new_s2:#010x})")

        # (Touch coordinate rotation is now performed natively inside hidd by
        #  TouchRotateServiceFilter.plugin, leaving _WSDisplayRenderSpaceReferenceToScreenTransform
        #  100% stock Apple for all 4 orientations, mirrored resolutions, and System AX Keyboard.)

        # Site 3: __EVGSetMouseLocation — when evg == NULL (no legacy IOHIDSystem), SkyLight skips
        #         converting (x, y) to 24.8 fixed point (`fcvtzs w20, d9, #8`) yet still multiplies
        #         by 1/256.0 (0x3f70000000000000) before broadcasting/returning, collapsing the
        #         cursor back to (0, 0) within 2 pointer events. Since evg is always NULL, scale by 1.0.
        evg_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight",
            "__EVGSetMouseLocation",
            ipsw,
        )
        site4_hits = [
            (va, int(m.group(1)))
            for va, text in evg_insns
            if (m := re.match(r"mov\tx(\d+),\s*#0x3f70000000000000$", text))
        ]
        if not site4_hits:
            # Idempotent re-run when ref_dsc itself is already patched: match `mov xR, #1.0`
            # immediately followed by `fmov dN, xR` + `fmul`.
            for idx in range(len(evg_insns) - 2):
                m = re.match(r"mov\tx(\d+),\s*#0x3ff0000000000000$", evg_insns[idx][1])
                if m:
                    r_num = int(m.group(1))
                    if (
                        re.match(rf"fmov\td\d+,\s*x{r_num}$", evg_insns[idx + 1][1])
                        and evg_insns[idx + 2][1].startswith("fmul\t")
                    ):
                        site4_hits.append((evg_insns[idx][0], r_num))
        if len(site4_hits) != 1:
            raise LookupError(f"Expected 1 `mov xR, #0x3f70000000000000` in __EVGSetMouseLocation, found {len(site4_hits)}")
        site4_va, site4_reg = site4_hits[0]
        p_s4, foff_s4 = _locate_va(subcaches, site4_va)
        f_s4 = get_fh(p_s4)
        f_s4.seek(foff_s4)
        cur_s4 = struct.unpack("<I", f_s4.read(4))[0]
        exp_s4 = 0xD2E00000 | (0x3F70 << 5) | site4_reg
        new_s4 = 0xD2E00000 | (0x3FF0 << 5) | site4_reg  # 1.0 (IEEE-754 double)
        if cur_s4 != new_s4:
            if cur_s4 != exp_s4:
                raise AssertionError(f"__EVGSetMouseLocation site4 @ {site4_va:#x}: unexpected {cur_s4:#010x}")
            f_s4.seek(foff_s4)
            f_s4.write(struct.pack("<I", new_s4))
        mark_dirty(p_s4, foff_s4, 4)
        print(f"  [OK] SkyLight __EVGSetMouseLocation @ {site4_va:#x}: mov x{site4_reg}, #1.0 ({new_s4:#010x})")

        # Site 5: DisplayStreamStateMetal::CopyFrame — on G11/G12 GPUs (A12/A13),
        #         -[MTLDevice supportsYCBCRFormats12] is NO, so SkyLight enters the
        #         fallback pixel-format switch (`420f`/`420v`/`444f`/`444v`/`l10r`/`BGRA`).
        #         That switch omits `RGhA` (`kCVPixelFormatType_64RGBAHalf`) and branches
        #         past `ScaleTextureRectToTextureBGRA`, leaving OBS / ScreenCaptureKit
        #         SDR `RGhA` surfaces all-zero even though `QueueEntryMetal` already
        #         allocated the RGBA16Float MTLTexture at `+0x58`. Redirect the default
        #         branch after `BGRA` to the single-plane `ScaleTextureRectToTextureBGRA`
        #         path (`StartCompositeForDisplayStream` is NULL-safe if `+0x58` is nil).
        dsm_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight",
            "__ZN23DisplayStreamStateMetal9CopyFrameEP16CGXDisplayStreamNSt3__110shared_ptrIN2WS8Displays7DisplayEEE",
            ipsw,
        )
        site5_va = site5_draw_va = None
        for i in range(len(dsm_insns) - 8):
            if (
                re.match(r"mov\tw\d+,\s*#0x3072\b", dsm_insns[i][1])
                and re.match(r"movk\tw\d+,\s*#0x6c31,\s*lsl\s*#16\b", dsm_insns[i + 1][1])
                and dsm_insns[i + 2][1].startswith("cmp\t")
                and (m_l10r := re.match(r"b\.eq\t(0x[0-9a-fA-F]+)$", dsm_insns[i + 3][1]))
                and re.match(r"mov\tw\d+,\s*#0x5241\b", dsm_insns[i + 4][1])
                and re.match(r"movk\tw\d+,\s*#0x4247,\s*lsl\s*#16\b", dsm_insns[i + 5][1])
                and dsm_insns[i + 6][1].startswith("cmp\t")
                and (m_bgra := re.match(r"b\.eq\t(0x[0-9a-fA-F]+)$", dsm_insns[i + 7][1]))
                and m_l10r.group(1) == m_bgra.group(1)
                and dsm_insns[i + 8][1].startswith("b\t0x")
            ):
                site5_draw_va = int(m_bgra.group(1), 16)
                site5_va = dsm_insns[i + 8][0]
                break
        if site5_va is None or site5_draw_va is None:
            raise LookupError("Could not locate l10r/BGRA fallback switch in DisplayStreamStateMetal::CopyFrame")
        p_s5, foff_s5 = _locate_va(subcaches, site5_va)
        f_s5 = get_fh(p_s5)
        f_s5.seek(foff_s5)
        cur_s5 = struct.unpack("<I", f_s5.read(4))[0]
        new_s5 = enc_b(site5_va, site5_draw_va)
        if cur_s5 != new_s5:
            if (cur_s5 & 0xFC000000) != 0x14000000:
                raise AssertionError(f"DisplayStreamStateMetal::CopyFrame site5 @ {site5_va:#x}: unexpected {cur_s5:#010x}")
            f_s5.seek(foff_s5)
            f_s5.write(struct.pack("<I", new_s5))
        mark_dirty(p_s5, foff_s5, 4)
        print(f"  [OK] SkyLight DisplayStream RGhA    @ {site5_va:#x}: b {site5_draw_va:#x} ({new_s5:#010x})")

        # 7. TCC.framework: guard NULL service in _tcc_authorization_check_audit_token_with_indirect_object.
        #    When an iPadOS-only HID TCC service name is queried by WindowServer,
        #    _tcc_service_singleton_for_CF_name returns NULL and _tcc_object_encode_to_dictionary
        #    crashes dereferencing [x0, #0x18]. Jump to a 5-instruction cave in the trailing zero
        #    padding of the same subcache's r-x mapping that returns 0 (denied) on NULL without
        #    allocating credentials/options or sending an XPC message.
        tcc_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/TCC.framework/Versions/A/TCC",
            "_tcc_authorization_check_audit_token_with_indirect_object",
            ipsw,
        )
        tcc_site_va = tcc_dst_reg = tcc_epilogue_va = None
        for i in range(len(tcc_insns) - 1):
            if "_tcc_service_singleton_for_CF_name" in tcc_insns[i][1]:
                m_mv = re.match(r"mov\tx(\d+),\s*x0$", tcc_insns[i + 1][1])
                if m_mv:
                    tcc_site_va = tcc_insns[i + 1][0]
                    tcc_dst_reg = int(m_mv.group(1))
                    break
                m_br = re.match(r"b\t(0x[0-9a-fA-F]+)$", tcc_insns[i + 1][1])
                if m_br:
                    cand_va = tcc_insns[i + 1][0]
                    cand_tgt = int(m_br.group(1), 16)
                    p_cand, _ = _locate_va(subcaches, cand_va)
                    c_maps = next(maps for p, maps, _co, _cs in subcaches if p == p_cand)
                    c_a, c_b, c_fo = next((a, b, fo) for a, b, fo in c_maps if a <= cand_va < b)
                    if cand_tgt == c_b - 0x40:
                        fh_c = get_fh(p_cand)
                        fh_c.seek(c_fo + (cand_tgt - c_a))
                        w_first = struct.unpack("<I", fh_c.read(4))[0]
                        if (w_first & 0xFFFFFFE0) == 0xAA0003E0:
                            tcc_site_va = cand_va
                            tcc_dst_reg = w_first & 31
                            break
        for i in range(len(tcc_insns) - 1):
            if tcc_insns[i][1] == "mov\tx0, x19" and tcc_insns[i + 1][1].startswith("ldp\tx29, x30,"):
                tcc_epilogue_va = tcc_insns[i + 1][0]
                break
        if tcc_site_va is None or tcc_dst_reg is None or tcc_epilogue_va is None:
            raise LookupError("Could not locate TCC service check site or epilogue")
        p_tcc, _foff_tcc = _locate_va(subcaches, tcc_site_va)
        tcc_maps = next(maps for p, maps, _co, _cs in subcaches if p == p_tcc)
        rx_a, rx_b, rx_fo = next((a, b, fo) for a, b, fo in tcc_maps if a <= tcc_site_va < b)
        cave_va = rx_b - 0x40
        cave_fo = rx_fo + (cave_va - rx_a)
        orig_mov = 0xAA0003E0 | tcc_dst_reg
        cave_words = [
            orig_mov,                              # mov  xR, x0
            0xB4000040 | tcc_dst_reg,              # cbz  xR, +8
            enc_b(cave_va + 8, tcc_site_va + 4),   # b    ret_normal
            0xD2800000,                            # mov  x0, #0 (denied)
            enc_b(cave_va + 16, tcc_epilogue_va),  # b    epilogue
        ]
        f_tcc = get_fh(p_tcc)
        f_tcc.seek(cave_fo)
        cur_cave = list(struct.unpack(f"<{len(cave_words)}I", f_tcc.read(len(cave_words) * 4)))
        if cur_cave != cave_words:
            if any(w != 0 for w in cur_cave):
                raise AssertionError(f"TCC cave @ {cave_va:#x} in {p_tcc.name} is not zero-initialized")
            f_tcc.seek(cave_fo)
            f_tcc.write(struct.pack(f"<{len(cave_words)}I", *cave_words))
        mark_dirty(p_tcc, cave_fo, len(cave_words) * 4)
        patch_u32_va(tcc_site_va, orig_mov, enc_b(tcc_site_va, cave_va), "TCC null-service guard")
        print(f"  [OK] TCC null-service guard        @ {tcc_site_va:#x} -> cave {cave_va:#x} (epilogue {tcc_epilogue_va:#x})")

        # 8. IOKit.framework: allow handle == 0 (no legacy IOHIDSystem) in IOHID parameter APIs
        #    so NXClickTime / NSEvent.doubleClickInterval and Mouse/Trackpad tracking speed sliders
        #    talk directly to hidd via IOHIDEventSystemClientCopyProperty / SetProperty.
        iokit_img = "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
        copy_insns = _disasm_dsc_func(ref, iokit_img, "_IOHIDCopyHIDParameterFromEventSystem", ipsw)
        set_insns = _disasm_dsc_func(ref, iokit_img, "_IOHIDSetHIDParameterToEventSystem", ipsw)
        setp_insns = _disasm_dsc_func(ref, iokit_img, "_IOHIDSetParameter", ipsw)
        setcf_insns = _disasm_dsc_func(ref, iokit_img, "_IOHIDSetCFTypeParameter", ipsw)

        def _find_ioconn_bypass(
            insns: list[tuple[int, str]], target_sym: str, fn_label: str, cave_tail_off: int
        ) -> tuple[int, int, int]:
            site_va = reg = prop_va = None
            for i in range(1, len(insns)):
                if re.match(r"bl\t_IOConnectGetService\b", insns[i][1]):
                    m_mv = re.match(r"mov\tx0,\s*x(\d+)$", insns[i - 1][1])
                    if m_mv:
                        site_va = insns[i - 1][0]
                        reg = int(m_mv.group(1))
                        break
                    m_br = re.match(r"b\t(0x[0-9a-fA-F]+)$", insns[i - 1][1])
                    if m_br:
                        cand_va = insns[i - 1][0]
                        cand_tgt = int(m_br.group(1), 16)
                        p_cand, _ = _locate_va(subcaches, cand_va)
                        c_maps = next(maps for p, maps, _co, _cs in subcaches if p == p_cand)
                        c_a, c_b, c_fo = next((a, b, fo) for a, b, fo in c_maps if a <= cand_va < b)
                        if cand_tgt == c_b - cave_tail_off:
                            fh_c = get_fh(p_cand)
                            fh_c.seek(c_fo + (cand_tgt - c_a) + 8)
                            w_mov = struct.unpack("<I", fh_c.read(4))[0]
                            if (w_mov & 0xFFE0FFFF) == 0xAA0003E0:
                                site_va = cand_va
                                reg = (w_mov >> 16) & 31
                                break
            for i in range(1, len(insns)):
                if re.match(rf"bl\t{re.escape(target_sym)}\b", insns[i][1]):
                    for j in range(i - 1, max(-1, i - 5), -1):
                        if re.match(r"mov\tx0,\s*x\d+$", insns[j][1]):
                            prop_va = insns[j][0]
                            break
                    if prop_va is not None:
                        break
            if site_va is None or reg is None or prop_va is None:
                raise LookupError(f"Could not locate IOConnectGetService / {target_sym} in {fn_label}")
            return site_va, reg, prop_va

        def _write_cave(p_file: Path, cave_va_addr: int, cave_fo_addr: int, words: list[int], label: str) -> None:
            fh = get_fh(p_file)
            fh.seek(cave_fo_addr)
            cur_w = list(struct.unpack(f"<{len(words)}I", fh.read(len(words) * 4)))
            if cur_w != words:
                if any(w != 0 for w in cur_w):
                    raise AssertionError(f"{label} cave @ {cave_va_addr:#x} in {p_file.name} is not zero-initialized")
                fh.seek(cave_fo_addr)
                fh.write(struct.pack(f"<{len(words)}I", *words))
            mark_dirty(p_file, cave_fo_addr, len(words) * 4)

        copy_site_va, copy_reg, copy_prop_va = _find_ioconn_bypass(
            copy_insns, "_IOHIDEventSystemClientCopyProperty", "_IOHIDCopyHIDParameterFromEventSystem", 0x60
        )
        p_io, _ = _locate_va(subcaches, copy_site_va)
        io_maps = next(maps for p, maps, _co, _cs in subcaches if p == p_io)
        io_rx_a, io_rx_b, io_rx_fo = next((a, b, fo) for a, b, fo in io_maps if a <= copy_site_va < b)

        cave_copy_va = io_rx_b - 0x60
        cave_copy_fo = io_rx_fo + (cave_copy_va - io_rx_a)
        orig_copy_mov = 0xAA0003E0 | (copy_reg << 16)  # mov x0, xR
        _write_cave(
            p_io,
            cave_copy_va,
            cave_copy_fo,
            [
                0x35000040 | copy_reg,                      # cbnz wR, +8
                enc_b(cave_copy_va + 4, copy_prop_va),      # b    copy_prop_va
                orig_copy_mov,                              # mov  x0, xR
                enc_b(cave_copy_va + 12, copy_site_va + 4), # b    bl _IOConnectGetService
            ],
            "IOHIDCopyHIDParameter",
        )
        patch_u32_va(copy_site_va, orig_copy_mov, enc_b(copy_site_va, cave_copy_va), "_IOHIDCopyHIDParameterFromEventSystem")
        print(f"  [OK] IOKit CopyHIDParameter        @ {copy_site_va:#x} -> cave {cave_copy_va:#x} (handle=0 -> {copy_prop_va:#x})")

        set_site_va, set_reg, set_prop_va = _find_ioconn_bypass(
            set_insns, "_IOHIDEventSystemClientSetProperty", "_IOHIDSetHIDParameterToEventSystem", 0x70
        )
        cave_set_va = io_rx_b - 0x70
        cave_set_fo = io_rx_fo + (cave_set_va - io_rx_a)
        orig_set_mov = 0xAA0003E0 | (set_reg << 16)
        _write_cave(
            p_io,
            cave_set_va,
            cave_set_fo,
            [
                0x35000040 | set_reg,                     # cbnz wR, +8
                enc_b(cave_set_va + 4, set_prop_va),      # b    set_prop_va
                orig_set_mov,                             # mov  x0, xR
                enc_b(cave_set_va + 12, set_site_va + 4), # b    bl _IOConnectGetService
            ],
            "IOHIDSetHIDParameter",
        )
        patch_u32_va(set_site_va, orig_set_mov, enc_b(set_site_va, cave_set_va), "_IOHIDSetHIDParameterToEventSystem")
        print(f"  [OK] IOKit SetHIDParameter         @ {set_site_va:#x} -> cave {cave_set_va:#x} (handle=0 -> {set_prop_va:#x})")

        cave_setprop_va = io_rx_b - 0x80
        cave_setprop_fo = io_rx_fo + (cave_setprop_va - io_rx_a)
        setp_bl_va = next(
            (va for va, t in setp_insns if re.match(r"bl\t_IOConnectSetCFProperty\b", t) or t == f"bl\t{cave_setprop_va:#x}"),
            None,
        )
        setcf_b_va = next(
            (va for va, t in setcf_insns if re.match(r"b\t_IOConnectSetCFProperty\b", t) or t == f"b\t{cave_setprop_va:#x}"),
            None,
        )
        if setp_bl_va is None or setcf_b_va is None:
            raise LookupError("Could not locate _IOConnectSetCFProperty calls in _IOHIDSetParameter / _IOHIDSetCFTypeParameter")
        p_sp, fo_sp = _locate_va(subcaches, setp_bl_va)
        p_scf, fo_scf = _locate_va(subcaches, setcf_b_va)
        fh_io = get_fh(p_sp)
        fh_io.seek(fo_sp)
        cur_sp = struct.unpack("<I", fh_io.read(4))[0]
        fh_io.seek(fo_scf)
        cur_scf = struct.unpack("<I", fh_io.read(4))[0]
        want_sp = enc_bl(setp_bl_va, cave_setprop_va)
        want_scf = enc_b(setcf_b_va, cave_setprop_va)
        if cur_sp == want_sp and cur_scf == want_scf:
            fh_io.seek(cave_setprop_fo + 8)
            ioconn_setprop_va = _decode_branch26_target(cave_setprop_va + 8, struct.unpack("<I", fh_io.read(4))[0])
        else:
            if (cur_sp & 0xFC000000) != 0x94000000 or (cur_scf & 0xFC000000) != 0x14000000:
                raise AssertionError(f"Unexpected _IOConnectSetCFProperty insns: {cur_sp:#010x} / {cur_scf:#010x}")
            ioconn_setprop_va = _decode_branch26_target(setp_bl_va, cur_sp)
            if _decode_branch26_target(setcf_b_va, cur_scf) != ioconn_setprop_va:
                raise AssertionError("Mismatched _IOConnectSetCFProperty target VAs")
        _write_cave(
            p_io,
            cave_setprop_va,
            cave_setprop_fo,
            [
                0x35000040,                                    # cbnz w0, +8
                0xD65F03C0,                                    # ret  (w0==0 -> KERN_SUCCESS)
                enc_b(cave_setprop_va + 8, ioconn_setprop_va), # b    _IOConnectSetCFProperty
            ],
            "IOConnectSetCFProperty null-handle",
        )
        patch_u32_va(setp_bl_va, enc_bl(setp_bl_va, ioconn_setprop_va), want_sp, "_IOHIDSetParameter")
        patch_u32_va(setcf_b_va, enc_b(setcf_b_va, ioconn_setprop_va), want_scf, "_IOHIDSetCFTypeParameter")
        print(f"  [OK] IOKit SetParameter null-guard @ {setp_bl_va:#x} & {setcf_b_va:#x} -> cave {cave_setprop_va:#x}")

        # 9. CoreBrightness.framework (subcache .15): -[KeyboardBacklight builtIn] -> return 1 (YES)
        #    Magic Keyboard backlight (IOAccessoryIDBusHIDDevice 0x5ac:0x26e) lacks the Mac-only
        #    "Built-In" IORegistry property, hiding Keyboard Backlight in System Settings -> Keyboard.
        kb_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/CoreBrightness.framework/Versions/A/CoreBrightness",
            "-[KeyboardBacklight builtIn]",
            ipsw,
        )
        kb_va = kb_insns[0][0]
        p_kb, foff_kb = _locate_va(subcaches, kb_va)
        f_kb = get_fh(p_kb)
        f_kb.seek(foff_kb)
        kb_w0, kb_w1 = struct.unpack("<II", f_kb.read(8))
        kb_new = (0x52800020, 0xD65F03C0)  # mov w0, #1; ret
        if (kb_w0, kb_w1) != kb_new:
            if (kb_w0 & 0x9F000000) != 0x90000000 or (kb_w1 & 0xFFC00000) != 0xB9800000:
                raise AssertionError(f"-[KeyboardBacklight builtIn] @ {kb_va:#x}: unexpected {kb_w0:#010x} {kb_w1:#010x}")
            f_kb.seek(foff_kb)
            f_kb.write(struct.pack("<II", *kb_new))
        mark_dirty(p_kb, foff_kb, 8)
        print(f"  [OK] CoreBrightness KB builtIn=1   @ {kb_va:#x} ({p_kb.name})")

        # 10. PhotoLibraryServicesCore.framework (subcache .13): use native hardware ASTC
        #     thumbnails (MTLPixelFormatASTC_4x4_LDR = 204) instead of macOS BC7 (152), which
        #     AGXA12/A13 lack and which aborts Photos.app in validateWithDevice:.
        plsc_img = "/System/Library/PrivateFrameworks/PhotoLibraryServicesCore.framework/Versions/A/PhotoLibraryServicesCore"
        astc_insns = _disasm_dsc_func(ref, plsc_img, "_PLDeviceSupportsASTC", ipsw)
        astc_va = astc_insns[0][0]
        patch_u32_va(astc_va, 0x52800000, 0x52800020, "_PLDeviceSupportsASTC")

        cfg_insns = _disasm_dsc_func(
            ref,
            plsc_img,
            "___51+[PLDeviceConfiguration defaultDeviceConfiguration]_block_invoke",
            ipsw,
        )
        cfg_mov_va = None
        for i in range(len(cfg_insns) - 1):
            if cfg_insns[i][1] in ("mov\tw3, #0x0", "mov\tw3, #0x1") and cfg_insns[i + 1][1].startswith("bl\t"):
                cfg_mov_va = cfg_insns[i][0]
                break
        if cfg_mov_va is None:
            raise LookupError("Could not locate supportsASTC mov w3, #0 in defaultDeviceConfiguration")
        patch_u32_va(cfg_mov_va, 0x52800003, 0x52800023, "PLDeviceConfiguration supportsASTC")

        thumb_insns = _disasm_dsc_func(
            ref,
            plsc_img,
            "+[PLThumbnailManagerCore supportedThumbnailFormatIDsForDeviceConfiguration:]",
            ipsw,
        )
        thumb_va_map = {va: text for va, text in thumb_insns}
        thumb_site_va = None
        thumb_astc_va = None
        thumb_orig_w = None
        for i, (va, text) in enumerate(thumb_insns):
            m_cbz = re.match(r"cbz\tw0,\s*(0x[0-9a-fA-F]+)$", text)
            if m_cbz:
                pad_check_va = int(m_cbz.group(1), 16)
                cand_astc_va = pad_check_va + 12
                if (
                    thumb_va_map.get(pad_check_va + 8, "").startswith("tbz\tw0, #0x0,")
                    and thumb_va_map.get(cand_astc_va, "").startswith("adrp\tx20,")
                ):
                    thumb_site_va = va
                    thumb_astc_va = cand_astc_va
                    thumb_orig_w = enc_cbz_w(0, va, pad_check_va)
                    break
            m_b = re.match(r"b\t(0x[0-9a-fA-F]+)$", text)
            if m_b and i > 0 and thumb_insns[i - 1][1].startswith("bl\t"):
                cand_astc_va = int(m_b.group(1), 16)
                if (
                    thumb_va_map.get(cand_astc_va - 4, "").startswith("tbz\tw0, #0x0,")
                    and thumb_va_map.get(cand_astc_va, "").startswith("adrp\tx20,")
                ):
                    thumb_site_va = va
                    thumb_astc_va = cand_astc_va
                    thumb_orig_w = enc_b(va, cand_astc_va)
                    break
        if thumb_site_va is None or thumb_astc_va is None or thumb_orig_w is None:
            raise LookupError("Could not locate isMac->isPad ASTC branch in supportedThumbnailFormatIDsForDeviceConfiguration:")
        patch_u32_va(
            thumb_site_va,
            thumb_orig_w,
            enc_b(thumb_site_va, thumb_astc_va),
            "PLThumbnailManagerCore ASTC formats",
        )
        p_plsc, _ = _locate_va(subcaches, thumb_site_va)
        print(
            f"  [OK] PhotoLibraryServicesCore ASTC @ {astc_va:#x}, {cfg_mov_va:#x}, "
            f"{thumb_site_va:#x}->{thumb_astc_va:#x} ({p_plsc.name})"
        )

        # 11. AirPlaySupport.framework: disable 4K60 4:4:4 ('xf44') default on A12/A13.
        #     A12Z VCPRealtimeEncoder rejects 'xf44' with err=-12904, causing black screen on Apple TV.
        aps_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/AirPlaySupport.framework/Versions/A/AirPlaySupport",
            "___APSHas4K60444SenderSupport_block_invoke",
            ipsw,
        )
        aps_mov_va = None
        for i in range(len(aps_insns) - 1):
            if (
                aps_insns[i][1] in ("mov\tw2, #0x1", "mov\tw2, #0x0")
                and "_APSSettingsGetIntWithOverrideAndDefault" in aps_insns[i + 1][1]
            ):
                aps_mov_va = aps_insns[i][0]
                break
        if aps_mov_va is None:
            raise LookupError("Could not locate `mov w2, #0x1` in ___APSHas4K60444SenderSupport_block_invoke")
        patch_u32_va(aps_mov_va, 0x52800022, 0x52800002, "AirPlaySupport disable 4K60 4:4:4")
        p_aps, _ = _locate_va(subcaches, aps_mov_va)
        print(f"  [OK] AirPlaySupport 444=0          @ {aps_mov_va:#x} ({p_aps.name})")

        # 11b. AVConference.framework (subcache .17): stop -[VCHardwareSettingsMac addPixelFormat]
        #      from advertising 4:4:4 pixel formats ('444v', '444f', 'xf44', 'x444') on A12Z.
        #      Keeps 4:2:0 ('420v', '420f') and 10-bit 4:2:0 ('x420'), then branches straight
        #      to epilogue so AVCMediaStreamNegotiator negotiates 4:2:0 instead of 'xf44'.
        avc_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/AVConference.framework/Versions/A/AVConference",
            "-[VCHardwareSettingsMac addPixelFormat]",
            ipsw,
        )
        avc_site_va = avc_epi_va = None
        for i in range(len(avc_insns) - 6):
            m_cbz = re.match(r"cbz\tw0,\s*(0x[0-9a-fA-F]+)$", avc_insns[i][1])
            if not m_cbz:
                continue
            cand_epi = int(m_cbz.group(1), 16)
            # Right after cbz w0, epilogue is the first 4-insn block adding 'x420':
            #   ldr x0, [x19, x20]; adrp x2, ...; add x2, x2, ...; bl addObject:
            # Patch the 5th insn (start of '444v' block) to branch straight to cand_epi.
            if (
                avc_insns[i + 1][1].startswith("ldr\tx0,")
                and avc_insns[i + 4][1].startswith("bl\t")
                and (avc_insns[i + 5][1].startswith("ldr\tx0,") or avc_insns[i + 5][1].startswith("b\t"))
            ):
                avc_site_va = avc_insns[i + 5][0]
                avc_epi_va = cand_epi
                break
        if avc_site_va is None or avc_epi_va is None:
            raise LookupError("Could not locate 4:4:4 pixelFormat block in -[VCHardwareSettingsMac addPixelFormat]")
        p_avc, foff_avc = _locate_va(subcaches, avc_site_va)
        fh_avc = get_fh(p_avc)
        fh_avc.seek(foff_avc)
        cur_avc_w = struct.unpack("<I", fh_avc.read(4))[0]
        want_avc_b = enc_b(avc_site_va, avc_epi_va)
        if cur_avc_w != want_avc_b:
            # Verify displaced instruction is `ldr x0, [x19, x20]` (0xf8746a60) or similar ldr x0
            if (cur_avc_w & 0xFFE00C1F) != 0xF8600800 and (cur_avc_w & 0xFFC0001F) != 0xF9400000:
                raise AssertionError(f"AVConference addPixelFormat @ {avc_site_va:#x}: unexpected {cur_avc_w:#010x}")
            fh_avc.seek(foff_avc)
            fh_avc.write(struct.pack("<I", want_avc_b))
        mark_dirty(p_avc, foff_avc, 4)
        print(f"  [OK] AVConference skip 444 pixfmts @ {avc_site_va:#x} -> {avc_epi_va:#x} ({p_avc.name})")

        # 11c. MediaToolbox.framework (subcache .07): disable hardcoded 4:4:4 encoder capability
        #      flags so FigVirtualDisplayProcessor never requests 'xf44' on A12Z AppleAVE2.
        mt_img = "/System/Library/Frameworks/MediaToolbox.framework/Versions/A/MediaToolbox"
        for mt_sym in ("_FVDUtilsH264EncoderSupports444", "_FVDUtilsHEVCEncoderSupports44410"):
            mt_insns = _disasm_dsc_func(ref, mt_img, mt_sym, ipsw)
            if not mt_insns or mt_insns[0][1] not in ("mov\tw0, #0x1", "mov\tw0, #0x0"):
                raise LookupError(f"Unexpected prologue in {mt_sym}: {mt_insns[:2]}")
            patch_u32_va(mt_insns[0][0], 0x52800020, 0x52800000, f"MediaToolbox {mt_sym}=0")
            p_mt, _ = _locate_va(subcaches, mt_insns[0][0])
            print(f"  [OK] MediaToolbox {mt_sym}=0 @ {mt_insns[0][0]:#x} ({p_mt.name})")

        # 13. Espresso.framework: ensure CPU fallback bit (0x1) is enabled in E5RT compute
        #     device masks so strict ANE-only (0x4) MIL models (TextRecognition OCR) fall back
        #     cleanly for H13+ ops unsupported on A12Z H11 ANE instead of failing with Code 2.
        esp_insns = _disasm_dsc_func(
            ref,
            "/System/Library/PrivateFrameworks/Espresso.framework/Versions/A/Espresso",
            "_e5rt_e5_compiler_options_set_compute_device_types_mask",
            ipsw,
        )
        esp_site_va = None
        for i in range(len(esp_insns) - 1):
            if esp_insns[i][1] == "mov\tx8, sp" and (
                esp_insns[i + 1][1] == "stp\tx1, x16, [sp]" or esp_insns[i + 1][1].startswith("b\t0x")
            ):
                esp_site_va = esp_insns[i + 1][0]
                break
        if esp_site_va is None:
            raise LookupError("Could not locate `stp x1, x16, [sp]` in _e5rt_e5_compiler_options_set_compute_device_types_mask")
        p_esp, _ = _locate_va(subcaches, esp_site_va)
        esp_maps = next(maps for p, maps, _co, _cs in subcaches if p == p_esp)
        esp_rx_a, esp_rx_b, esp_rx_fo = next((a, b, fo) for a, b, fo in esp_maps if a <= esp_site_va < b)
        cave_esp_va = esp_rx_b - 0x40
        cave_esp_fo = esp_rx_fo + (cave_esp_va - esp_rx_a)
        _write_cave(
            p_esp,
            cave_esp_va,
            cave_esp_fo,
            [
                0x34000041,                             # cbz  w1, +8
                0x32000021,                             # orr  w1, w1, #1  (allow CPU fallback on H11)
                0xA90043E1,                             # stp  x1, x16, [sp]
                enc_b(cave_esp_va + 12, esp_site_va + 4),
            ],
            "Espresso E5RT H11 CPU fallback",
        )
        patch_u32_va(esp_site_va, 0xA90043E1, enc_b(esp_site_va, cave_esp_va), "Espresso E5RT compute mask")
        print(f"  [OK] Espresso E5RT H11 fallback    @ {esp_site_va:#x} -> cave {cave_esp_va:#x} ({p_esp.name})")
    finally:
        for fh in handles.values():
            fh.close()

    res: dict[str, str] = {}
    for p in sorted(dirty_by_file):
        cs_off, cs_sz = meta_by_file[p]
        h = _update_subcache_codesign(p, cs_off, cs_sz, dirty_by_file[p])
        os.chmod(p, 0o755)
        res[p.name] = h.hex()

    out_file = cdhash_out or (dsc_dir / "patched_dsc_cdhashes.txt")
    out_file.write_text("\n".join(f"{h} {n}" for n, h in res.items()) + "\n")
    print(f"Wrote updated subcache cdhashes -> {out_file}")
    return res


def main() -> None:
    ap = argparse.ArgumentParser(description="Dynamically patch macOS DSC subcaches in-place")
    ap.add_argument("dsc_dir", type=Path, help="Directory containing staged dyld_shared_cache_arm64e.*")
    ap.add_argument("--ref-dsc", type=Path, default=None, help="Full reference DSC (for --minimal-test subsets)")
    ap.add_argument("--cdhash-out", type=Path, default=None, help="Output file for updated 20-byte hex cdhashes")
    ap.add_argument("--narrow-isa-mask", action="store_true", help="Narrow 47-bit ISA_MASK -> 43-bit (for 39/43-bit T0SZ SoCs only)")
    args = ap.parse_args()
    patch_dsc_dir(args.dsc_dir, args.cdhash_out, ref_dsc=args.ref_dsc, narrow_isa_mask=args.narrow_isa_mask)


if __name__ == "__main__":
    main()
