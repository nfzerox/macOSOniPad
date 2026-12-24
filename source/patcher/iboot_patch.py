"""iBSS / iBEC binary patcher for Apple Silicon iPad mBoot-20457 (iPadOS) & iBoot-11881 (22G100).

Patches:
  1. image4_validate_property_callback -> `mov w0, #0; ret` (accepts modified DT/TC/KC/FW IMG4s
     while keeping real IM4M structural validation intact).
  2. (iBEC mode) Bounds-safe boot-args injection into the non-ramdisk default boot-args path
     (`x21 = start`, `x24 = x21 + len + 1`), bypassing NVRAM and allowed-boot-args filtering.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

PACIBSP = 0xD503237F
MOV_W0_0 = 0x52800000
RET = 0xD65F03C0


@dataclass
class IBootPatchReport:
    img4_cb_off: int
    bootargs_site_off: int | None
    bootargs_cave_off: int | None
    bootargs: str | None
    stick_fsboot_patches: dict[str, int] | None = None


def _find_ekey_callback(buf: bytearray) -> int:
    """Locate image4_validate_property_callback via the 'EKEY' (0x454B4559) anchor."""
    n = len(buf) // 4
    words = struct.unpack_from(f"<{n}I", buf, 0)
    ekey_off = None
    for i in range(n - 1):
        w0, w1 = words[i], words[i + 1]
        # movz wN, #0x4559 ; movk wN, #0x454b, lsl #16
        if (w0 & 0xFFFFFFE0) == 0x5288AB20 and (w1 & 0xFFFFFFE0) == 0x72A8A960:
            if (w0 & 0x1F) == (w1 & 0x1F):
                ekey_off = i * 4
                break
    if ekey_off is None:
        raise LookupError("Could not find 'EKEY' immediate sequence in iBoot binary")

    # Walk back up to 0x400 instructions to the enclosing pacibsp prologue
    for back in range(1, 0x400):
        idx = (ekey_off // 4) - back
        if idx < 0:
            break
        if words[idx] == PACIBSP:
            return idx * 4
    raise LookupError(f"Found EKEY at {ekey_off:#x} but no preceding pacibsp prologue")


def _find_zero_cave(buf: bytearray, size: int, min_off: int = 0x100000, max_off: int | None = 0x150000) -> int:
    need = ((size + 15) // 16) * 16
    guard = 0x20
    # Strictly prefer mapped .rodata/.cstring region (0x100000..0x150000) rather than
    # trailing metadata/BSS/signature padding near EOF (which breaks iBoot startup on T8027).
    ranges = [(min_off, min(len(buf), max_off))] if max_off is not None else []
    ranges.append((min_off, len(buf)))
    for lo, hi in ranges:
        pos = ((hi - 16) // 16) * 16
        while pos > lo:
            if buf[pos : pos + 16] == b"\x00" * 16:
                end = pos + 16
                while pos > lo and buf[pos - 16 : pos] == b"\x00" * 16:
                    pos -= 16
                if end - pos >= need + 2 * guard:
                    return ((pos + guard + 15) // 16) * 16
            pos -= 16
    raise RuntimeError(f"No {size}-byte zero cave found in iBoot image")


def _encode_adrp(pc: int, target: int, rd: int) -> int:
    delta_pages = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    if not (-(1 << 20) <= delta_pages < (1 << 20)):
        raise ValueError(f"ADRP target {target:#x} out of range from {pc:#x}")
    immlo = delta_pages & 0x3
    immhi = (delta_pages >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_add_imm(rd: int, rn: int, imm12: int) -> int:
    if not (0 <= imm12 < 0x1000):
        raise ValueError(f"ADD imm12 {imm12:#x} out of range")
    return 0x91000000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rd & 0x1F)


def _find_mboot_default_bootargs_site(buf: bytearray) -> tuple[int, int, int]:
    """Locate the non-ramdisk default boot-args load in mBoot:
        adrp xR, #empty_str_page
        add  xR, xR, #empty_str_off   (pointing to NUL byte "")
        add  xE, xR, #1
        b    #snprintf_target
    Register-agnostic across T8020/T8027/T8030 (e.g. x21/x24 on A12Z, x25/x22 on A13).
    Returns (site_off, str_reg, end_reg).
    """
    rd_off = buf.find(b"rd=md0\x00")
    if rd_off == -1:
        raise LookupError("'rd=md0' string not found in iBEC")

    n = len(buf) // 4
    words = struct.unpack_from(f"<{n}I", buf, 0)

    # Locate the ADRP+ADD referencing rd=md0
    rd_page, rd_lo = rd_off & ~0xFFF, rd_off & 0xFFF
    rd_xref = None
    for i in range(n - 4):
        w = words[i]
        if (w & 0x9F000000) == 0x90000000:
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = i * 4
            if (pc & ~0xFFF) + (imm << 12) == rd_page:
                reg = w & 0x1F
                w2 = words[i + 1]
                if (w2 & 0xFFC003E0) == (0x91000000 | (reg << 5)) and ((w2 >> 10) & 0xFFF) == rd_lo:
                    rd_xref = pc
                    break
    if rd_xref is None:
        raise LookupError("Could not locate ADRP+ADD xref to 'rd=md0' in iBEC")

    # Search forward up to +0x200 bytes for: adrp xR, ... ; add xR, xR, #... ; add xE, xR, #1 ; b ...
    start_idx = rd_xref // 4
    for i in range(start_idx, min(n - 4, start_idx + 0x100)):
        w0, w1, w2, w3 = words[i : i + 4]
        if (w0 & 0x9F000000) != 0x90000000:
            continue
        r_str = w0 & 0x1F
        if (w1 & 0xFFC003FF) != (0x91000000 | (r_str << 5) | r_str):
            continue
        if (w2 & 0xFFFFFFE0) != (0x91000400 | (r_str << 5)):
            continue
        r_end = w2 & 0x1F
        is_b = (w3 & 0xFC000000) == 0x14000000
        if is_b and r_str >= 19 and r_end >= 19:
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = i * 4
            target = (pc & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            if target < len(buf) and buf[target] == 0:
                return pc, r_str, r_end
    raise LookupError(f"Could not find bounds-safe default boot-args site after rd=md0 ({rd_xref:#x})")


def _encode_b(pc: int, target: int) -> int:
    delta = target - pc
    if delta % 4 != 0:
        raise ValueError(f"Unaligned branch target {target:#x} from {pc:#x}")
    imm26 = delta // 4
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f"Branch target {target:#x} out of range from {pc:#x}")
    return 0x14000000 | (imm26 & 0x3FFFFFF)


def _encode_b_cond(pc: int, target: int, cond: int) -> int:
    delta = target - pc
    if delta % 4 != 0:
        raise ValueError(f"Unaligned cond branch target {target:#x} from {pc:#x}")
    imm19 = delta // 4
    if not (-(1 << 18) <= imm19 < (1 << 18)):
        raise ValueError(f"Cond branch target {target:#x} out of range from {pc:#x}")
    return 0x54000000 | ((imm19 & 0x7FFFF) << 5) | (cond & 0xF)


def _find_adrp_add_xrefs(buf: bytearray, target_off: int, start: int = 0, end: int | None = None) -> list[int]:
    if end is None:
        end = len(buf)
    t_page, t_lo = target_off & ~0xFFF, target_off & 0xFFF
    n = end // 4
    words = struct.unpack_from(f"<{n}I", buf, 0)
    hits: list[int] = []
    for i in range(start // 4, n - 1):
        w = words[i]
        if (w & 0x9F000000) == 0x90000000:
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            pc = i * 4
            if (pc & ~0xFFF) + (imm << 12) == t_page:
                reg = w & 0x1F
                w2 = words[i + 1]
                if (w2 & 0xFFC003E0) == (0x91000000 | (reg << 5)) and ((w2 >> 10) & 0xFFF) == t_lo:
                    hits.append(pc)
    return hits


def _detect_iboot_base(buf: bytearray) -> int:
    """Detect iBoot-11881 load VA by matching self-referencing string pointers in the command table."""
    fs_off = buf.find(b"fsboot\x00")
    while fs_off != -1:
        # Look for two identical consecutive 64-bit VAs whose low 20 bits match fs_off
        for off in range(0x100000, len(buf) - 0x28, 8):
            v0, v1 = struct.unpack_from("<QQ", buf, off)
            if v0 == v1 and v0 > 0x100000000 and ((v0 - fs_off) & 0xFFF) == 0:
                base = v0 - fs_off
                # Verify +0x20 points to a pacibsp function inside the image
                fn_va = struct.unpack_from("<Q", buf, off + 0x20)[0]
                fn_off = fn_va - base
                if 0 <= fn_off < len(buf) - 4 and struct.unpack_from("<I", buf, fn_off)[0] == PACIBSP:
                    return base
        fs_off = buf.find(b"fsboot\x00", fs_off + 1)
    raise LookupError("Could not detect iBoot base VA from command table")


def _find_cmd_func(buf: bytearray, base: int, cmd_name: bytes) -> int:
    pos = 0
    while True:
        idx = buf.find(cmd_name + b"\x00", pos)
        if idx == -1:
            break
        packed = struct.pack("<QQ", base + idx, base + idx)
        tbl = buf.find(packed, 0x100000)
        if tbl != -1 and tbl + 0x28 <= len(buf):
            fn_va = struct.unpack_from("<Q", buf, tbl + 0x20)[0]
            fn_off = fn_va - base
            if 0 <= fn_off < len(buf) - 4 and struct.unpack_from("<I", buf, fn_off)[0] == PACIBSP:
                return fn_off
        pos = idx + 1
    raise LookupError(f"Could not locate command handler for {cmd_name!r}")


def _apply_stick_fsboot_patches(buf: bytearray) -> dict[str, int]:
    """Patch iBoot-11881 (22G100) iBSS for standalone RP2350 NVMe fsboot of macOS.

    1. Redirect Recovery `bootx` directly to `do_fsboot` (PAC-safe pre-prologue tail branch).
    2. Bypass the early boot-reason check inside `do_fsboot` (keeps diagnostics flag clear).
    3. Inside `load_boot_objects`: skip `sepfw-path`/`seppatches-path` and `roothash-path`
       so only coprocessor FWs (GFX/SIO/AOP/ISP/AVE/ANE), DeviceTree, TrustCache, and
       KernelCache are loaded from NVMe Preboot.
    4. Reverse the APFS `nx_fs_oid[]` role scan in `apfs_open_volume_by_role` (99 -> 0 instead
       of 0 -> 99) so `apfs_mount` (role 0x10 Preboot) mounts our macOS `Preboot` volume
       instead of stock iPadOS `Preboot` (leaving stock iPadOS 100% untouched).
    """
    base = _detect_iboot_base(buf)
    do_bootx = _find_cmd_func(buf, base, b"bootx")
    do_fsboot = _find_cmd_func(buf, base, b"fsboot")
    patches: dict[str, int] = {}

    # 1. do_bootx -> b do_fsboot
    struct.pack_into("<I", buf, do_bootx, _encode_b(do_bootx, do_fsboot))
    patches["bootx_to_fsboot"] = do_bootx

    # 2. do_fsboot early boot-reason gate: find `tbnz w0, #0, #target` followed by `bl`
    gate_off = None
    for off in range(do_fsboot, do_fsboot + 0x100, 4):
        w0, w1 = struct.unpack_from("<II", buf, off)
        # tbnz w0, #0, #imm14 (0x37000000 | (imm14 << 5) | 0)
        if (w0 & 0xFFF8001F) == 0x37000000 and (w1 & 0xFC000000) == 0x94000000:
            imm14 = (w0 >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            tgt = off + imm14 * 4
            if off < tgt < do_fsboot + 0x180:
                struct.pack_into("<I", buf, off + 4, _encode_b(off + 4, tgt))
                gate_off = off + 4
                break
    if gate_off is None:
        raise LookupError("Could not locate early boot-reason gate in do_fsboot")
    patches["fsboot_boot_reason_gate"] = gate_off

    # 3. Locate load_boot_objects: call right after `>Mfs` (0x3e4d6673) breadcrumb in do_fsboot
    load_objs = None
    for off in range(do_fsboot, do_fsboot + 0x260, 4):
        w0, w1 = struct.unpack_from("<II", buf, off)
        if w0 == 0x528CCE60 and w1 == 0x72A7C9A0:  # mov w0, #0x6673; movk w0, #0x3e4d, lsl #16
            # Next two bls are breadcrumb() then load_boot_objects()
            bls = []
            for scan in range(off + 8, off + 0x30, 4):
                ws = struct.unpack_from("<I", buf, scan)[0]
                if (ws & 0xFC000000) == 0x94000000:
                    imm = ws & 0x3FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    bls.append(scan + imm * 4)
            if len(bls) >= 2:
                load_objs = bls[1]
                break
    if load_objs is None or struct.unpack_from("<I", buf, load_objs)[0] != PACIBSP:
        raise LookupError("Could not locate load_boot_objects from do_fsboot")

    # 3a. Skip SEP loading: `tbnz w0, #0, #skip_sep` just before `'boot-ramdisk'` xref
    ramdisk_str = buf.find(b"boot-ramdisk\x00")
    ramdisk_xrefs = _find_adrp_add_xrefs(buf, ramdisk_str, load_objs, load_objs + 0x500)
    if not ramdisk_xrefs:
        raise LookupError("Could not locate 'boot-ramdisk' xref in load_boot_objects")
    skip_sep_tgt = ramdisk_xrefs[0]
    sep_branch_off = None
    for off in range(skip_sep_tgt - 0x40, skip_sep_tgt, 4):
        w = struct.unpack_from("<I", buf, off)[0]
        if (w & 0xFFF8001F) == 0x37000000:  # tbnz w0, #0, #imm14
            imm14 = (w >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            if off + imm14 * 4 == skip_sep_tgt:
                struct.pack_into("<I", buf, off, _encode_b(off, skip_sep_tgt))
                sep_branch_off = off
                break
    if sep_branch_off is None:
        raise LookupError("Could not locate SEP skip branch in load_boot_objects")
    patches["fsboot_skip_sep"] = sep_branch_off

    # 3b. Skip roothash-path loading: branch from `'roothash-path'` xref straight to `'tc-path'` xref
    rh_str = buf.find(b"roothash-path\x00")
    tc_str = buf.find(b"tc-path\x00")
    rh_xrefs = _find_adrp_add_xrefs(buf, rh_str, load_objs, load_objs + 0x500)
    tc_xrefs = _find_adrp_add_xrefs(buf, tc_str, load_objs, load_objs + 0x500)
    if not rh_xrefs or not tc_xrefs or tc_xrefs[0] <= rh_xrefs[0]:
        raise LookupError("Could not locate roothash-path / tc-path xrefs in load_boot_objects")
    struct.pack_into("<I", buf, rh_xrefs[0], _encode_b(rh_xrefs[0], tc_xrefs[0]))
    patches["fsboot_skip_roothash"] = rh_xrefs[0]

    # 4. Mount our macOS `Preboot` volume (`disk1s15`, which has APFS role 0x0 to avoid
    #    colliding with stock iPadOS's singleton Preboot role 0x10 on `disk1s5`):
    #    (a) In `apfs_mount`, redirect the default `flags == 0` branch from
    #        `apfs_open_volume_by_role(0x10)` to `apfs_open_volume_by_name("Preboot")`.
    #    (b) In `apfs_open_volume_by_name`, reverse the `nx_fs_oid[]` scan (slot 99 -> 0)
    #        so our macOS `Preboot` (higher slot) is always selected ahead of stock iPadOS
    #        `Preboot` (slot 4), leaving stock iPadOS 100% untouched.
    upd_str = buf.find(b"Update\x00Recovery\x00Hardware\x00")
    if upd_str == -1:
        raise LookupError("Could not locate APFS volume name table ('Update/Recovery/Hardware')")
    upd_xrefs = _find_adrp_add_xrefs(buf, upd_str)
    if not upd_xrefs:
        raise LookupError("Could not locate apfs_mount xref to 'Update'")
    upd_xref = upd_xrefs[0]

    # Locate the `bl; mov w4, #0x10; bl <by_role>` block right before `Update` xref
    role_site = None
    for off in range(upd_xref - 0x20, upd_xref, 4):
        w0, w1, w2 = struct.unpack_from("<III", buf, off)
        if (w0 & 0xFC000000) == 0x94000000 and w1 == 0x52800204 and (w2 & 0xFC000000) == 0x94000000:
            role_site = off
            break
    if role_site is None:
        raise LookupError("Could not locate default Preboot role branch in apfs_mount")

    # Locate the shared `x7 = 0xff668; x6 = x4 + 9; bl; mov x5, x4; bl <apfs_open_volume_by_name>` tail
    hw_str = upd_str + len(b"Update\x00Recovery\x00")
    hw_xrefs = _find_adrp_add_xrefs(buf, hw_str, upd_xref, upd_xref + 0x50)
    if not hw_xrefs:
        raise LookupError("Could not locate 'Hardware' xref in apfs_mount")
    by_name_tail = hw_xrefs[0] + 8  # adrp x7, 0xff000; add x7, x7, #0x668; add x6, x4, #9; ...
    apfs_name_fn = None
    for scan in range(by_name_tail, by_name_tail + 0x24, 4):
        w0, w1 = struct.unpack_from("<II", buf, scan)
        if w0 == 0xAA0403E5 and (w1 & 0xFC000000) == 0x94000000:  # mov x5, x4; bl <apfs_open_volume_by_name>
            imm = w1 & 0x3FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            apfs_name_fn = (scan + 4) + imm * 4
            break
    if apfs_name_fn is None or struct.unpack_from("<I", buf, apfs_name_fn)[0] != PACIBSP:
        raise LookupError("Could not locate apfs_open_volume_by_name from apfs_mount")

    # Place "Preboot\0\0" (9 bytes, matching `add x6, x4, #9` bounds check) in .rodata zero cave
    preboot_cave = _find_zero_cave(buf, 16)
    buf[preboot_cave : preboot_cave + 9] = b"Preboot\x00\x00"
    struct.pack_into(
        "<III",
        buf,
        role_site,
        _encode_adrp(role_site, preboot_cave, 4),
        _encode_add_imm(4, 4, preboot_cave & 0xFFF),
        _encode_b(role_site + 8, by_name_tail),
    )
    patches["apfs_mount_preboot_by_name"] = role_site

    # Reverse `nx_fs_oid[]` scan in `apfs_open_volume_by_name` (register x23: slot 99 -> 0)
    init_off = None
    for off in range(apfs_name_fn, apfs_name_fn + 0x100, 4):
        if struct.unpack_from("<I", buf, off)[0] == 0x528002F7:  # mov w23, #0x17
            init_off = off
            break
    if init_off is None:
        raise LookupError("Could not locate mov w23, #0x17 in apfs_open_volume_by_name")

    cmp_off = None
    inc_off = None
    for off in range(init_off, init_off + 0xD0, 4):
        w0, w1, w2, w3 = struct.unpack_from("<IIII", buf, off)
        if w0 == 0xEB0A013F and (w1 & 0xFF00001F) == 0x54000002 and w2 == 0xF101EEFF and (w3 & 0xFF00001F) == 0x54000000:
            cmp_off = off
        if w0 == 0x910006F7:  # add x23, x23, #1
            inc_off = off
    if cmp_off is None or inc_off is None:
        raise LookupError("Could not match APFS name scan loop instructions")

    w_bhs = struct.unpack_from("<I", buf, cmp_off + 4)[0]
    imm19 = (w_bhs >> 5) & 0x7FFFF
    if imm19 & (1 << 18):
        imm19 -= 1 << 19
    exit_tgt = (cmp_off + 4) + imm19 * 4

    # Patch in-place:
    #   init_off:   mov w23, #0x7a          (slot 99 = 0x17 + 99)
    #   cmp_off+0:  cmp x23, #0x16          (past slot 0?)
    #   cmp_off+4:  b.eq exit_tgt           (cond 0x0 = eq -> not found)
    #   cmp_off+8:  cmp x9, x10             (i >= nx_max_file_systems?)
    #   cmp_off+12: b.hs inc_off            (cond 0x2 = hs -> skip to sub x23, x23, #1)
    #   inc_off:    sub x23, x23, #1
    struct.pack_into("<I", buf, init_off, 0x52800F57)
    struct.pack_into(
        "<IIII",
        buf,
        cmp_off,
        0xF1005AFF,
        _encode_b_cond(cmp_off + 4, exit_tgt, 0x0),
        0xEB0A013F,
        _encode_b_cond(cmp_off + 12, inc_off, 0x2),
    )
    struct.pack_into("<I", buf, inc_off, 0xD10006F7)
    patches["apfs_reverse_name_scan"] = apfs_name_fn
    # 5. In get_boot_prefix: when booted from DFU (no LLB boot-manifest-hash),
    #    get_bmh() returns -1 and `tbnz w0, #31, #bail` skips the `/boot/active` fallback
    #    while returning +1 with an empty buffer. NOP that branch (the LAST `mov w0, #0xc00`
    #    before `%s/active`) so it falls through to `/boot/000...` (ENOENT) and reads `/boot/active`.
    active_str = buf.find(b"%s/active\x00")
    if active_str == -1:
        raise LookupError("Could not locate '%s/active' string in iBoot")
    active_xrefs = _find_adrp_add_xrefs(buf, active_str)
    if not active_xrefs:
        raise LookupError("Could not locate xref to '%s/active' in get_boot_prefix")
    active_xref = active_xrefs[0]
    # Walk backwards from active_xref to find the `get_bmh` block (`mov w0, #0xc00; bl; cmp x0, #0x31`)
    bmh_branch_off = None
    for off in range(active_xref - 0x40, active_xref - 0x180, -4):
        w0, w1, w2 = struct.unpack_from("<III", buf, off)
        # mov w0, #0xc00 (0x52818000) ; bl ... ; cmp x0, #0x31 (0xF100C41F)
        if w0 == 0x52818000 and (w1 & 0xFC000000) == 0x94000000 and w2 == 0xF100C41F:
            for scan in range(off + 12, off + 0x50, 4):
                ws0, ws1 = struct.unpack_from("<II", buf, scan)
                if (ws0 & 0xFC000000) == 0x94000000 and (ws1 & 0xFFF8001F) == 0x37F80000:
                    imm14 = (ws1 >> 5) & 0x3FFF
                    if imm14 & (1 << 13):
                        imm14 -= 1 << 14
                    tgt = scan + 4 + imm14 * 4
                    if tgt > active_xref:
                        struct.pack_into("<I", buf, scan + 4, 0xD503201F)  # nop
                        bmh_branch_off = scan + 4
                        break
            if bmh_branch_off is not None:
                break
    if bmh_branch_off is None:
        raise LookupError("Could not locate get_bmh bail branch in get_boot_prefix")
    patches["fsboot_active_fallback"] = bmh_branch_off

    # 6. Keep `/chosen/boot-command` = 0x07 (same as Recovery `bootx`) during NVMe `fsboot`:
    #    `set_boot_type(0)` normally writes 0x01 into `/chosen/boot-command`, which causes
    #    macOS/iPadOS apfs.kext to require Sealed System Volume ARV root_hash authentication
    #    on disk1s13. Patch `get_boot_type_flags` -> `mov w0, #7; ret`.
    bc_str = buf.find(b"boot-command\x00")
    if bc_str == -1:
        raise LookupError("Could not locate 'boot-command' string in iBoot")
    bc_xrefs = _find_adrp_add_xrefs(buf, bc_str)
    boot_type_fn = None
    for xr in bc_xrefs:
        for scan in range(xr + 8, xr + 0x30, 4):
            w = struct.unpack_from("<I", buf, scan)[0]
            if (w & 0xFC000000) == 0x94000000:
                imm = w & 0x3FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                tgt = scan + imm * 4
                if 0 <= tgt < len(buf) - 12:
                    t0, t1, t2 = struct.unpack_from("<III", buf, tgt)
                    # adrp x8, ... ; ldrb w0, [x8, #imm] ; ret
                    if (t0 & 0x9F00001F) == 0x90000008 and (t1 & 0xFFC003FF) == 0x39400100 and t2 == RET:
                        struct.pack_into("<II", buf, tgt, 0x528000E0, RET)  # mov w0, #7; ret
                        boot_type_fn = tgt
                        break
        if boot_type_fn is not None:
            break
    if boot_type_fn is None:
        raise LookupError("Could not locate get_boot_type_flags for /chosen/boot-command")
    patches["fsboot_boot_command_bootx"] = boot_type_fn

    return patches


def patch_iboot(
    in_path: str | Path,
    out_path: str | Path,
    bootargs: str | None = None,
    redirect_ramdisk: bool = False,
    stick_fsboot: bool = False,
) -> IBootPatchReport:
    buf = bytearray(Path(in_path).read_bytes())

    cb_off = _find_ekey_callback(buf)
    struct.pack_into("<II", buf, cb_off, MOV_W0_0, RET)

    ba_site = None
    ba_cave = None
    if bootargs is not None:
        raw_ba = bootargs.encode("ascii") + b"\x00"
        if len(raw_ba) >= 0x3F0:
            raise ValueError(f"boot-args too long ({len(raw_ba)} bytes; max < 0x3F0)")
        ba_site, r_str, r_end = _find_mboot_default_bootargs_site(buf)
        ba_cave = _find_zero_cave(buf, len(raw_ba))
        buf[ba_cave : ba_cave + len(raw_ba)] = raw_ba

        w0 = _encode_adrp(ba_site, ba_cave, r_str)
        w1 = _encode_add_imm(r_str, r_str, ba_cave & 0xFFF)
        w2 = _encode_add_imm(r_end, r_str, len(raw_ba))
        struct.pack_into("<III", buf, ba_site, w0, w1, w2)

        if redirect_ramdisk:
            # Redirect the preceding ramdisk boot-args branches (b #merge / cbz w0, #rd_buf)
            # directly to ba_site so ramdisk boots also receive our custom boot-args.
            b_insn = struct.unpack_from("<I", buf, ba_site + 12)[0]
            imm26 = b_insn & 0x3FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            merge_pc = (ba_site + 12) + imm26 * 4
            for scan in range(max(0, ba_site - 0x80), ba_site, 4):
                w = struct.unpack_from("<I", buf, scan)[0]
                if (w & 0xFC000000) == 0x14000000:
                    d = w & 0x3FFFFFF
                    if d & (1 << 25):
                        d -= 1 << 26
                    if scan + d * 4 == merge_pc:
                        nd = (ba_site - scan) // 4
                        struct.pack_into("<I", buf, scan, 0x14000000 | (nd & 0x3FFFFFF))
                elif (w & 0xFF00001F) == 0x34000000:
                    d = (w >> 5) & 0x7FFFF
                    if d & (1 << 18):
                        d -= 1 << 19
                    tgt = scan + d * 4
                    if ba_site < tgt <= merge_pc:
                        nd = (ba_site - scan) // 4
                        struct.pack_into("<I", buf, scan, 0x34000000 | ((nd & 0x7FFFF) << 5))

    stick_patches = None
    if stick_fsboot:
        if bootargs is None:
            raise ValueError("stick_fsboot=True requires bootargs to be set")
        stick_patches = _apply_stick_fsboot_patches(buf)

    Path(out_path).write_bytes(buf)
    return IBootPatchReport(
        img4_cb_off=cb_off,
        bootargs_site_off=ba_site,
        bootargs_cave_off=ba_cave,
        bootargs=bootargs,
        stick_fsboot_patches=stick_patches,
    )
