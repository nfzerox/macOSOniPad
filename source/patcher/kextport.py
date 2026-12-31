"""macOS KDK arm64e MH_KEXT_BUNDLE -> iPadOS MH_FILESET kext relocator.

Ports unlinked macOS KDK kexts (e.g. IOBluetoothFamily,
AppleVPCredentialManager, AppleVPKeyStore, Quarantine) into a stripped
iPadOS arm64e MH_FILESET kernelcache without shifting any
existing kernel or kext virtual addresses.

Layout transformation (zero existing VAs moved):
  Stock ipad8b:
    [0] __TEXT          0xfffffff007004000 (0x8000, ~14 KB spare load-cmd space)
    [1] __PRELINK_TEXT  0xfffffff00700c000
    [2] __DATA_CONST    0xfffffff007be0000 (untouched -> preserves corecrypto FIPS)
    [3] __TEXT_EXEC     0xfffffff008194000..0xfffffff00aad4000
    [4] __PRELINK_INFO  0xfffffff00aad4000..0xfffffff00ad04000 (2.3 MB)
    [5] __DATA          0xfffffff00ad04000..0xfffffff00af60000
    [6] __LINKEDIT      0xfffffff00af60000..0xfffffff00b018000

  After kextport (ascending vmaddr & fileoff, vm - base_va == fileoff):
    [0] __TEXT          0xfffffff007004000 (+ LC_FILESET_ENTRY per ported kext)
    [1] __PRELINK_TEXT  0xfffffff00700c000 (untouched)
    [2] __DATA_CONST    0xfffffff007be0000 (untouched)
    [3] __TEXT_EXEC     0xfffffff008194000..0xfffffff00ad04000 (holds ported __TEXT+__TEXT_EXEC)
    [4] __DATA          0xfffffff00ad04000..0xfffffff00af60000+data_grow (holds ported __DATA+__DATA_CONST)
    [5] __LINKEDIT      shifted +data_grow (all inner LC_SEGMENT_64/SYMTAB/FUNC_STARTS updated)
    [6] __PRELINK_INFO  placed after __LINKEDIT (+ ported kext dicts; optional SEP neutering)

Opt-in via MACOSONIPAD_KEXTPORT (comma-separated kext names or "1" for default set).
"""

from __future__ import annotations

import json
import plistlib
import struct
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .config import discover_kdk_root, get_release_builds, get_scratch_dir, resolve_symmap_path
from .macho_fileset import FilesetKernel
from .symmap import (
    KDK_DEFAULT_ROOT,
    _parse_macho_arm64e,
    _parse_segs,
    parse_kext_chained_fixups,
    read_vt,
)

PAGE_SIZE = 0x4000  # 16 KB arm64e kernel page size
ADRP_ALIGN = 0x1000  # 4 KB alignment preserves ARM64 ADRP low-12-bit page offsets

LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035

# Legacy KPI aliases on iPadOS (verified identical KHEAP_DEFAULT allocator)
SYMBOL_ALIASES: dict[str, str] = {
    "_IOMalloc": "__ZN8OSObjectnwEm",
    "_IOFree": "__ZN8OSObjectdlEPvm",
}

# Shared KDK kexts whose vtables also contribute (mac_off, div) -> ipad_off shifts
VCALL_REF_KEXTS = (
    "AppleARMPlatform",
    "AppleHIDKeyboard",
    "AppleMultitouchDriver",
    "IOUSBHostFamily",
    "IOHIDFamily",
    "IOReportFamily",
    "IOStorageFamily",
    "IONetworkingFamily",
    "CoreAnalyticsFamily",
    "AppleMobileFileIntegrity",
    "IOCryptoAcceleratorFamily",
    "IOHDIXController",
    "AppleDiskImagesKernelBacked",
    "IOSCSIArchitectureModelFamily",
)

# Stock iPadOS kexts replaced by macOS ports (removed from _PrelinkInfoDictionary & LC_FILESET_ENTRY;
# their __TEXT RO and __TEXT_EXEC ROX ranges are reclaimed as placement pools).
KEXT_REPLACEMENTS: dict[str, str] = {
    "AppleVPCredentialManager": "com.apple.driver.AppleSEPCredentialManager",
    "AppleVPKeyStore": "com.apple.driver.AppleSEPKeyStore",
    "Sandbox": "com.apple.security.sandbox",
}
SEP_REPLACEMENTS = KEXT_REPLACEMENTS  # backwards-compatible alias

# Zero-dependent, unused stock iPadOS kexts on Wi-Fi J417 AP-only boot whose RO/ROX pools can
# be reclaimed when porting the full macOS kext pack (verified 0 reverse deps & 0 external b/bl):
#   - AppleConvergedIPCBBControl: cellular baseband control (416 KB ROX, absent on Wi-Fi J417)
#   - ApplePearlSEPDriver: FaceID SEP driver (256 KB ROX, SEP unbooted on AP-only boot)
#   - AppleBasebandI19: Intel LTE cellular baseband driver (108 KB ROX, unused by macOS)
EXTRA_RECLAIM_BIDS: tuple[str, ...] = (
    "com.apple.driver.AppleConvergedIPCBBControl",
    "com.apple.driver.ApplePearlSEPDriver",
    "com.apple.driver.AppleBasebandI19",
    "com.apple.driver.AppleStockholmControl",
)

# Non-IOKit / filesystem / security kexts that lack OSBundleRequired=Local-Root and
# IOKitPersonalities in their macOS Info.plist (normally loaded on-demand by kernelmanagerd).
# Marking Local-Root + synthesizing a minimal IOResources/IOBSD IOService personality lets
# IOKit start the kext at boot in MH_FILESET so VFS entries (exfat, msdos, smbfs) and ALF
# register immediately without requiring kernelmanagerd.
AUTO_START_KEXTS: set[str] = {
    "exfat",
    "msdosfs",
    "cd9660",
    "udf",
    "webdav_fs",
    "smbfs",
    "ALF",
    "UVCService",
    "PPPoE",
}


def _align_up(val: int, align: int = PAGE_SIZE) -> int:
    return (val + align - 1) & ~(align - 1)


def _u64_to_s64(val: int) -> int:
    return val - (1 << 64) if val >= (1 << 63) else val


def _encode_adrp(pc: int, target_page: int, rd: int) -> int:
    delta = (target_page - (pc & ~0xFFF)) >> 12
    if not (-(1 << 20) <= delta < (1 << 20)):
        raise ValueError(f"ADRP out of range at {pc:#x} -> {target_page:#x} (delta={delta:#x} pages)")
    imm = delta & 0x1FFFFF
    immlo = imm & 3
    immhi = (imm >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def _encode_pfmt8(base_va: int, target_va: int, auth: int, key: int, addr_div: int, div: int, nxt_words: int) -> int:
    """Encode DYLD_CHAINED_PTR_ARM64E_KERNEL (format 8)."""
    off = target_va - base_va
    if not (0 <= off < (1 << 30)):
        raise ValueError(f"pfmt8 target {target_va:#x} out of 30-bit range from base {base_va:#x}")
    if not (0 <= nxt_words <= 0xFFF):
        raise ValueError(f"pfmt8 next stride {nxt_words} overflows 12 bits")
    return (
        (off & 0x3FFFFFFF)
        | ((div & 0xFFFF) << 32)
        | ((addr_div & 1) << 48)
        | ((key & 3) << 49)
        | ((nxt_words & 0xFFF) << 51)
        | ((auth & 1) << 63)
    )


def _build_global_vcall_map(
    kdk_root: Path | None = None,
    kdk_kernel_name: str = "kernel.release.t8103",
    fk: FilesetKernel | None = None,
) -> dict[tuple[int, int], set[int]]:
    """Build complete (mac_byte_off, div) -> {ipad_byte_off} from KDK kernel + shared kexts."""
    if kdk_root is None:
        kdk_root = discover_kdk_root()
    vmap: dict[tuple[int, int], set[int]] = defaultdict(set)
    kpath = kdk_root / "Kernels" / kdk_kernel_name
    kdsym = kdk_root / "Kernels" / f"{kdk_kernel_name}.dSYM/Contents/Resources/DWARF/{kdk_kernel_name}"
    kbuf = kpath.read_bytes()
    ksegs = _parse_segs(kbuf)
    kbase = ksegs["__TEXT"][0]
    ke, kdc = ksegs["__TEXT_EXEC"], ksegs["__DATA_CONST"]

    k_va_to_nm: dict[int, set[str]] = defaultdict(set)
    k_nm_to_va: dict[str, int] = {}
    for line in subprocess.check_output(["nm", "-arch", "arm64e", str(kdsym)]).decode().splitlines():
        parts = line.split()
        if len(parts) >= 3 and not parts[0].startswith("-"):
            va = int(parts[0], 16)
            k_va_to_nm[va].add(parts[2])
            k_nm_to_va[parts[2]] = va

    for nm, va in k_nm_to_va.items():
        if not nm.startswith("__ZTV"):
            continue
        sl = read_vt(kbuf, kdc[0], kdc[2], kdc[3], ke[0], ke[1], kbase, va)
        if not sl:
            continue
        nr = 0
        for idx, (div, fn) in enumerate(sl):
            if not any("_RESERVED" in n for n in k_va_to_nm.get(fn, ())):
                vmap[(idx * 8, div)].add(nr * 8)
                nr += 1

    for kn in VCALL_REF_KEXTS:
        try:
            kdir = _resolve_kext_dir(kn, kdk_root)
            ip = plistlib.loads((kdir / "Contents/Info.plist").read_bytes())
            kp = kdir / "Contents/MacOS" / ip["CFBundleExecutable"]
        except Exception:
            continue
        if not kp.is_file():
            continue
        try:
            bid = ip.get("CFBundleIdentifier", "")
            buf = _parse_macho_arm64e(kp)
            segs = _parse_segs(buf)
            _, binds, reb = parse_kext_chained_fixups(buf)
            nm_out = subprocess.check_output(["nm", "-arch", "arm64e", "-n", str(kp)], stderr=subprocess.DEVNULL).decode()
        except Exception:
            continue
        # Ground-truth iPadOS vtable slot offsets for this shared kext (handles non-_RESERVED
        # macOS-only virtual methods omitted on embedded, e.g. IOMedia::getContent 0x5e8 -> 0x5d8).
        ipad_div_offs: dict[int, set[int]] = defaultdict(set)
        if fk is not None and bid in fk.entries:
            fdc = fk.entries[bid].segments.get("__DATA_CONST")
            top_ex = fk.segments_by_name.get("__TEXT_EXEC")
            if fdc is not None and top_ex is not None:
                for o in range(0, fdc.filesize - 24, 8):
                    q0, q1, q2 = struct.unpack_from("<QQQ", fk.buf, fdc.fileoff + o)
                    if q0 == 0 and q1 == 0 and (q2 >> 63) == 1 and ((q2 >> 49) & 3) == 0:
                        isl = read_vt(
                            fk.buf, fdc.vmaddr, fdc.fileoff, fdc.filesize,
                            top_ex.vmaddr, top_ex.vmsize, fk.base_va, fdc.vmaddr + o,
                        )
                        if len(isl) >= 2:
                            for iidx, (idiv, _ifn) in enumerate(isl):
                                ipad_div_offs[idiv].add(iidx * 8)
        dc = segs.get("__DATA_CONST")
        if not dc:
            continue
        va_nm: dict[int, set[str]] = defaultdict(set)
        for line in nm_out.splitlines():
            p = line.split()
            if len(p) >= 3 and not p[0].startswith("-") and p[1] != "U":
                va_nm[int(p[0], 16)].add(p[2])
        for zva, nms in sorted(va_nm.items()):
            if not any(n.startswith("__ZTV") for n in nms):
                continue
            if not (dc[0] <= zva < dc[0] + dc[3] - 24):
                continue
            if struct.unpack_from("<QQ", buf, dc[2] + (zva - dc[0])) != (0, 0):
                continue
            s = 2
            nr = 0
            while True:
                sva = zva + s * 8
                if sva in binds:
                    bnm, auth, key, _, div, _ = binds[sva]
                    if not auth or key != 0:
                        break
                    if "_RESERVED" not in bnm:
                        pred = nr * 8
                        gt = ipad_div_offs.get(div)
                        if gt and pred not in gt:
                            gval = min(gt, key=lambda off: abs(off - pred))
                            if abs(gval - pred) <= 0x80:
                                pred = gval
                        vmap[((s - 2) * 8, div)].add(pred)
                        nr += 1
                elif sva in reb:
                    tgt, auth, key, _, div = reb[sva]
                    if not auth or key != 0:
                        break
                    if not any("_RESERVED" in n for n in va_nm.get(tgt, ())):
                        pred = nr * 8
                        gt = ipad_div_offs.get(div)
                        if gt and pred not in gt:
                            gval = min(gt, key=lambda off: abs(off - pred))
                            if abs(gval - pred) <= 0x80:
                                pred = gval
                        vmap[((s - 2) * 8, div)].add(pred)
                        nr += 1
                else:
                    break
                s += 1
    return vmap


@dataclass
class PreparedKext:
    name: str
    bundle_id: str
    kext_dir: Path
    info_plist: dict
    raw_buf: bytes
    segs: dict[str, tuple[int, int, int, int]]  # name -> (vm, vs, fo, fs)
    binds: dict[int, tuple[str, int, int, int, int, int]]
    rebases: dict[int, tuple[int, int, int, int, int]]
    exports: dict[str, int]  # name -> orig_va
    kmod_info_orig_va: int
    vtable_stripped_slots: set[int]  # orig_vas zeroed after stripping _RESERVED*
    vtable_remapped_fixups: dict[int, tuple]  # new_orig_va -> ('bind'|'rebase', payload)
    vcall_map: dict[tuple[int, int], int]  # unambiguous (mac_off, div) -> ipad_off
    text_alloc_size: int  # 4KB aligned tight __TEXT size
    exec_alloc_size: int  # 4KB aligned tight __TEXT_EXEC size
    data_dc_size: int  # 16KB aligned __DATA + __DATA_CONST
    branches: dict[int, str] = field(default_factory=dict)  # orig_va of a direct b/bl -> symbol (kext_donor)
    new_text_va: int = 0
    new_exec_va: int = 0
    new_data_va: int = 0


def _resolve_kext_dir(name: str, kdk_root: Path) -> Path:
    """Locate `name.kext` under KDK Extensions/ or one level deep in PlugIns/."""
    ext = kdk_root / "Extensions"
    direct = ext / f"{name}.kext"
    if direct.is_dir():
        return direct
    for parent in sorted(ext.glob("*.kext")):
        if parent.name.startswith("._"):
            continue
        cand = parent / "Contents/PlugIns" / f"{name}.kext"
        if cand.is_dir():
            return cand
    raise FileNotFoundError(f"Could not locate {name}.kext in {ext}")


def _prepare_kext(
    name: str,
    kdk_root: Path,
    global_vcall_map: dict[tuple[int, int], set[int]],
    ported_exports: set[str] | None = None,
) -> PreparedKext:
    kext_dir = _resolve_kext_dir(name, kdk_root)
    info_plist = plistlib.loads((kext_dir / "Contents/Info.plist").read_bytes())
    bundle_id = info_plist["CFBundleIdentifier"]
    exe = info_plist["CFBundleExecutable"]
    kp = kext_dir / "Contents/MacOS" / exe
    buf = _parse_macho_arm64e(kp)
    segs = _parse_segs(buf)
    _, binds, rebases = parse_kext_chained_fixups(buf)

    exports: dict[str, int] = {}
    va_nm: dict[int, set[str]] = defaultdict(set)
    for line in subprocess.check_output(["nm", "-arch", "arm64e", "-n", str(kp)]).decode().splitlines():
        p = line.split()
        if len(p) >= 3 and not p[0].startswith("-") and p[1] != "U":
            va = int(p[0], 16)
            nm = p[2]
            va_nm[va].add(nm)
            if p[1].isupper() or nm in (
                "_sealed_hashes_measure_cryptex",
                "_avp_late_init",
                "_sepos_get_xart_with_gigalocker",
                "_xart_is_disabled",
                "_xart_seed_call",
                "_xart_seed_storage_call",
                "_xart_seed_status_call",
                "_xart_locker_call",
                "_xart_locker_detect_anomaly",
                "_xart_get_mkey",
                "_escrow_stash_destroy_internal",
                "_system_key_get_seed",
                "_system_key_operate",
                "_syncbag_entropy_get",
                "_syncbag_entropy_bump",
                "_get_session_uid",
                "_match_iokit_registry_entry_byname",
                "_sb_evaluate",
                "_hook_proc_notify_exec_complete",
                "__ZN10BootPolicy14sendSEPCommandEPvmS0_Pjb",
            ):  # exported / external (or targeted stub)
                exports[nm] = va

    if "_kmod_info" not in exports:
        raise LookupError(f"{name}: missing _kmod_info symbol")
    kmod_info_orig_va = exports["_kmod_info"]

    t_seg = segs["__TEXT"]
    e_seg = segs["__TEXT_EXEC"]
    d_seg = segs["__DATA"]
    dc_seg = segs["__DATA_CONST"]
    if t_seg[0] != 0 or e_seg[0] % PAGE_SIZE or d_seg[0] % PAGE_SIZE or dc_seg[0] % PAGE_SIZE:
        raise ValueError(f"{name}: expected 16KB-aligned segments starting at 0, got {segs}")
    if e_seg[0] != t_seg[1]:
        raise ValueError(f"{name}: expected contiguous __TEXT + __TEXT_EXEC")
    if dc_seg[0] != d_seg[0] + _align_up(d_seg[1]):
        raise ValueError(f"{name}: expected contiguous __DATA + __DATA_CONST")

    # Strip imported _RESERVED* slots from this kext's own vtables (in-place shrink, zero tail).
    # Collect both __ZTV*-named vtables and stripped/local C++ vtables in __DATA_CONST
    # (starting with two zero qwords followed by >= 3 consecutive auth=1,key=0 fixups).
    vmap_sets: dict[tuple[int, int], set[int]] = defaultdict(set, {k: set(v) for k, v in global_vcall_map.items()})
    stripped_slots: set[int] = set()
    remapped_fixups: dict[int, tuple] = {}
    vtable_zvas: list[int] = [
        zva
        for zva, nms in sorted(va_nm.items())
        if any(n.startswith("__ZTV") for n in nms)
        and dc_seg[0] <= zva < dc_seg[0] + dc_seg[3] - 24
        and struct.unpack_from("<QQ", buf, dc_seg[2] + (zva - dc_seg[0])) == (0, 0)
    ]
    vtable_zva_set = set(vtable_zvas)
    if any("_RESERVED" in b[0] for b in binds.values()):
        o_scan = 0
        while o_scan <= dc_seg[3] - 24:
            zva_s = dc_seg[0] + o_scan
            if struct.unpack_from("<QQ", buf, dc_seg[2] + o_scan) == (0, 0):
                s_cnt = 2
                has_res = False
                while True:
                    sva_s = zva_s + s_cnt * 8
                    if sva_s in binds:
                        bnm_s, auth_s, key_s, _, _, _ = binds[sva_s]
                        if not auth_s or key_s != 0:
                            break
                        if "_RESERVED" in bnm_s:
                            has_res = True
                    elif sva_s in rebases:
                        _, auth_s, key_s, _, _ = rebases[sva_s]
                        if not auth_s or key_s != 0:
                            break
                    else:
                        break
                    s_cnt += 1
                if s_cnt >= 5:
                    if has_res and zva_s not in vtable_zva_set:
                        vtable_zvas.append(zva_s)
                        vtable_zva_set.add(zva_s)
                    o_scan += s_cnt * 8
                    continue
            o_scan += 8
        vtable_zvas.sort()

    for zva in vtable_zvas:
        s = 2
        kept: list[tuple[int, str, tuple]] = []
        all_svas: list[int] = []
        while True:
            sva = zva + s * 8
            if sva in binds:
                bnm, auth, key, adiv, div, add = binds[sva]
                if not auth or key != 0:
                    break
                all_svas.append(sva)
                # Strip _RESERVED* only when imported from host kernel/iPadOS kexts (which omit
                # them on embedded). Keep _RESERVED* exported by another ported kext in the same
                # batch so subclass vtables stay aligned with their ported base class (which keeps
                # its own defined _RESERVED* slots below).
                if "_RESERVED" not in bnm or (ported_exports and bnm in ported_exports):
                    kept.append(((s - 2) * 8, "bind", (bnm, auth, key, adiv, div, add)))
            elif sva in rebases:
                tgt, auth, key, adiv, div = rebases[sva]
                if not auth or key != 0:
                    break
                all_svas.append(sva)
                # Keep kext's own defined _RESERVED* slots so subclass layout stays unchanged
                kept.append(((s - 2) * 8, "rebase", (tgt, auth, key, adiv, div)))
            else:
                break
            s += 1
        if len(kept) != len(all_svas):
            for sva in all_svas:
                stripped_slots.add(sva)
            for new_idx, (old_off, kind, payload) in enumerate(kept):
                new_sva = zva + (new_idx + 2) * 8
                remapped_fixups[new_sva] = (kind, payload)
                div = payload[4]
                vmap_sets[(old_off, div)].add(new_idx * 8)
                global_vcall_map[(old_off, div)].add(new_idx * 8)
        else:
            for new_idx, (old_off, _kind, payload) in enumerate(kept):
                vmap_sets[(old_off, payload[4])].add(new_idx * 8)
                global_vcall_map[(old_off, payload[4])].add(new_idx * 8)

    unambig: dict[tuple[int, int], int] = {}
    for k, vs in vmap_sets.items():
        if len(vs) == 1:
            unambig[k] = next(iter(vs))

    # Compute tight 4KB-aligned __TEXT and __TEXT_EXEC bounds from actual section ends
    t_used = ADRP_ALIGN
    e_used = ADRP_ALIGN
    ncmds_p = struct.unpack_from("<I", buf, 16)[0]
    off_p = 32
    for _ in range(ncmds_p):
        cmd_p, csz_p = struct.unpack_from("<II", buf, off_p)
        if cmd_p == LC_SEGMENT_64:
            sn_p = buf[off_p + 8 : off_p + 24].rstrip(b"\x00").decode()
            vm_p, _vs_p, _fo_p, _fs_p, _, _, ns_p, _ = struct.unpack_from("<QQQQIIII", buf, off_p + 24)
            sp_p = off_p + 72
            mx_p = 0
            for _s in range(ns_p):
                _, _, sa_p, ssz_p, _ = struct.unpack_from("<16s16sQQI", buf, sp_p)
                mx_p = max(mx_p, (sa_p - vm_p) + ssz_p)
                sp_p += 80
            if sn_p == "__TEXT":
                t_used = max(t_used, mx_p)
            elif sn_p == "__TEXT_EXEC":
                e_used = max(e_used, mx_p)
        off_p += csz_p
    text_alloc_size = min(t_seg[1], _align_up(t_used, ADRP_ALIGN))
    exec_alloc_size = min(e_seg[1], _align_up(e_used, ADRP_ALIGN))
    data_dc_size = _align_up((dc_seg[0] - d_seg[0]) + dc_seg[1])
    return PreparedKext(
        name=name,
        bundle_id=bundle_id,
        kext_dir=kext_dir,
        info_plist=info_plist,
        raw_buf=buf,
        segs=segs,
        binds=binds,
        rebases=rebases,
        exports=exports,
        kmod_info_orig_va=kmod_info_orig_va,
        vtable_stripped_slots=stripped_slots,
        vtable_remapped_fixups=remapped_fixups,
        vcall_map=unambig,
        text_alloc_size=text_alloc_size,
        exec_alloc_size=exec_alloc_size,
        data_dc_size=data_dc_size,
    )


def _stack_slots(w: int) -> dict[int, int]:
    """Offset from sp -> register, for a 64-bit `ldr`, `str`, `ldp` or `stp` instruction."""
    if (w & 0xFF8003E0) == 0xF90003E0:
        return {8 * ((w >> 10) & 0xFFF): w & 0x1F}
    if (w & 0xFF8003E0) == 0xA90003E0:
        off = 8 * (((w >> 15) & 0x3F) - ((w >> 15) & 0x40))
        return {off: w & 0x1F, off + 8: (w >> 10) & 0x1F}
    return {}


def _trace_register(
    words: tuple[int, ...], branches: dict[int, list[int]], at: int, reg: int
) -> list[tuple[int, int, int | None]]:
    """Find the instructions that compute the value which register `reg` has before the one at index `at`.

    Goes back along the control flow, over any distance, through moves and stack slots. `branches` maps an
    index to the ones that branch there. Returns (index, register, div) of each instruction that computes the
    value, with the `div` that a `movk` blends into it later on.
    """
    found: list[tuple[int, int, int | None]] = []
    seen: set[tuple[int, int]] = set()
    # The second item is the register with the value, or 32 + the offset of the stack slot with it
    todo: list[tuple[int, int, int | None]] = [(at, reg, None)]
    while todo:
        at, loc, div = todo.pop()
        before = list(branches.get(at, ()))
        prev = words[at - 1] if at else 0
        is_jump = (prev & 0xFC000000) == 0x14000000  # b
        is_jump |= (prev & 0xFE000000) == 0xD6000000 and (prev & 0xE00000) != 0x200000  # br, ret, but not blr
        if at and not is_jump and prev >> 24 != 0xD4:  # brk
            before.append(at - 1)
        for j in before:
            if (j, loc) in seen:
                continue
            seen.add((j, loc))
            w = words[j]
            rd, is_load, slots = w & 0x1F, bool(w & 0x400000), _stack_slots(w)
            new_loc, new_div = loc, div
            if (w & 0x1C000000) == 0x14000000:
                # Calls do not preserve x0-x18. But if such a register is still in use after a `bl`, then
                # that calls a part of this function that the compiler has outlined.
                if (w & 0xFEE00000) == 0xD6200000 and loc < 19:  # blr
                    continue
            elif slots:
                if is_load:
                    new_loc = next((32 + off for off, r in slots.items() if r == loc), loc)
                elif loc >= 32:
                    new_loc = slots.get(loc - 32, loc)
            elif rd == loc and (w & 0xFFE0FFE0) == 0xAA0003E0:  # mov xD, xS
                new_loc = (w >> 16) & 0x1F
            elif rd == loc and (w & 0xFFE00000) == 0xF2E00000:  # movk xD, #div, lsl #48
                new_div = (w >> 5) & 0xFFFF
            else:
                is_pre_indexed = (w & 0xFFE00C00) == 0xF8400C00 and (w >> 5) & 0x1F == loc  # ldr xT, [xN, #off]!
                is_other = (w & 0x0A400000) == 0x08000000 or (w & 0x0C000000) == 0x0C000000  # store, vector register
                if is_pre_indexed or (rd == loc and not is_other):
                    found.append((j, loc, div))
                    continue
            todo.append((j, new_loc, new_div))
    return found


def _rewrite_adrp_and_vcalls(
    code: bytearray,
    sect_orig_va: int,
    e_orig_va: int,
    new_text_va: int,
    new_exec_va: int,
    d_orig_va: int,
    d_orig_end: int,
    new_data_va: int,
    vcall_map: dict[tuple[int, int], int],
    is_text: bool = True,
    may_grow: bool = False,
    unmapped: list[tuple[int, int]] | None = None,
) -> tuple[int, int, int]:
    """Relocate ADRP instructions targeting __TEXT / __DATA / __DATA_CONST and rewrite shifted C++ vcalls.

    KDK vtables only shrink on iPadOS, so a larger offset is an error unless `may_grow` is set. `unmapped`
    collects the (offset, div) of the vcalls that `vcall_map` does not list.

    Returns (adrp_rewritten, vcalls_shifted, vcalls_same).
    """
    n_words = len(code) // 4
    words = list(struct.unpack_from(f"<{n_words}I", code, 0))
    adrp_cnt = 0
    for i, w in enumerate(words):
        orig_pc = sect_orig_va + i * 4
        new_pc = new_exec_va + (orig_pc - e_orig_va)
        if (w & 0x9F000000) == 0x90000000:  # adrp
            rd = w & 0x1F
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            tgt_page = (orig_pc & ~0xFFF) + (imm << 12)
            if 0 <= tgt_page < e_orig_va:
                new_tgt_page = new_text_va + tgt_page
                words[i] = _encode_adrp(new_pc, new_tgt_page, rd)
                adrp_cnt += 1
            elif d_orig_va <= tgt_page < d_orig_end:
                new_tgt_page = new_data_va + (tgt_page - d_orig_va)
                words[i] = _encode_adrp(new_pc, new_tgt_page, rd)
                adrp_cnt += 1
        elif (w & 0x9F000000) == 0x10000000:  # adr
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            tgt = orig_pc + imm
            if (0 <= tgt < e_orig_va) or (d_orig_va <= tgt < d_orig_end):
                raise ValueError(f"Cross-segment ADR at {orig_pc:#x} -> {tgt:#x} not supported")
        elif (w & 0x3B000000) == 0x18000000:  # ldr literal
            imm = (w >> 5) & 0x7FFFF
            if imm & (1 << 18):
                imm -= 1 << 19
            tgt = orig_pc + (imm << 2)
            if (0 <= tgt < e_orig_va) or (d_orig_va <= tgt < d_orig_end):
                raise ValueError(f"Cross-segment LDR-literal at {orig_pc:#x} -> {tgt:#x} not supported")

    if not is_text:
        struct.pack_into(f"<{n_words}I", code, 0, *words)
        return adrp_cnt, 0, 0

    shifted = 0
    same = 0
    patched_indices: dict[int, int] = {}

    def _patch_insn(idx: int, new_w: int) -> None:
        prev = patched_indices.get(idx)
        if prev is not None and prev != new_w:
            raise ValueError(
                f"Conflicting vcall rewrite at {sect_orig_va + idx * 4:#x}: {prev:#010x} vs {new_w:#010x}"
            )
        patched_indices[idx] = new_w
        words[idx] = new_w

    orig = tuple(words)  # before any vcall rewrite, so that an offset is never shifted twice
    branches: dict[int, list[int]] = {}
    for i, w in enumerate(orig):
        if (w & 0xFC000000) == 0x14000000:  # b
            rel, bits = w & 0x3FFFFFF, 26
        elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:  # b.cond / cbz / cbnz
            rel, bits = (w >> 5) & 0x7FFFF, 19
        elif (w & 0x7E000000) == 0x36000000:  # tbz / tbnz
            rel, bits = (w >> 5) & 0x3FFF, 14
        else:
            continue
        branches.setdefault(i + (rel - (1 << bits) if rel >> (bits - 1) else rel), []).append(i)

    # `path` lists the instructions that run before the call at index i, latest first. Returns the
    # index of the instruction that holds the vtable offset, or None if this is no vcall. `traced` is the
    # register that holds the address of the vtable slot after `path`, and its div, if they are known.
    def _rewrite_call(i: int, path: list[int], traced: tuple[int, int] | None = None) -> int | None:
        nonlocal shifted, same
        w = orig[i]
        op = w & 0xFFFFFC00
        if op in (0xD73F0800, 0xD71F0800):  # blraa xn, xm / braa xn, xm
            xm = w & 0x1F
            is_autia = False
        elif op == 0xDAC11000:  # autia xd, xn (OSMemberFunctionCast / vtable fn ptr load)
            xm = (w >> 5) & 0x1F
            is_autia = True
        else:
            return None
        div = None
        div_pos = 0
        if traced:
            (xm, div), div_pos = traced, -1
        for pos, j in enumerate(() if traced else path[:5]):
            wj = orig[j]
            if (wj & 0xFFE0001F) == (0xF2E00000 | xm):  # movk xm, #div, lsl #48
                div = (wj >> 5) & 0xFFFF
                div_pos = pos
                break
            if (wj & 0x7F80001F) == (0x52800000 | xm):  # movz xm, #imm (non-vcall fn ptr)
                break
        if div is None:
            return None

        # Backward trace the address-discriminator register `cur` through `mov xD, xS`
        cur = xm
        mo = None
        edit_kind = None
        edit_idx = -1
        add_rm = None
        seen_zero_ldr = False
        base_reg = -1
        for j in path[div_pos + 1 : 29]:
            wj = orig[j]
            rd = wj & 0x1F
            rn = (wj >> 5) & 0x1F
            rm = (wj >> 16) & 0x1F
            # Follow `mov xD, xS` (orr xD, xzr, xS)
            if (wj & 0xFFE0FFE0) == 0xAA0003E0 and rd == cur:
                cur = rm
                continue
            # A) `ldr Xt, [cur, #simm9]!` (pre-indexed)
            if (wj & 0xFFE00C00) == 0xF8400C00 and rn == cur:
                imm9 = (wj >> 12) & 0x1FF
                if imm9 < 256:
                    mo = imm9
                    edit_kind = "ldr_pre"
                    edit_idx = j
                    base_reg = cur
                    break
            # B) `add cur, xv, #imm12`
            if (wj & 0xFFC00000) == 0x91000000 and rd == cur:
                shift = (wj >> 22) & 1
                mo = ((wj >> 10) & 0xFFF) << (12 if shift else 0)
                edit_kind = "add_imm"
                edit_idx = j
                base_reg = rn
                break
            # C) `add cur, xv, xrm` (followed earlier by `mov w/xrm, #imm16`)
            if (wj & 0xFF200000) == 0x8B000000 and rd == cur:
                add_rm = rm
                base_reg = rn
                continue
            if add_rm is not None and (wj & 0x7F800000) == 0x52800000 and rd == add_rm:
                hw = (wj >> 21) & 3
                mo = ((wj >> 5) & 0xFFFF) << (16 * hw)
                edit_kind = "mov_imm"
                edit_idx = j
                break
            # D) `ldr Xt, [cur, #uimm*8]`
            if (wj & 0xFFC00000) == 0xF9400000 and rn == cur:
                uo = ((wj >> 10) & 0xFFF) * 8
                if uo == 0:
                    seen_zero_ldr = True
                else:
                    mo = uo
                    edit_kind = "ldr_uoff"
                    edit_idx = j
                    base_reg = cur
                    break
            # Stop at `autda cur, ...` (0xDAC11800)
            if (wj & 0xFFFFF800) == 0xDAC11800 and rd == cur:
                if seen_zero_ldr:
                    mo = 0
                    edit_kind = "zero"
                    base_reg = cur
                break
        if mo is None and seen_zero_ldr:
            mo = 0
            edit_kind = "zero"
        if mo is None or edit_kind is None:
            return None

        # Detect devirtualized `super::foo()` calls: base_reg is loaded directly from __ZTV
        # (via `adrp+ldr` GOT or `adrp+add` local __ZTV), which points 0x10 bytes BEFORE the
        # vtable address point (offset-to-top + RTTI header). Dynamic vcalls load from `autda`.
        is_ztv_base = False
        saw_autda = False
        moved = 0
        if base_reg >= 0 and edit_idx > 0:
            bcur = base_reg
            for k in range(edit_idx - 1, max(-1, edit_idx - 16), -1):
                wk = orig[k]
                krd = wk & 0x1F
                krn = (wk >> 5) & 0x1F
                if (wk & 0xFFE0FFE0) == 0xAA0003E0 and krd == bcur:
                    bcur = (wk >> 16) & 0x1F
                elif (wk & 0xFFE00C00) == 0xF8400C00 and krn == bcur and wk == words[k]:
                    moved += (wk >> 12) & 0x1FF  # `ldr xT, [base, #off]!` of an earlier call that keeps its offset
                elif (wk & 0xFFFFF800) == 0xDAC11800 and krd == bcur:  # autda/autdb -> dynamic vcall
                    is_ztv_base = False
                    saw_autda = True
                    break
                elif (wk & 0xFFC00000) in (0xF9400000, 0x91000000) and krd == bcur:
                    # Check if krn was populated by `adrp` right above
                    if any((orig[m] & 0x9F00001F) == (0x90000000 | krn) for m in range(max(0, k - 4), k)):
                        is_ztv_base = True
                        break
                    break
        if is_autia and not saw_autda and not is_ztv_base:
            return None

        if is_ztv_base and (mo + moved - 0x10, div) in vcall_map:
            new_off = vcall_map[(mo + moved - 0x10, div)] + 0x10 - moved
        else:
            new_off = vcall_map.get((mo, div))
            if new_off is None and mo >= 0x10 and (mo - 0x10, div) in vcall_map:
                new_off = vcall_map[(mo - 0x10, div)] + 0x10
        if new_off is None:
            if unmapped is not None:
                unmapped.append((mo, div))
            return edit_idx
        if new_off == mo:
            same += 1
            return edit_idx
        if (new_off > mo and not may_grow) or (new_off & 7) != 0:
            raise ValueError(f"Invalid vcall shift {mo:#x} -> {new_off:#x} (div={div:#x}) at {sect_orig_va+i*4:#x}")

        if edit_kind == "ldr_pre":
            wj = orig[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0x1FF << 12)) | ((new_off & 0x1FF) << 12))
        elif edit_kind == "add_imm":
            if new_off >= 0x1000:
                raise ValueError(f"add_imm new_off {new_off:#x} >= 0x1000 at {sect_orig_va+i*4:#x}")
            wj = orig[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0x1FFF << 10)) | ((new_off & 0xFFF) << 10))
            # Another instruction loads the function pointer, `ldr Xt, [base_reg, #mo]` (split add+ldr pattern!)
            for k, _, _ in _trace_register(orig, branches, i, w & 0x1F if is_autia else (w >> 5) & 0x1F):
                wk = orig[k]
                if (wk & 0xFFC00000) == 0xF9400000 and ((wk >> 10) & 0xFFF) * 8 == mo:
                    _patch_insn(k, (wk & ~(0xFFF << 10)) | (((new_off // 8) & 0xFFF) << 10))
        elif edit_kind == "mov_imm":
            if new_off >= 0x10000:
                raise ValueError(f"mov_imm new_off {new_off:#x} >= 0x10000 at {sect_orig_va+i*4:#x}")
            wj = orig[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0x3FFFF << 5)) | ((new_off & 0xFFFF) << 5))
        elif edit_kind == "ldr_uoff":
            wj = orig[edit_idx]
            _patch_insn(edit_idx, (wj & ~(0xFFF << 10)) | (((new_off // 8) & 0xFFF) << 10))
        shifted += 1
        return edit_idx

    for i, w in enumerate(orig):
        if (w & 0xFFFFFC00) not in (0xD73F0800, 0xD71F0800, 0xDAC11000):
            continue
        edits = [_rewrite_call(i, list(range(i - 1, max(-1, i - 30), -1)))]
        # The compiler merges the ends of similar calls: another one may load its own vtable slot
        # and then branch to the `movk; blraa` of this one.
        first = edits[0] if edits[0] is not None else max(-1, i - 6)
        for land in range(i, first, -1):
            for src in branches.get(land, ()):
                if not first < src < i:
                    path = list(range(i - 1, land - 1, -1)) + list(range(src - 1, max(-1, src - 30), -1))
                    edits.append(_rewrite_call(i, path))
        # Or it loads the vtable slot long before the call
        if edits.count(None) == len(edits) and (w & 0xFFFFFC00) != 0xDAC11000:
            for j, reg, div in _trace_register(orig, branches, i, w & 0x1F):
                if div is not None:
                    _rewrite_call(i, list(range(j, max(-1, j - 30), -1)), (reg, div))

    struct.pack_into(f"<{n_words}I", code, 0, *words)
    return adrp_cnt, shifted, same


def _encode_b(pc: int, target: int, link: bool = False) -> int:
    delta = (target - pc) >> 2
    if not (-(1 << 25) <= delta < (1 << 25)):
        raise ValueError(f"B/BL out of range at {pc:#x} -> {target:#x}")
    return (0x94000000 if link else 0x14000000) | (delta & 0x03FFFFFF)


def _emit_stub_cave(
    cave_va: int,
    data_stub_va: int,
    symbols: dict[str, int] | None = None,
    sandbox_iokit_match_targets: tuple[int, int, int] | None = None,
    sandbox_superclass_targets: tuple[int, int] | None = None,
    sandbox_eval_resume_va: int | None = None,
) -> tuple[bytes, dict[str, int]]:
    """Emit tiny ARM64e stub functions for macOS KPIs absent from iPadOS (CONFIG_CSR=0, AVP, QUOTA=0, etc.)."""
    insns: list[int] = []
    syms: dict[str, int] = {}

    def add_fn(name: str, words: list[int]) -> None:
        syms[name] = cave_va + len(insns) * 4
        insns.extend(words)

    # int csr_check(uint32_t mask): matches cave_csrctl cfg = 0x00000fef (EPERM=1 if disallowed)
    add_fn("_csr_check", [
        0x5281FDE8,  # mov w8, #0x0fef
        0x6A28001F,  # bics wzr, w0, w8
        0x1A9F07E0,  # cset w0, ne
        0xD65F03C0,  # ret
    ])
    # Quarantine: x20 = "0081;..." for user space. Sets QTN_FLAG_DO_NOT_TRANSLOCATE (0x0100) in it
    add_fn("__qtn_no_translocate_hook", [
        0x39400688,  # ldrb w8, [x20, #1]
        0x4A481909,  # eor w9, w8, w8, lsr #6 (the ASCII letters are odd where the digits are even)
        0x2A2903E9,  # mvn w9, w9
        0x12000129,  # and w9, w9, #1
        0x0B090108,  # add w8, w8, w9
        0x39000688,  # strb w8, [x20, #1]
        0xAA1403E0,  # mov x0, x20
        0xD65F03C0,  # ret
    ])
    # int csr_get_active_config(uint32_t *out): *out = 0x0fef; return 0
    add_fn("_csr_get_active_config", [
        0x5281FDE8,  # mov w8, #0x0fef
        0xB4000040,  # cbz x0, +8
        0xB9000008,  # str w8, [x0]
        0x52800000,  # mov w0, #0
        0xD65F03C0,  # ret
    ])
    # AppleVirtualPlatformIdentity stubs -> 0 (Encode/Send return OSSharedPtr<ProtocolMessage>,
    # GetMessage returns bool; returning 0xe00002c7 causes NULL-check bypass & data abort).
    ret_zero = [
        0xD2800000,  # mov x0, #0
        0xD65F03C0,  # ret
    ]
    ret_enotsup = [
        0x528005A0,  # mov w0, #45 (ENOTSUP)
        0xD65F03C0,  # ret
    ]
    for nm in (
        "__ZN28AppleVirtualPlatformIdentity19ProtocolMessageSendE11OSSharedPtrINS_15ProtocolMessageEERKNS_25ProtocolMessageDescriptorE",
        "__ZN28AppleVirtualPlatformIdentity21ProtocolMessageEncodeE36AppleVirtualPlatformMessageSubsystemjRKNS_25ProtocolMessageDescriptorEPKv",
        "__ZN28AppleVirtualPlatformIdentity25ProtocolMessageGetMessageE11OSSharedPtrINS_15ProtocolMessageEE36AppleVirtualPlatformMessageSubsystemjRKNS_25ProtocolMessageDescriptorEPPKv",
    ):
        add_fn(nm, ret_zero)
    # AppleVirtualPlatformSealedRegisters::sealedRegisterUpdate -> 0
    add_fn("__ZN35AppleVirtualPlatformSealedRegisters20sealedRegisterUpdateEPKhyS1_m", [
        0x52800000,  # mov w0, #0
        0xD65F03C0,  # ret
    ])
    # UInt32 _GetGlobalEventFlags(void) (macOS IOHIDFamily modifier query for AppleHIDMouse)
    add_fn("__GetGlobalEventFlags", [
        0x52800000,  # mov w0, #0
        0xD65F03C0,  # ret
    ])
    # triggers.kext stubs (absent on iPadOS; smbfs only uses them for DFS referral/remount triggers)
    add_fn("_trigger_new", ret_zero)
    add_fn("_trigger_free", [0xD65F03C0])
    add_fn("_SMBRemountServer", ret_enotsup)

    # CONFIG_QUOTA=0 stubs for HFS.kext:
    # Real XNU dqget(id, qfp, type, dqp) sets *dqp = NODQUOT (NULL) and returns
    # EINVAL (22) when quotas are not active; hfs_getinoquota/hfs_makenode/hfs_chkdq
    # explicitly check `error != 0 && error != EINVAL`, so returning ENOTSUP (45)
    # breaks HFS+ unlink and symlink with errno 45 (Finder -1426).
    for nm in (
        "_dqisinitialized", "_dqhashinit", "_dqfileinit", "_dqfileclose", "_dqflush",
        "_dqlock", "_dqreclaim", "_dqrele", "_dqsync", "_dqsync_orphans", "_dqunlock", "_qf_put",
    ):
        add_fn(nm, ret_zero)
    add_fn("_dqget", [
        0xB4000043,  # cbz x3, #8
        0xF900007F,  # str xzr, [x3]  (*dqp = NULL)
        0x528002C0,  # mov w0, #22    (EINVAL)
        0xD65F03C0,  # ret
    ])
    for nm in ("_dqfileopen", "_qf_get", "_fifo_advlock"):
        add_fn(nm, ret_enotsup)

    # Exact macOS _buf_bread(vp, blkno, size, cred, bpp) wrapper for cd9660.kext ->
    # _buf_breadn(vp, blkno, size, NULL, NULL, 0, cred, bpp) (identical to XNU vfs_bio.c).
    if symbols and "_buf_breadn" in symbols:
        bb_base = cave_va + len(insns) * 4
        syms["_buf_bread"] = bb_base
        insns.extend([
            0xAA0303E6,  # mov x6, x3   (cred)
            0xAA0403E7,  # mov x7, x4   (bpp)
            0xD2800003,  # mov x3, #0   (rablks = NULL)
            0xD2800004,  # mov x4, #0   (rasizes = NULL)
            0x52800005,  # mov w5, #0   (nrablks = 0)
            _encode_b(bb_base + 0x14, symbols["_buf_breadn"], link=False),
        ])

    # Legacy BSD __MALLOC(size, type, flags) / __FREE(addr, type) for ALF.kext (compiled out on iPadOS).
    # Stores 16-byte size header before returned buffer and delegates to _kalloc_ext / _kfree_ext on KHEAP_DEFAULT.
    if symbols and "_kalloc_ext" in symbols and "_kfree_ext" in symbols and "_KHEAP_DEFAULT" in symbols:
        kheap_va = symbols["_KHEAP_DEFAULT"]
        kalloc_va = symbols["_kalloc_ext"]
        kfree_va = symbols["_kfree_ext"]

        # __MALLOC(x0=size, x1=type, x2=flags)
        m_base = cave_va + len(insns) * 4
        syms["__MALLOC"] = m_base
        m_words = [
            0xB4000220,  # +0x00: cbz x0, +0x44 (ret_null)
            0xA9BE7BFD,  # +0x04: stp x29, x30, [sp, #-32]!
            0xF9000BF3,  # +0x08: str x19, [sp, #16]
            0x91004013,  # +0x0c: add x19, x0, #16
            0x12000848,  # +0x10: and w8, w2, #7 (M_NOWAIT/M_ZERO -> Z_NOWAIT/Z_ZERO)
            0x52820009,  # +0x14: mov w9, #0x1000
            0x72A00089,  # +0x18: movk w9, #4, lsl #16 (0x41000 matching OSObject::operator new)
            0x2A090102,  # +0x1c: orr w2, w8, w9
            _encode_adrp(m_base + 0x20, kheap_va & ~0xFFF, 0),  # +0x20: adrp x0, _KHEAP_DEFAULT@page
            0x91000000 | ((kheap_va & 0xFFF) << 10),           # +0x24: add x0, x0, #pageoff
            0xAA1303E1,  # +0x28: mov x1, x19
            0xD2800003,  # +0x2c: mov x3, #0
            _encode_b(m_base + 0x30, kalloc_va, link=True),    # +0x30: bl _kalloc_ext
            0xB4000060,  # +0x34: cbz x0, +0x0c (epil)
            0xF9000013,  # +0x38: str x19, [x0]
            0x91004000,  # +0x3c: add x0, x0, #16
            0xF9400BF3,  # +0x40: ldr x19, [sp, #16]
            0xA8C27BFD,  # +0x44: ldp x29, x30, [sp], #32
            0xD65F03C0,  # +0x48: ret
        ]
        # Fix cbz x0 offset: from +0x00 to +0x48 is 18 insns -> imm19=18 -> 0xB4000240
        m_words[0] = 0xB4000000 | (18 << 5) | 0
        insns.extend(m_words)

        # __FREE(x0=addr, x1=type)
        f_base = cave_va + len(insns) * 4
        syms["__FREE"] = f_base
        f_words = [
            0xB40000C0,  # +0x00: cbz x0, +0x18 (ret_done, 6 insns)
            0xD1004001,  # +0x04: sub x1, x0, #16
            0xF9400022,  # +0x08: ldr x2, [x1]
            _encode_adrp(f_base + 0x0C, kheap_va & ~0xFFF, 0),  # +0x0c: adrp x0, _KHEAP_DEFAULT@page
            0x91000000 | ((kheap_va & 0xFFF) << 10),           # +0x10: add x0, x0, #pageoff
            _encode_b(f_base + 0x14, kfree_va, link=False),    # +0x14: b _kfree_ext
            0xD65F03C0,  # +0x18: ret
        ]
        insns.extend(f_words)

    # Sandbox _match_iokit_registry_entry_byname helper: on macOS AGXDeviceUserClient inherits from
    # IOAccelDevice2 and AGXAccelerator from IOAccelerator, whereas on iPadOS AGXG11G they inherit
    # from IOGPUDeviceUserClient / IOAcceleratorES (no "IOAccel" prefix). Alias "IOAccel*" / "IOAccelerator"
    # patterns to also match "AGX*", "IOGPU*", and "IOAcceleratorES" so WindowServer & Metal apps work
    # cleanly under native macOS Seatbelt profiles.
    if sandbox_iokit_match_targets is not None and symbols and "_strncmp" in symbols:
        va_ok, va_miss, va_match = sandbox_iokit_match_targets
        strncmp_va = symbols["_strncmp"]
        h_base = cave_va + len(insns) * 4
        syms["__sandbox_iokit_match_hook"] = h_base

        def _b_cond(cond: int, delta_insns: int) -> int:
            return 0x54000000 | ((delta_insns & 0x7FFFF) << 5) | (cond & 0xF)

        # Clean 39-insn hook (idx 36=cbz w0 -> va_ok, 37=b va_miss, 38=b va_match)
        h_words = [
            _encode_b(h_base + 0x00, strncmp_va, link=True),  #  0: bl _strncmp
            0x35000000 | (5 << 5) | 0,                        #  1: cbnz w0, 6
            0x35000000 | (3 << 5) | 19,                       #  2: cbnz w19, 5
            0xF10036BF,                                       #  3: cmp x21, #13
            _b_cond(0x0, 2),                                  #  4: b.eq 6
            _encode_b(h_base + 0x14, va_ok, link=False),      #  5: b va_ok
            0xF1001EBF,                                       #  6: cmp x21, #7
            _b_cond(0x3, 29),                                 #  7: b.lo 36 (fallthrough)
            0xB94002C8,                                       #  8: ldr w8, [x22]
            0x5289E929,                                       #  9: mov w9, #0x4f49 ("IO")
            0x72AC6829,                                       # 10: movk w9, #0x6341, lsl #16 ("Ac")
            0x6B09011F,                                       # 11: cmp w8, w9
            _b_cond(0x1, 24),                                 # 12: b.ne 36
            0x79400AC8,                                       # 13: ldrh w8, [x22, #4] ("ce")
            0x528CAC69,                                       # 14: mov w9, #0x6563
            0x6B09011F,                                       # 15: cmp w8, w9
            _b_cond(0x1, 20),                                 # 16: b.ne 36
            0x39401AC8,                                       # 17: ldrb w8, [x22, #6] ('l')
            0x7101B11F,                                       # 18: cmp w8, #0x6c
            _b_cond(0x1, 17),                                 # 19: b.ne 36
            0x34000000 | (18 << 5) | 0,                       # 20: cbz w0, 38 (ret_match)
            0x79400308,                                       # 21: ldrh w8, [x24] ("AG")
            0x5288E829,                                       # 22: mov w9, #0x4741
            0x6B09011F,                                       # 23: cmp w8, w9
            _b_cond(0x1, 4),                                  # 24: b.ne 28
            0x39400B08,                                       # 25: ldrb w8, [x24, #2] ('X')
            0x7101611F,                                       # 26: cmp w8, #0x58
            _b_cond(0x0, 11),                                 # 27: b.eq 38 (ret_match)
            0xB9400308,                                       # 28: ldr w8, [x24] ("IOGP")
            0x5289E929,                                       # 29: mov w9, #0x4f49
            0x72AA08E9,                                       # 30: movk w9, #0x5047, lsl #16
            0x6B09011F,                                       # 31: cmp w8, w9
            _b_cond(0x1, 4),                                  # 32: b.ne 36
            0x39401308,                                       # 33: ldrb w8, [x24, #4] ('U')
            0x7101551F,                                       # 34: cmp w8, #0x55
            _b_cond(0x0, 3),                                  # 35: b.eq 38 (ret_match)
            # idx 36 (fallthrough): if w0 == 0 -> va_ok, else -> va_miss
            0x34000000 | (((-31) & 0x7FFFF) << 5) | 0,        # 36: cbz w0, 5 (b va_ok)
            _encode_b(h_base + 37 * 4, va_miss, link=False),  # 37: b va_miss
            _encode_b(h_base + 38 * 4, va_match, link=False), # 38: b va_match
        ]
        insns.extend(h_words)

    # Sandbox match_superclasses() hook (used by ALL Seatbelt iokit-registry-entry-class*,
    # iokit-user-client-class*, and iokit-connection filters):
    #   1) When an AGX* or IOGPU* class does not match directly, also test "IOAccelerator"
    #      (matches both exact "IOAccelerator" and prefix "IOAccel" rules in WindowServer.sb/system.sb).
    #   2) When AppleMultitouchTimestampSyncUC or AppleEmbeddedBluetoothForce does not match
    #      directly, also test "IOHIDEventServiceUserClient" (which WindowServer.sb permits for
    #      both iokit-open via prefix "IOHID" and unconditional iokit-set-properties, unblocking
    #      Apple Pencil 2 FireflyManager "Timestamp Sync Period" & "FireflyMessage" handshakes).
    if sandbox_superclass_targets is not None and symbols and "__ZNK11OSMetaClass12getClassNameEv" in symbols:
        va_next, va_matched = sandbox_superclass_targets
        get_cn_va = symbols["__ZNK11OSMetaClass12getClassNameEv"]
        s_base = cave_va + len(insns) * 4
        syms["__sandbox_iokit_superclass_hook"] = s_base

        # Small two-pass assembler for clean symbolic local labels
        ops: list[tuple] = []
        lbls: dict[str, int] = {}

        def _lbl(name: str) -> None:
            lbls[name] = len(ops)

        def _w(word: int) -> None:
            ops.append(("raw", word))

        def _br(kind: str, target: str | int, cond: int = 0, reg: int = 0) -> None:
            ops.append((kind, target, cond, reg))

        def _mov64(rd: int, val: int) -> None:
            _w(0xD2800000 | (((val >> 0) & 0xFFFF) << 5) | rd)
            for sh, hw in ((16, 1), (32, 2), (48, 3)):
                part = (val >> sh) & 0xFFFF
                if part:
                    _w(0xF2800000 | (hw << 21) | (part << 5) | rd)

        def _mov32(rd: int, val: int) -> None:
            _w(0x52800000 | ((val & 0xFFFF) << 5) | rd)
            hi = (val >> 16) & 0xFFFF
            if hi:
                _w(0x72A00000 | (hi << 5) | rd)

        _br("cbnz", "next", reg=25)                           # if (*matched) -> next
        _w(0xAA1603E0)                                        # mov x0, x22
        _br("bl_abs", get_cn_va)                              # bl OSMetaClass::getClassName
        _br("cbz", "next", reg=0)                             # if (!name) -> next
        # Check "AGX"
        _w(0x79400008)                                        # ldrh w8, [x0]
        _w(0x5288E829)                                        # mov w9, #0x4741 ("AG")
        _w(0x6B09011F)                                        # cmp w8, w9
        _br("bcond", "chk_iogpu", cond=0x1)                   # b.ne chk_iogpu
        _w(0x39400808)                                        # ldrb w8, [x0, #2] ('X')
        _w(0x7101611F)                                        # cmp w8, #0x58
        _br("bcond", "alias_ioaccel", cond=0x0)               # b.eq alias_ioaccel
        # Check "IOGPU"
        _lbl("chk_iogpu")
        _w(0xB9400008)                                        # ldr w8, [x0]
        _mov32(9, 0x50474F49)                                 # "IOGP"
        _w(0x6B09011F)                                        # cmp w8, w9
        _br("bcond", "chk_apple", cond=0x1)                   # b.ne chk_apple
        _w(0x39401008)                                        # ldrb w8, [x0, #4] ('U')
        _w(0x7101551F)                                        # cmp w8, #0x55
        _br("bcond", "alias_ioaccel", cond=0x0)               # b.eq alias_ioaccel
        # Check "Appl" prefix shared by AppleMultitouchTimestampSyncUC & AppleEmbeddedBluetoothForce
        _lbl("chk_apple")
        _w(0xB9400008)                                        # ldr w8, [x0, #0] ("Appl")
        _mov32(9, 0x6C707041)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        # Check "AppleMultitouchT" (AppleMultitouchTimestampSyncUC)
        _w(0xB9400408)                                        # ldr w8, [x0, #4] ("eMul")
        _mov32(9, 0x6C754D65)
        _w(0x6B09011F)
        _br("bcond", "chk_ebforce", cond=0x1)
        _w(0xB9400808)                                        # ldr w8, [x0, #8] ("tito")
        _mov32(9, 0x6F746974)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        _w(0xB9400C08)                                        # ldr w8, [x0, #12] ("uchT")
        _mov32(9, 0x54686375)
        _w(0x6B09011F)
        _br("bcond", "alias_iohid_uc", cond=0x0)
        _br("b_lbl", "next")
        # Check "AppleEmbeddedBluetoothFo" (AppleEmbeddedBluetoothForce)
        _lbl("chk_ebforce")
        _w(0xB9400408)                                        # ldr w8, [x0, #4] ("eEmb")
        _mov32(9, 0x626D4565)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        _w(0xB9400808)                                        # ldr w8, [x0, #8] ("edde")
        _mov32(9, 0x65646465)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        _w(0xB9400C08)                                        # ldr w8, [x0, #12] ("dBlu")
        _mov32(9, 0x756C4264)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        _w(0xB9401008)                                        # ldr w8, [x0, #16] ("etoo")
        _mov32(9, 0x6F6F7465)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        _w(0xB9401408)                                        # ldr w8, [x0, #20] ("thFo")
        _mov32(9, 0x6F466874)
        _w(0x6B09011F)
        _br("bcond", "next", cond=0x1)
        # Alias -> "IOHIDEventServiceUserClient" (27 chars + NUL = 32B on stack)
        _lbl("alias_iohid_uc")
        _mov64(8, 0x6576454449484F49)                         # "IOHIDEve"
        _mov64(9, 0x636976726553746E)                         # "ntServic"
        _mov64(10, 0x696C437265735565)                        # "eUserCli"
        _mov64(11, 0x0000000000746E65)                        # "ent\0"
        _w(0xA9BE27E8)                                        # stp x8, x9, [sp, #-32]!
        _w(0xA9012FEA)                                        # stp x10, x11, [sp, #16]
        _w(0xAA1803E0)                                        # mov x0, x24 (bool *matched)
        _w(0xAA1703E1)                                        # mov x1, x23 (profile)
        _w(0xAA1503E2)                                        # mov x2, x21 (filter_context)
        _w(0xAA1403E3)                                        # mov x3, x20 (pattern_id)
        _w(0x910003E4)                                        # mov x4, sp
        _w(0xD2800365)                                        # mov x5, #27
        _w(0xD28DD631)                                        # mov x17, #0x6eb1
        _w(0xD73F0A71)                                        # blraa x19, x17
        _w(0x910083FF)                                        # add sp, sp, #32
        _br("cbnz", "next", reg=0)
        _w(0x39400308)                                        # ldrb w8, [x24]
        _br("tbnz0", "matched", reg=8)
        _br("b_lbl", "next")
        # Alias -> "IOAccelerator" (13 chars + NUL = 16B on stack)
        _lbl("alias_ioaccel")
        _mov64(8, 0x656C656363414F49)                         # "IOAccele"
        _mov64(9, 0x000000726F746172)                         # "rator\0"
        _w(0xA9BF27E8)                                        # stp x8, x9, [sp, #-16]!
        _w(0xAA1803E0)                                        # mov x0, x24 (bool *matched)
        _w(0xAA1703E1)                                        # mov x1, x23 (profile)
        _w(0xAA1503E2)                                        # mov x2, x21 (filter_context)
        _w(0xAA1403E3)                                        # mov x3, x20 (pattern_id)
        _w(0x910003E4)                                        # mov x4, sp ("IOAccelerator")
        _w(0xD28001A5)                                        # mov x5, #13
        _w(0xD28DD631)                                        # mov x17, #0x6eb1
        _w(0xD73F0A71)                                        # blraa x19, x17
        _w(0x910043FF)                                        # add sp, sp, #16
        _br("cbnz", "next", reg=0)
        _w(0x39400308)                                        # ldrb w8, [x24]
        _br("tbnz0", "matched", reg=8)
        _lbl("next")
        _w(0xAA1603E0)                                        # mov x0, x22
        _br("b_abs", va_next)
        _lbl("matched")
        _br("b_abs", va_matched)

        s_words: list[int] = []
        for idx, op in enumerate(ops):
            pc = s_base + idx * 4
            kind = op[0]
            if kind == "raw":
                s_words.append(op[1])
            elif kind == "bl_abs":
                s_words.append(_encode_b(pc, op[1], link=True))
            elif kind == "b_abs":
                s_words.append(_encode_b(pc, op[1], link=False))
            elif kind == "b_lbl":
                s_words.append(_encode_b(pc, s_base + lbls[op[1]] * 4, link=False))
            elif kind == "bcond":
                delta = lbls[op[1]] - idx
                s_words.append(0x54000000 | ((delta & 0x7FFFF) << 5) | (op[2] & 0xF))
            elif kind == "cbz":
                delta = lbls[op[1]] - idx
                s_words.append(0xB4000000 | ((delta & 0x7FFFF) << 5) | op[3])
            elif kind == "cbnz":
                delta = lbls[op[1]] - idx
                s_words.append(0x35000000 | ((delta & 0x7FFFF) << 5) | op[3])
            elif kind == "tbnz0":
                delta = lbls[op[1]] - idx
                s_words.append(0x37000000 | ((delta & 0x3FFF) << 5) | op[3])
            else:
                raise ValueError(f"Unknown op {op}")
        insns.extend(s_words)

    # Sandbox _sb_evaluate+4 hook: allow mach-lookup for "com.macosonipad.agx_metal_proxy"
    # under EVERY Seatbelt profile (including custom Chromium/Electron/Firefox/WebKit GPU
    # sandboxes that do not include system.sb), matching Metal IOAccelDevice2 availability.
    if sandbox_eval_resume_va is not None:
        p_base = cave_va + len(insns) * 4
        syms["__sandbox_allow_agx_proxy_hook"] = p_base
        # 16 instructions + 8 words ("com.macosonipad.agx_metal_proxy\0", 32 bytes exact)
        # idx 0..13: fast check; idx 14: miss (pacibsp); idx 15: b sandbox_eval_resume_va; idx 16..23: literal
        svc_bytes = b"com.macosonipad.agx_metal_proxy\x00"
        assert len(svc_bytes) == 32
        p_words = [
            0xB4000002 | ((14 - 0) << 5),   #  0: cbz  x2, miss
            0x39400048,                     #  1: ldrb w8, [x2]
            0x71001D1F,                     #  2: cmp  w8, #7 (GLOBAL_NAME filter)
            0x54000001 | ((14 - 3) << 5),   #  3: b.ne miss
            0xF9406448,                     #  4: ldr  x8, [x2, #0xc8]
            0xB4000008 | ((14 - 5) << 5),   #  5: cbz  x8, miss
            0x10000009 | (((16 - 6) * 4 >> 2) << 5),  #  6: adr  x9, str_lit (+40 bytes)
            0x3840150A,                     #  7: ldrb w10, [x8], #1  (loop)
            0x3840152B,                     #  8: ldrb w11, [x9], #1
            0x6B0B015F,                     #  9: cmp  w10, w11
            0x54000001 | ((14 - 10) << 5),  # 10: b.ne miss
            0x3500000A | (((7 - 11) & 0x7FFFF) << 5), # 11: cbnz w10, loop
            0xD2800000,                     # 12: mov  x0, #0 (SB_RESULT_ALLOW)
            0xD65F03C0,                     # 13: ret
            0xD503237F,                     # 14: pacibsp (miss)
            _encode_b(p_base + 15 * 4, sandbox_eval_resume_va, link=False),  # 15: b _sb_evaluate+8
        ]
        p_words.extend(struct.unpack("<8I", svc_bytes))
        insns.extend(p_words)

    # AppleVirtualPlatformSealedRegisters::metaClassE -> zero slot in data_stub_va
    syms["__ZN35AppleVirtualPlatformSealedRegisters9metaClassE"] = data_stub_va
    # iPadOS AppleImage4 is compiled with IMAGE4_TARGET_EMBEDDED and omits these 3 descriptor
    # structs (only referenced by AppleVPKeyStore's _sealed_hashes_measure_cryptex, which we
    # stub to return 0 in-place so these slots are never dereferenced).
    syms["__image4_coprocessor_ap"] = data_stub_va + 0x40
    syms["__image4_coprocessor_cryptex1"] = data_stub_va + 0x80
    syms["__image4_trust_evaluation_sign"] = data_stub_va + 0xC0
    # macOS Sandbox.kext _audio_active flag (uint32_t, 0 when idle)
    syms["_audio_active"] = data_stub_va + 0x100
    return struct.pack(f"<{len(insns)}I", *insns), syms


def _rewrite_inner_macho_header(
    raw_buf: bytes,
    new_text_va: int,
    text_alloc_size: int,
    new_exec_va: int,
    exec_alloc_size: int,
    new_data_va: int,
    base_va: int,
    linkedit_vm: int,
    linkedit_vs: int,
    linkedit_fo: int,
    linkedit_fs: int,
    e_orig_va: int,
    d_orig_va: int,
) -> bytes:
    """Build a relocated MH_KEXT_BUNDLE header compatible with MH_FILESET LC_FILESET_ENTRY."""
    magic, ct, cs, _ft, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<8I", raw_buf, 0)
    out_cmds = bytearray()
    new_ncmds = 0
    off = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", raw_buf, off)
        chunk = bytearray(raw_buf[off : off + csz])
        if cmd == LC_SEGMENT_64:
            sn = bytes(chunk[8:24]).rstrip(b"\x00").decode()
            vm, vs, fo, fs, mp, ip, ns, sfl = struct.unpack_from("<QQQQIIII", chunk, 24)
            if sn == "__LINKINFO":
                # Build-time kmutil symbolset metadata (stripped in MH_FILESET kernelcaches)
                off += csz
                continue
            if sn == "__LINKEDIT":
                struct.pack_into("<QQQQIIII", chunk, 24, linkedit_vm, linkedit_vs, linkedit_fo, linkedit_fs, 1, 1, 0, 0)
                chunk = chunk[:72]
            else:
                if sn == "__TEXT":
                    delta = new_text_va - 0
                    new_vm = new_text_va
                    new_vs = text_alloc_size
                    new_fo = new_vm - base_va
                    new_fs = text_alloc_size
                elif sn == "__TEXT_EXEC":
                    delta = new_exec_va - e_orig_va
                    new_vm = new_exec_va
                    new_vs = exec_alloc_size
                    new_fo = new_vm - base_va
                    new_fs = exec_alloc_size
                elif sn in ("__DATA", "__DATA_CONST"):
                    delta = new_data_va - d_orig_va
                    new_vm = vm + delta
                    new_vs = vs
                    new_fo = new_vm - base_va
                    new_fs = vs
                else:
                    raise ValueError(f"Unexpected segment {sn!r} in KDK kext")
                struct.pack_into("<QQQQ", chunk, 24, new_vm, new_vs, new_fo, new_fs)
                soff = 72
                for _s in range(ns):
                    s_addr, s_sz, s_off = struct.unpack_from("<QQI", chunk, soff + 32)
                    s_new_addr = s_addr + delta
                    s_new_off = (s_new_addr - base_va) if s_off != 0 else 0
                    struct.pack_into("<QQI", chunk, soff + 32, s_new_addr, s_sz, s_new_off)
                    soff += 80
            out_cmds.extend(chunk)
            new_ncmds += 1
        elif cmd in (LC_UUID, LC_BUILD_VERSION):
            out_cmds.extend(chunk)
            new_ncmds += 1
        # Strip LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_SYMTAB, LC_DYSYMTAB, LC_FUNCTION_STARTS
        off += csz

    # Match stock MH_FILESET entry header flags (MH_DYLIB_IN_CACHE = 0x80000000)
    new_flags = (flags | 0x80000085) & ~0x00200000
    hdr = struct.pack("<8I", magic, ct, cs, 0xB, new_ncmds, len(out_cmds), new_flags, 0)
    if len(hdr) + len(out_cmds) > 32 + sizeofcmds:
        raise ValueError(f"Rewritten header grew ({len(hdr)+len(out_cmds)} > {32+sizeofcmds})")
    return hdr + bytes(out_cmds)


def _rewrite_chained_fixups_segment(
    buf: bytearray,
    cf_off: int,
    new_seg_idx_map: dict[int, int],
    total_segs: int,
    data_seg_idx: int,
    data_new_fo: int,
    data_new_pages: list[int],  # uint16_t page starts for each appended 16KB page
) -> int:
    """Rewrite LC_DYLD_CHAINED_FIXUPS at cf_off with remapped segment indices and appended __DATA pages."""
    fv, so, io, syo, ic, ifmt, sp = struct.unpack_from("<7I", buf, cf_off)
    old_so = cf_off + so
    old_sc = struct.unpack_from("<I", buf, old_so)[0]
    old_soffs = struct.unpack_from(f"<{old_sc}I", buf, old_so + 4)

    new_seg_blobs: dict[int, bytes] = {}
    for old_si, rel in enumerate(old_soffs):
        if rel == 0:
            continue
        new_si = new_seg_idx_map[old_si]
        sp_off = old_so + rel
        sz, psz, pfmt, sfo, mp, pc = struct.unpack_from("<IHHQIH", buf, sp_off)
        if new_si == data_seg_idx:
            old_pstarts = list(struct.unpack_from(f"<{pc}H", buf, sp_off + 22))
            all_pstarts = old_pstarts + data_new_pages
            new_sz = 22 + len(all_pstarts) * 2
            # Align to 4 bytes
            pad = (4 - (new_sz % 4)) % 4
            blob = struct.pack("<IHHQIH", new_sz + pad, psz, pfmt, data_new_fo, mp, len(all_pstarts))
            blob += struct.pack(f"<{len(all_pstarts)}H", *all_pstarts) + b"\x00" * pad
            new_seg_blobs[new_si] = blob
        else:
            new_seg_blobs[new_si] = bytes(buf[sp_off : sp_off + sz])

    # Assemble dyld_chained_starts_in_image (8-byte align first segment table to match stock KC)
    hdr_sz = 4 + total_segs * 4
    cur_rel = hdr_sz
    while (0x1C + cur_rel) % 8 != 0:
        cur_rel += 4
    rel_pad = cur_rel - hdr_sz
    rel_table = [0] * total_segs
    body = bytearray()
    for si in range(total_segs):
        if si in new_seg_blobs:
            rel_table[si] = cur_rel
            b = new_seg_blobs[si]
            body.extend(b)
            cur_rel += len(b)

    starts_blob = struct.pack("<I", total_segs) + struct.pack(f"<{total_segs}I", *rel_table) + (b"\x00" * rel_pad) + bytes(body)
    new_cf_sz = 0x1C + len(starts_blob)
    if new_cf_sz > PAGE_SIZE:
        raise ValueError(f"Rebuilt LC_DYLD_CHAINED_FIXUPS ({new_cf_sz:#x}) exceeds 16KB")
    new_hdr = struct.pack("<7I", fv, 0x1C, new_cf_sz, new_cf_sz, 0, ifmt, sp)
    buf[cf_off : cf_off + new_cf_sz] = new_hdr + starts_blob
    return new_cf_sz


def plan_kext_placement(
    fk: FilesetKernel, prepared: list[PreparedKext], reclaim_bids: list[str],
    *, reserved: list[tuple[int, int]] | None = None,
) -> tuple[dict[str, tuple[int, int]] | None, list[list], list[list]]:
    """Plan without mutating the kernel, its allocations or prepared extensions."""
    s_pi = fk.segments_by_name["__PRELINK_INFO"]
    stub_exec_va, stub_exec_sz = s_pi.vmaddr, ADRP_ALIGN
    exclusions = [*getattr(fk, "_allocated_caves", ()), *(reserved or ())]

    def _align_down(val: int, align: int = ADRP_ALIGN) -> int:
        return val & ~(align - 1)

    def _build_pools(reclaim_bids: list[str]) -> tuple[list[list], list[list]]:
        ro_p: list[list] = []
        rox_p: list[list] = [["__PRELINK_INFO_tail", stub_exec_va + stub_exec_sz, s_pi.vmsize - stub_exec_sz]]
        for bid in reclaim_bids:
            ent = fk.entries.get(bid)
            if ent is None:
                continue
            tseg = ent.segments.get("__TEXT")
            eseg = ent.segments.get("__TEXT_EXEC")
            if tseg is not None:
                lo, hi = _align_up(tseg.vmaddr, ADRP_ALIGN), _align_down(tseg.vmaddr + tseg.vmsize, ADRP_ALIGN)
                if hi > lo:
                    ro_p.append([f"{bid}.__TEXT", lo, hi - lo])
            if eseg is not None:
                lo, hi = _align_up(eseg.vmaddr, ADRP_ALIGN), _align_down(eseg.vmaddr + eseg.vmsize, ADRP_ALIGN)
                # Exclude any range already claimed by earlier kernel caves (e.g. rosetta_cave,
                # sysv_shm_cave, arm64_emu_fhm_cave). Sort by start VA so multiple interior
                # exclusions in the same reclaimed kext pool never overlap.
                for alo, ahi in sorted(exclusions):
                    if not (ahi <= lo or alo >= hi):
                        alo_a = _align_down(alo, ADRP_ALIGN)
                        ahi_a = _align_up(ahi, ADRP_ALIGN)
                        if alo_a <= lo:
                            lo = max(lo, ahi_a)
                        elif ahi_a >= hi:
                            hi = min(hi, alo_a)
                        else:
                            if alo_a > lo:
                                rox_p.append([f"{bid}.__TEXT_EXEC", lo, alo_a - lo])
                            lo = ahi_a
                if hi > lo:
                    rox_p.append([f"{bid}.__TEXT_EXEC", lo, hi - lo])
        return ro_p, rox_p

    ro_p, rox_p = _build_pools(reclaim_bids)
    ro_rem = [list(p) for p in ro_p]
    rox_rem = [list(p) for p in rox_p]
    placed_t: dict[str, int] = {}
    placed_e: dict[str, int] = {}
    # First-Fit Decreasing for __TEXT_EXEC across ROX pools (tightest resource)
    for pk in sorted(prepared, key=lambda p: -p.exec_alloc_size):
        for pool in rox_rem:
            if pool[2] >= pk.exec_alloc_size:
                placed_e[pk.name] = pool[1]
                pool[1] += pk.exec_alloc_size
                pool[2] -= pk.exec_alloc_size
                break
        else:
            return None, ro_p, rox_p
    # First-Fit Decreasing for __TEXT across RO pools (fallback to spare ROX pools if no RO pool)
    for pk in sorted(prepared, key=lambda p: -p.text_alloc_size):
        for pool in ro_rem + rox_rem:
            if pool[2] >= pk.text_alloc_size:
                placed_t[pk.name] = pool[1]
                pool[1] += pk.text_alloc_size
                pool[2] -= pk.text_alloc_size
                break
        else:
            return None, ro_p, rox_p
    return {pk.name: (placed_t[pk.name], placed_e[pk.name]) for pk in prepared}, ro_p, rox_p



def port_kexts(
    fk: FilesetKernel,
    kext_names: list[str],
    symmap_path: Path | None = None,
    kdk_root: Path | None = None,
    verbose: bool = True,
    donor_kc: str | Path | None = None,
    *,
    preserve_bids: frozenset[str] = frozenset(),
) -> dict:
    """Relocate and link `kext_names` into `fk` in-place.

    `donor_kc` is an older iPadOS kernelcache with drivers that `fk` lacks (see kext_donor).
    `preserve_bids` are stock kexts that this must neither overwrite nor remove.
    """
    if not kext_names:
        return {"ported": []}
    if kdk_root is None:
        kdk_root = discover_kdk_root()
    if symmap_path is None:
        symmap_path = resolve_symmap_path(fk.source_path)

    if symmap_path and symmap_path.is_file():
        sm_data = json.loads(symmap_path.read_text())
        symbols: dict[str, int] = dict(sm_data["symbols"])
    else:
        from .symmap import build_symbol_map
        if not fk.source_path:
            raise ValueError("symmap_path required when FilesetKernel has no source_path")
        sm_data = build_symbol_map(fk.source_path, kdk_root=kdk_root, verbose=verbose)
        if symmap_path is not None:
            symmap_path.parent.mkdir(parents=True, exist_ok=True)
            symmap_path.write_text(json.dumps(sm_data))
        symbols = dict(sm_data["symbols"])

    # Apply KPI aliases
    for alias, target in SYMBOL_ALIASES.items():
        if alias not in symbols and target in symbols:
            symbols[alias] = symbols[target]

    # Guard against call-graph symmap collision where 2-arg _IOFreeData(addr, size) gets
    # mapped to its 3-arg callee _kfree_ext(kheap, addr, size) (due to inlining in stock kexts).
    if symbols.get("_IOFreeData") == symbols.get("_kfree_ext") and "_kfree_ext" in symbols:
        kfree_ext_va = symbols["_kfree_ext"]
        fixed_iofd = None
        scan_anchor = symbols.get("_IOFreeDataShareable") or symbols.get("_IOMallocZeroData")
        if scan_anchor:
            for cand in range(scan_anchor - 0x200, scan_anchor + 0x200, 4):
                if cand == symbols.get("_IOFreeDataShareable"):
                    continue
                fo = cand - fk.base_va
                if fo < 0 or fo + 0x30 > len(fk.buf):
                    continue
                w0, w1, w_bl = (
                    struct.unpack_from("<I", fk.buf, fo)[0],
                    struct.unpack_from("<I", fk.buf, fo + 4)[0],
                    struct.unpack_from("<I", fk.buf, fo + 0x28)[0],
                )
                if (w0 & 0xFF00001F) == 0xB4000000 and w1 == 0xD503237F and (w_bl & 0xFC000000) == 0x94000000:
                    imm = w_bl & 0x03FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    if cand + 0x28 + imm * 4 == kfree_ext_va:
                        fixed_iofd = cand
                        break
        if fixed_iofd is None:
            raise LookupError(f"_IOFreeData collided with _kfree_ext ({kfree_ext_va:#x}) and could not be re-anchored")
        if verbose:
            print(f"[kextport] corrected _IOFreeData: {kfree_ext_va:#x} (_kfree_ext) -> {fixed_iofd:#x}")
        symbols["_IOFreeData"] = fixed_iofd

    # Guard against symmap mapping _kOSBooleanTrue/_kOSBooleanFalse (OSBoolean * const &,
    # i.e. a pointer to gOSBooleanTrue/False in __DATA_CONST) directly to gOSBooleanTrue/False.
    # Kexts double-dereference kOSBooleanTrue (GOT -> &gOSBooleanTrue -> OSBoolean*).
    for kname, gname in (("_kOSBooleanTrue", "__ZL14gOSBooleanTrue"), ("_kOSBooleanFalse", "__ZL15gOSBooleanFalse")):
        g_va = symbols.get(gname)
        k_va = symbols.get(kname)
        if g_va and k_va == g_va:
            dc = fk.segments_by_name.get("__DATA_CONST")
            if dc:
                tgt_rel = g_va - fk.base_va
                hits = []
                for fo in range(dc.fileoff, dc.fileoff + dc.filesize, 8):
                    v = struct.unpack_from("<Q", fk.buf, fo)[0]
                    if (v >> 63) == 0 and (v & ((1 << 30) - 1)) == tgt_rel:
                        hits.append(fk.base_va + fo)
                if len(hits) != 1:
                    raise LookupError(f"{kname} collided with {gname} ({g_va:#x}); found {len(hits)} __DATA_CONST refs")
                if verbose:
                    print(f"[kextport] corrected {kname}: {g_va:#x} ({gname}) -> {hits[0]:#x}")
                symbols[kname] = hits[0]

    # Resolve the real typed __ZN9IOServicenwEm (IOService::operator new(size_t)) instead of
    # aliasing to __ZN8OSObjectnwEm (KHEAP_DEFAULT). Aliasing allocates from early.kalloc.192
    # while __ZN9IOServiceD0Ev frees to IOService's kalloc_type_view (early.kalloc.160),
    # panicking in zfree_ext @zalloc.c:782 whenever a ported kext destroys `new IOService()`.
    if "__ZN9IOServicenwEm" not in symbols:
        d0_va = symbols.get("__ZN9IOServiceD0Ev")
        c2_va = symbols.get("__ZN9IOServiceC2Ev")
        if d0_va and c2_va:
            # Extract IOService's kalloc_type_view VA from __ZN9IOServiceD0Ev+0x40 (adrp x0; add x0)
            def _decode_adrp_add_x(pc: int, reg: int) -> int | None:
                fo = fk.va_to_off(pc)
                w0, w1 = struct.unpack_from("<II", fk.buf, fo)
                if (w0 & 0x9F00001F) != (0x90000000 | reg):
                    return None
                if (w1 & 0xFFC003FF) != (0x91000000 | (reg << 5) | reg):
                    return None
                imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 0x3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                return (pc & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)

            kt_va = _decode_adrp_add_x(d0_va + 0x40, 0)
            nw_hits: list[int] = []
            if kt_va is not None:
                for off in range(0, 0x200, 4):
                    cand = c2_va + off
                    fo = fk.va_to_off(cand)
                    w0, w1 = struct.unpack_from("<II", fk.buf, fo)
                    w_and, w_cmp = struct.unpack_from("<II", fk.buf, fo + 0x1C)
                    if (
                        w0 == 0xD503237F  # pacibsp
                        and w1 == 0xA9BE4FF4  # stp x20, x19, [sp, #-0x20]!
                        and w_and == 0x92405D08  # and x8, x8, #0xffffff
                        and w_cmp == 0xEB08001F  # cmp x0, x8
                        and _decode_adrp_add_x(cand + 0x48, 0) == kt_va
                    ):
                        nw_hits.append(cand)
            if len(nw_hits) != 1:
                raise LookupError(f"Could not uniquely locate __ZN9IOServicenwEm (kt_view={kt_va}, hits={nw_hits})")
            symbols["__ZN9IOServicenwEm"] = nw_hits[0]
            if verbose:
                print(f"[kextport] anchored __ZN9IOServicenwEm -> {nw_hits[0]:#x} (kt_view={kt_va:#x})")

            # Also separate complete-object __ZN9IOServiceC1Ev (which increments gMetaClass
            # instanceCount) from base-class __ZN9IOServiceC2Ev when symmap merges them.
            mc_va = symbols.get("__ZN9IOService10gMetaClassE")
            if mc_va and symbols.get("__ZN9IOServiceC1Ev") == c2_va:
                c1_hits: list[int] = []
                for off in range(0x40, 0x100, 4):
                    cand = nw_hits[0] + off
                    fo = fk.va_to_off(cand)
                    w0, w1 = struct.unpack_from("<II", fk.buf, fo)
                    if w0 == 0x52800028 and w1 == 0xB9000808 and _decode_adrp_add_x(cand + 0x24, 9) == mc_va:
                        c1_hits.append(cand)
                if len(c1_hits) == 1:
                    if verbose:
                        print(f"[kextport] corrected __ZN9IOServiceC1Ev: {c2_va:#x} (C2) -> {c1_hits[0]:#x}")
                    symbols["__ZN9IOServiceC1Ev"] = c1_hits[0]

    # Dynamically resolve missing non-virtual IOPMPowerSource getters/setters (used by
    # AppleCallbackPowerSource / IOHIDPowerSource) from IOPMPowerSource::init key-slot
    # offsets and the contiguous setter/getter blocks after setPSProperty / externalConnected.
    ps_need = {
        "__ZN15IOPMPowerSource19setBatteryInstalledEb": ("setter", "BatteryInstalled"),
        "__ZN15IOPMPowerSource14setMaxCapacityEj": ("setter", "MaxCapacity"),
        "__ZN15IOPMPowerSource15currentCapacityEv": ("getter", "CurrentCapacity"),
        "__ZN15IOPMPowerSource11maxCapacityEv": ("getter", "MaxCapacity"),
    }
    if any(k not in symbols for k in ps_need):
        ps_init = symbols.get("__ZN15IOPMPowerSource4initEv")
        ps_setp = symbols.get("__ZN15IOPMPowerSource13setPSPropertyEPK8OSSymbolP8OSObject")
        ps_extc = symbols.get("__ZN15IOPMPowerSource17externalConnectedEv")
        if ps_init and ps_setp and ps_extc:
            key_offs: dict[str, int] = {}
            init_fo = fk.va_to_off(ps_init)
            last_str: str | None = None
            for off in range(0, 0x240, 4):
                w = struct.unpack_from("<I", fk.buf, init_fo + off)[0]
                pc = ps_init + off
                if (w & 0x9F00001F) == 0x90000000 and off + 4 < 0x240:
                    w2 = struct.unpack_from("<I", fk.buf, init_fo + off + 4)[0]
                    if (w2 & 0xFFC003FF) == 0x91000000:
                        imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                        if imm & (1 << 20):
                            imm -= 1 << 21
                        sva = (pc & ~0xFFF) + (imm << 12) + ((w2 >> 10) & 0xFFF)
                        sfo = fk.va_to_off(sva)
                        if sfo is not None and 0 <= sfo < len(fk.buf):
                            end = fk.buf.find(b"\x00", sfo, sfo + 64)
                            if end > sfo:
                                last_str = bytes(fk.buf[sfo:end]).decode("ascii", "ignore")
                elif (w & 0xFFC003FF) == 0xF9000260 and last_str:
                    field_off = ((w >> 10) & 0xFFF) * 8
                    if 0x98 <= field_off <= 0x130:
                        key_offs[last_str] = field_off
                    last_str = None

            def _scan_ps_block(start_va: int, end_va: int) -> dict[int, int]:
                fn_by_key: dict[int, int] = {}
                cur_fn: int | None = None
                cur_keys: set[int] = set()

                def _flush() -> None:
                    if cur_fn is not None and len(cur_keys) == 1:
                        koff = next(iter(cur_keys))
                        fn_by_key.setdefault(koff, cur_fn)

                sfo = fk.va_to_off(start_va)
                for off in range(0, end_va - start_va, 4):
                    w = struct.unpack_from("<I", fk.buf, sfo + off)[0]
                    if w == 0xD503237F:  # pacibsp
                        _flush()
                        cur_fn = start_va + off
                        cur_keys = set()
                    elif cur_fn is not None and (w & 0xFFC00000) == 0xF9400000:
                        rn = (w >> 5) & 31
                        imm = ((w >> 10) & 0xFFF) * 8
                        if rn in (0, 19, 20) and 0x98 <= imm <= 0x120:
                            cur_keys.add(imm)
                _flush()
                return fn_by_key

            setters = _scan_ps_block(ps_setp + 4, ps_extc)
            getters = _scan_ps_block(ps_extc + 4, ps_extc + 0x900)
            for sym_name, (kind, key_name) in ps_need.items():
                if sym_name in symbols:
                    continue
                koff = key_offs.get(key_name)
                if koff is None:
                    continue
                va = (setters if kind == "setter" else getters).get(koff)
                if va is not None:
                    symbols[sym_name] = va
                    if verbose:
                        print(f"[kextport] anchored {sym_name} -> {va:#x} (key {key_name} @ +{koff:#x})")

    # Dynamically anchor duplicate-body endian involutions in AppleDiskImagesKernelBacked
    # (BigToHost and HostToBig have identical 84-byte rev32/rev64 bodies, so symmap's
    # unique-hash pass skips them; needed by AppleDiskImagesSparseDiskImage.kext).
    di_need = (
        "_DI_SparseFileHeaderNode_BigToHost",
        "_DI_SparseFileHeaderNode_HostToBig",
        "_DI_SparseFileIndexNode_BigToHost",
        "_DI_SparseFileIndexNode_HostToBig",
    )
    if any(k not in symbols for k in di_need) and "com.apple.driver.DiskImages.KernelBacked" in fk.entries:
        kb_seg = fk.entries["com.apple.driver.DiskImages.KernelBacked"].segments["__TEXT_EXEC"]
        kb_bytes = bytes(fk.buf[kb_seg.fileoff : kb_seg.fileoff + kb_seg.filesize])
        # First 32 bytes uniquely identify the HeaderNode vs IndexNode rev32/rev/rev64 swapper.
        for pair_syms, pat_hex in (
            (
                ("_DI_SparseFileHeaderNode_BigToHost", "_DI_SparseFileHeaderNode_HostToBig"),
                "5f2403d50000c03d0008206e0000803d081040b90809c05a081000b90040c13c",
            ),
            (
                ("_DI_SparseFileIndexNode_BigToHost", "_DI_SparseFileIndexNode_HostToBig"),
                "5f2403d5000040fd0008202e000000fd080840b90809c05a080800b908c040f8",
            ),
        ):
            pat = bytes.fromhex(pat_hex)
            hits: list[int] = []
            pos = 0
            while True:
                idx = kb_bytes.find(pat, pos)
                if idx == -1:
                    break
                hits.append(kb_seg.vmaddr + idx)
                pos = idx + 4
            if len(hits) >= 1:
                for i, sn in enumerate(pair_syms):
                    if sn not in symbols:
                        va = hits[i] if i < len(hits) else hits[0]
                        symbols[sn] = va
                        if verbose:
                            print(f"[kextport] anchored {sn} -> {va:#x}")

    # Dynamically anchor 4 trivial SCSITask leaf accessors in IOSCSIArchitectureModelFamily
    # (needed by SCSITaskUserClient.kext for external USB/UAS SMART & SCSI pass-through).
    scsi_need = (
        ("__ZN8SCSITask13GetDataBufferEv", "5f2403d5003040f9c0035fd6"),
        ("__ZN8SCSITask20GetAutoSenseDataSizeEv", "5f2403d500484339c0035fd6"),
        ("__ZN8SCSITask28SetApplicationLayerReferenceEPv", "5f2403d5017c00f920008052c0035fd6"),
        ("__ZN8SCSITask28GetApplicationLayerReferenceEv", "5f2403d5007c40f9c0035fd6"),
    )
    if (
        any(sn not in symbols for sn, _ in scsi_need)
        and "com.apple.iokit.IOSCSIArchitectureModelFamily" in fk.entries
    ):
        scsi_seg = fk.entries["com.apple.iokit.IOSCSIArchitectureModelFamily"].segments["__TEXT_EXEC"]
        scsi_bytes = bytes(fk.buf[scsi_seg.fileoff : scsi_seg.fileoff + scsi_seg.filesize])
        for sn, pat_hex in scsi_need:
            if sn in symbols:
                continue
            idx = scsi_bytes.find(bytes.fromhex(pat_hex))
            if idx != -1:
                va = scsi_seg.vmaddr + idx
                symbols[sn] = va
                if verbose:
                    print(f"[kextport] anchored {sn} -> {va:#x}")

    global_vcall_map = _build_global_vcall_map(kdk_root, fk=fk)
    # Pre-collect all exported symbols (including _RESERVED*) across the ported batch so
    # _prepare_kext keeps _RESERVED* vtable slots inherited from a ported base class.
    ported_exports: set[str] = set()
    for nm in kext_names:
        kd = _resolve_kext_dir(nm, kdk_root)
        pl = plistlib.loads((kd / "Contents/Info.plist").read_bytes())
        kp = kd / "Contents/MacOS" / pl["CFBundleExecutable"]
        for line in subprocess.check_output(["nm", "-arch", "arm64e", "-gU", str(kp)]).decode().splitlines():
            p = line.split()
            if len(p) >= 3:
                ported_exports.add(p[2])
    prepared = [_prepare_kext(nm, kdk_root, global_vcall_map, ported_exports=ported_exports) for nm in kext_names]
    # Share unambiguous vcall shifts across all prepared kexts (handles bidirectional subclass calls),
    # while letting each kext's own unambiguous vtable entry win if another kext collides on (mo, div).
    shared_unambig = {k: next(iter(vs)) for k, vs in global_vcall_map.items() if len(vs) == 1}
    for pk in prepared:
        merged = dict(shared_unambig)
        merged.update(pk.vcall_map)
        pk.vcall_map = merged

    if donor_kc is not None:
        from .kext_donor import MAX98728_AMP, prepare_donor_kext

        # The kernel boots without it, so do not insist on a driver that does not fit
        try:
            prepared.append(
                prepare_donor_kext(MAX98728_AMP, FilesetKernel.from_file(donor_kc), fk, symbols, verbose)
            )
        except LookupError as e:
            print(f"  WARNING: the speakers will not work, their driver was left out: {e}")

    # Inspect stock top-level segments
    segs_by_name = fk.segments_by_name
    s_text = segs_by_name["__TEXT"]
    s_exec = segs_by_name["__TEXT_EXEC"]
    s_pi = segs_by_name["__PRELINK_INFO"]
    s_data = segs_by_name["__DATA"]
    s_link = segs_by_name["__LINKEDIT"]
    base_va = fk.base_va

    if s_pi.vmaddr != s_exec.vmaddr + s_exec.vmsize or s_data.vmaddr != s_pi.vmaddr + s_pi.vmsize:
        raise ValueError("Unexpected stock segment layout (expected __TEXT_EXEC | __PRELINK_INFO | __DATA)")

    # Reserve 4 KB at the start of vacated __PRELINK_INFO for stub cave + 16 KB in __DATA for stub slots
    stub_exec_va = s_pi.vmaddr
    stub_exec_sz = ADRP_ALIGN
    stub_data_va = s_link.vmaddr  # start of expanded __DATA
    stub_data_sz = PAGE_SIZE

    reclaim_bids: list[str] = sorted({KEXT_REPLACEMENTS[pk.name] for pk in prepared if pk.name in KEXT_REPLACEMENTS and KEXT_REPLACEMENTS[pk.name] in fk.entries})
    if preserve_bids.intersection(reclaim_bids):
        raise ValueError("Cannot preserve an extension selected for replacement")
    if preserve_bids.difference(fk.entries):
        raise ValueError("Requested extension to preserve is missing")
    packed, ro_pools, rox_pools = plan_kext_placement(fk, prepared, reclaim_bids)
    if packed is None:
        for extra_bid in EXTRA_RECLAIM_BIDS:
            if extra_bid in fk.entries and extra_bid not in reclaim_bids and extra_bid not in preserve_bids:
                reclaim_bids.append(extra_bid)
                packed, ro_pools, rox_pools = plan_kext_placement(fk, prepared, reclaim_bids)
                if packed is not None:
                    break
    if packed is None:
        tot_t = sum(pk.text_alloc_size for pk in prepared)
        tot_e = sum(pk.exec_alloc_size for pk in prepared)
        raise ValueError(
            f"Ported kexts TEXT ({tot_t:#x}) + EXEC ({tot_e:#x}) could not fit in RO/ROX pools "
            f"(ro={sum(p[2] for p in ro_pools):#x}, rox={sum(p[2] for p in rox_pools):#x})"
        )

    cur_data_va = stub_data_va + stub_data_sz
    for pk in prepared:
        pk.new_text_va, pk.new_exec_va = packed[pk.name]
        pk.new_data_va = cur_data_va
        cur_data_va += pk.data_dc_size

    exec_used = stub_exec_sz + sum(pk.exec_alloc_size for pk in prepared)
    text_used = sum(pk.text_alloc_size for pk in prepared)
    data_grow = cur_data_va - s_link.vmaddr

    # Check if Sandbox is in prepared so we can emit IOKit class alias hooks in stub cave
    sb_iokit_targets: tuple[int, int, int] | None = None
    sb_superclass_targets: tuple[int, int] | None = None
    sb_ms_hook_orig: int | None = None
    sb_eval_resume_va: int | None = None
    sb_pk = next((p for p in prepared if p.name == "Sandbox"), None)
    if sb_pk is not None:
        sb_e_vm, _sb_e_vs, sb_e_fo, _sb_e_fs = sb_pk.segs["__TEXT_EXEC"]
        if "_sb_evaluate" in sb_pk.exports:
            sb_ev_orig = sb_pk.exports["_sb_evaluate"]
            sb_eval_resume_va = sb_pk.new_exec_va + (sb_ev_orig - sb_e_vm) + 8
        if "_match_iokit_registry_entry_byname" in sb_pk.exports:
            sb_mi_orig = sb_pk.exports["_match_iokit_registry_entry_byname"]
            sb_mi_va = sb_pk.new_exec_va + (sb_mi_orig - sb_e_vm)
            sb_iokit_targets = (sb_mi_va + 0x84, sb_mi_va + 0xA8, sb_mi_va + 0xBC)
            # Locate static match_superclasses() immediately preceding _match_iokit_registry_entry_byname:
            # pattern: `mov x17, #0x6eb1` (0xD28DD631), `blraa x19, x17` (0xD73F0A71), ..., +0x14: `mov x0, x22` (0xAA1603E0)
            mi_fo = sb_e_fo + (sb_mi_orig - sb_e_vm)
            for back in range(0x10, 0x100, 4):
                w0, w1 = struct.unpack_from("<II", sb_pk.raw_buf, mi_fo - back)
                if w0 == 0xD28DD631 and w1 == 0xD73F0A71:
                    w_mov = struct.unpack_from("<I", sb_pk.raw_buf, mi_fo - back + 0x18)[0]
                    w_m0 = struct.unpack_from("<I", sb_pk.raw_buf, mi_fo - back + 0x2C)[0]
                    if w_mov == 0xAA1603E0 and w_m0 == 0x52800019:  # mov x0, x22 ... mov w25, #0
                        sb_ms_hook_orig = sb_mi_orig - back + 0x18
                        sb_ms_hook_va = sb_pk.new_exec_va + (sb_ms_hook_orig - sb_e_vm)
                        sb_superclass_targets = (sb_ms_hook_va + 0x04, sb_ms_hook_va + 0x14)
                        break
            if sb_superclass_targets is None:
                raise LookupError("Sandbox: could not locate match_superclasses() before _match_iokit_registry_entry_byname")

    # Emit stub cave & register stub symbols + cross-kext exports
    stub_code, stub_syms = _emit_stub_cave(
        stub_exec_va,
        stub_data_va,
        symbols=symbols,
        sandbox_iokit_match_targets=sb_iokit_targets,
        sandbox_superclass_targets=sb_superclass_targets,
        sandbox_eval_resume_va=sb_eval_resume_va,
    )
    if len(stub_code) > stub_exec_sz:
        raise ValueError(f"Stub cave ({len(stub_code):#x}) exceeds reserved {stub_exec_sz:#x}")
    symbols.update(stub_syms)
    for pk in prepared:
        e_orig = pk.segs["__TEXT_EXEC"][0]
        d_orig = pk.segs["__DATA"][0]
        for nm, orig_va in pk.exports.items():
            if orig_va < e_orig:
                symbols[nm] = pk.new_text_va + orig_va
            elif orig_va < d_orig:
                symbols[nm] = pk.new_exec_va + (orig_va - e_orig)
            else:
                symbols[nm] = pk.new_data_va + (orig_va - d_orig)

    # Check 100% symbol resolution BEFORE mutating fk.buf!
    all_missing: dict[str, list[str]] = {}
    for pk in prepared:
        miss = sorted({
            bnm for bnm, *_ in pk.binds.values()
            if "_RESERVED" not in bnm and bnm not in symbols
        })
        if miss:
            all_missing[pk.name] = miss
    if all_missing:
        lines = [f"Unresolved symbols in kextport:"]
        for kn, ms in all_missing.items():
            lines.append(f"  {kn} ({len(ms)}): {', '.join(ms)}")
        raise LookupError("\n".join(lines))

    # Build new __PRELINK_INFO XML first so we know its page-aligned size and can keep
    # __LINKEDIT as the final segment (matching stock MH_FILESET kernelcache layout).
    old_pi_bytes = bytes(fk.buf[s_pi.fileoff : s_pi.fileoff + s_pi.filesize])
    old_link_bytes = bytes(fk.buf[s_link.fileoff : s_link.fileoff + s_link.filesize])

    pl = plistlib.loads(old_pi_bytes.rstrip(b"\x00"))
    pl_list: list[dict] = pl["_PrelinkInfoDictionary"]
    # Drop replaced & reclaimed stock kexts from _PrelinkInfoDictionary (and LC_FILESET_ENTRY below).
    # On iPadOS (!XNU_TARGET_OS_OSX), OSMetaClass::postModLoad panics on duplicate class names
    # (e.g. AppleSEPKeyStore vs AppleVPKeyStore) and duplicate MAC policies (stock vs macOS Sandbox).
    neuter_bids = set(reclaim_bids) | (set(EXTRA_RECLAIM_BIDS) - preserve_bids)
    if neuter_bids:
        kept = []
        for d in pl_list:
            bid = d.get("CFBundleIdentifier")
            if bid in neuter_bids:
                if verbose:
                    print(f"[kextport] removed replaced/reclaimed {bid} from _PrelinkInfoDictionary")
                continue
            kept.append(d)
        pl["_PrelinkInfoDictionary"] = kept
        pl_list = kept

    present_bids = {d.get("CFBundleIdentifier") for d in pl_list if d.get("CFBundleIdentifier")}
    present_bids.update(pk.bundle_id for pk in prepared)

    for pk in prepared:
        d_orig = pk.segs["__DATA"][0]
        kmod_va = pk.new_data_va + (pk.kmod_info_orig_va - d_orig)
        entry_dict = dict(pk.info_plist)
        entry_dict["_PrelinkBundlePath"] = f"/System/Library/Extensions/{pk.name}.kext"
        entry_dict["_PrelinkExecutableLoadAddr"] = _u64_to_s64(pk.new_text_va)
        entry_dict["_PrelinkExecutableSourceAddr"] = _u64_to_s64(pk.new_text_va)
        entry_dict["_PrelinkExecutableRelativePath"] = pk.info_plist["CFBundleExecutable"]
        entry_dict["_PrelinkExecutableSize"] = int(pk.text_alloc_size + pk.exec_alloc_size + pk.data_dc_size)
        entry_dict["_PrelinkKmodInfo"] = _u64_to_s64(kmod_va)
        entry_dict["CFBundleSupportedPlatforms"] = ["iPhoneOS"]
        if pk.name in AUTO_START_KEXTS:
            entry_dict["OSBundleRequired"] = "Local-Root"
            if not entry_dict.get("IOKitPersonalities"):
                bid = entry_dict["CFBundleIdentifier"]
                entry_dict["IOKitPersonalities"] = {
                    bid: {
                        "CFBundleIdentifier": bid,
                        "CFBundleIdentifierKernel": bid,
                        "IOClass": "IOService",
                        "IOMatchCategory": bid,
                        "IOProviderClass": "IOResources",
                        "IOResourceMatch": "IOBSD",
                    }
                }
        # Populate CFBundleIdentifier on any personality dict that omits it (e.g. AppleVPKeyStore,
        # IOHIDPowerSource, AppleCallbackPowerSource, AppleUSBEEM, AppleUSBWCM), matching kmutil
        # prelinked kernelcache output (100% of stock personalities carry CFBundleIdentifier)
        # while preserving explicit cross-kext publishers via setdefault.
        pers = entry_dict.get("IOKitPersonalities")
        if isinstance(pers, dict):
            norm_pers = {}
            for pn, pv in pers.items():
                if isinstance(pv, dict):
                    pv_copy = dict(pv)
                    pv_copy.setdefault("CFBundleIdentifier", pk.bundle_id)
                    norm_pers[pn] = pv_copy
                else:
                    norm_pers[pn] = pv
            entry_dict["IOKitPersonalities"] = norm_pers
        # Strip stubbed-out dependencies (e.g. AppleVirtualPlatform, IOHIDSystem, triggers) absent
        # from stock __PRELINK_INFO so OSKext::resolveDependencies starts the kext cleanly.
        libs = entry_dict.get("OSBundleLibraries")
        if isinstance(libs, dict):
            entry_dict["OSBundleLibraries"] = {k: v for k, v in libs.items() if k in present_bids}
        pl_list.append(entry_dict)

    new_pi_xml = plistlib.dumps(pl, fmt=plistlib.FMT_XML, sort_keys=True) + b"\x00"
    new_pi_sz = _align_up(len(new_pi_xml))
    new_pi_padded = new_pi_xml + b"\x00" * (new_pi_sz - len(new_pi_xml))

    # Place __PRELINK_INFO immediately after expanded __DATA, keeping __LINKEDIT LAST.
    new_pi_fo = s_link.fileoff + data_grow
    new_pi_vm = s_link.vmaddr + data_grow
    link_shift = data_grow + new_pi_sz
    new_link_vm = s_link.vmaddr + link_shift
    new_link_fo = s_link.fileoff + link_shift

    # Update inner __LINKEDIT / __LINKINFO references across all existing entries
    old_link_end_fo = s_link.fileoff + s_link.filesize
    for entry in fk.entries.values():
        eoff = entry.fileoff
        encmds = struct.unpack_from("<I", fk.buf, eoff + 16)[0]
        p = eoff + 32
        for _ in range(encmds):
            cmd, csz = struct.unpack_from("<II", fk.buf, p)
            if cmd == LC_SEGMENT_64:
                vm, vs, fo, fs, mp, ip, ns, sfl = struct.unpack_from("<QQQQIIII", fk.buf, p + 24)
                if s_link.fileoff <= fo < old_link_end_fo:
                    struct.pack_into("<QQQQ", fk.buf, p + 24, vm + link_shift, vs, fo + link_shift, fs)
                    sp = p + 72
                    for _s in range(ns):
                        sa, ssz, so = struct.unpack_from("<QQI", fk.buf, sp + 32)
                        if s_link.fileoff <= so < old_link_end_fo:
                            struct.pack_into("<QQI", fk.buf, sp + 32, sa + link_shift, ssz, so + link_shift)
                        sp += 80
            elif cmd in (LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS):
                do, ds = struct.unpack_from("<II", fk.buf, p + 8)
                if s_link.fileoff <= do < old_link_end_fo:
                    struct.pack_into("<I", fk.buf, p + 8, do + link_shift)
            elif cmd == LC_SYMTAB:
                symo, nsym, stro, strs = struct.unpack_from("<4I", fk.buf, p + 8)
                if s_link.fileoff <= symo < old_link_end_fo:
                    symo += link_shift
                if s_link.fileoff <= stro < old_link_end_fo:
                    stro += link_shift
                struct.pack_into("<4I", fk.buf, p + 8, symo, nsym, stro, strs)
            p += csz

    # Allocate new buffer: [0..s_link.fileoff] + [data_grow] + [__PRELINK_INFO] + [__LINKEDIT]
    new_buf = bytearray(new_link_fo + s_link.filesize)
    new_buf[: s_link.fileoff] = fk.buf[: s_link.fileoff]
    # Zero vacated __PRELINK_INFO region (now tail of __TEXT_EXEC) and reclaimed RO/ROX pools
    new_buf[s_pi.fileoff : s_pi.fileoff + s_pi.filesize] = b"\x00" * s_pi.filesize
    for _pnm, p_va, p_sz in ro_pools + rox_pools:
        if p_va != stub_exec_va + stub_exec_sz:
            p_fo = p_va - base_va
            new_buf[p_fo : p_fo + p_sz] = b"\x00" * p_sz
    # Write stub cave
    stub_fo = s_pi.fileoff
    new_buf[stub_fo : stub_fo + len(stub_code)] = stub_code
    # Copy __LINKEDIT & __PRELINK_INFO
    new_buf[new_link_fo : new_link_fo + s_link.filesize] = old_link_bytes
    new_buf[new_pi_fo : new_pi_fo + new_pi_sz] = new_pi_padded

    # Copy & relocate each ported kext
    # page_fixups[page_idx_in_new_data] -> list of (offset_in_page, target_va, auth, key, addr_div, div)
    page_fixups: dict[int, list[tuple[int, int, int, int, int, int]]] = defaultdict(list)
    stats = []
    for pk in prepared:
        t_vm, t_vs, t_fo, t_fs = pk.segs["__TEXT"]
        e_vm, e_vs, e_fo, e_fs = pk.segs["__TEXT_EXEC"]
        d_vm, d_vs, d_fo, d_fs = pk.segs["__DATA"]
        dc_vm, dc_vs, dc_fo, dc_fs = pk.segs["__DATA_CONST"]
        d_end = dc_vm + dc_vs

        dst_text_fo = pk.new_text_va - base_va
        dst_exec_fo = pk.new_exec_va - base_va
        dst_data_fo = pk.new_data_va - base_va

        # Copy __TEXT (tight 4KB-aligned slice) & overwrite inner Mach-O header
        t_copy = min(t_fs, pk.text_alloc_size)
        new_buf[dst_text_fo : dst_text_fo + t_copy] = pk.raw_buf[t_fo : t_fo + t_copy]
        rel_hdr = _rewrite_inner_macho_header(
            pk.raw_buf, pk.new_text_va, pk.text_alloc_size, pk.new_exec_va, pk.exec_alloc_size,
            pk.new_data_va, base_va, new_link_vm, s_link.vmsize, new_link_fo, s_link.filesize, e_vm, d_vm,
        )
        new_buf[dst_text_fo : dst_text_fo + len(rel_hdr)] = rel_hdr

        # Copy & relocate __TEXT_EXEC section by section
        e_copy = min(e_fs, pk.exec_alloc_size)
        new_buf[dst_exec_fo : dst_exec_fo + e_copy] = pk.raw_buf[e_fo : e_fo + e_copy]
        ncmds = struct.unpack_from("<I", pk.raw_buf, 16)[0]
        off = 32
        tot_adrp = tot_sh = tot_same = 0
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from("<II", pk.raw_buf, off)
            if cmd == LC_SEGMENT_64:
                sn = pk.raw_buf[off + 8 : off + 24].rstrip(b"\x00")
                ns = struct.unpack_from("<I", pk.raw_buf, off + 64)[0]
                if sn == b"__TEXT_EXEC":
                    sp = off + 72
                    for _s in range(ns):
                        scn, _, s_addr, s_sz, s_fo = struct.unpack_from("<16s16sQQI", pk.raw_buf, sp)
                        scn_s = scn.rstrip(b"\x00").decode()
                        if s_sz > 0 and s_fo > 0:
                            chunk = bytearray(pk.raw_buf[s_fo : s_fo + s_sz])
                            a, sh, sm = _rewrite_adrp_and_vcalls(
                                chunk, s_addr, e_vm, pk.new_text_va, pk.new_exec_va,
                                d_vm, d_end, pk.new_data_va,
                                pk.vcall_map, is_text=(scn_s not in ("__auth_stubs", "__stubs")),
                            )
                            rel_s = s_addr - e_vm
                            new_buf[dst_exec_fo + rel_s : dst_exec_fo + rel_s + s_sz] = chunk
                            tot_adrp += a
                            tot_sh += sh
                            tot_same += sm
                        sp += 80
            off += csz
        for ova, sym in pk.branches.items():
            fo = dst_exec_fo + (ova - e_vm)
            link = bool(struct.unpack_from("<I", new_buf, fo)[0] >> 31)
            struct.pack_into("<I", new_buf, fo, _encode_b(pk.new_exec_va + (ova - e_vm), symbols[sym], link=link))

        # AppleVPKeyStore targeted stubs for absent VirtualMac2,1 hardware/KPIs:
        #   1) _sealed_hashes_measure_cryptex: iPadOS AppleImage4 omits the 3 macOS descriptor
        #      structs (__image4_coprocessor_ap/cryptex1, __image4_trust_evaluation_sign) and
        #      this function asserts on NULL env. Keep `bti c` for indirect-branch safety.
        #   2) _avp_late_init: after running its 4 init helpers, it calls
        #      waitForMatchingService("AppleVirtualPlatformSealedRegisters", UINT64_MAX) and
        #      panics if NULL. Branch straight to its `ldp x29, x30; ...; retab` epilogue
        #      (_avp_sealed_register_update already checks `if (!_avpSealedRegisters) return`).
        #   3) xART (AppleVirtualPlatformXART is absent on bare-metal AP-only iPadOS):
        #      mark xART unsupported/disabled via Apple's own `_sepos_get_xart_with_gigalocker`
        #      and `_xart_is_disabled`, and return kIOReturnUnsupported from the 4 `_xart_*_call`
        #      wrappers (which otherwise call callPlatformFunction(..., waitForFunction=true)).
        if pk.name == "Sandbox":
            # 1a) Hook _match_iokit_registry_entry_byname+0x80 (`bl _strncmp`) for IOKit sandbox extensions
            if "_match_iokit_registry_entry_byname" in pk.exports and "__sandbox_iokit_match_hook" in symbols:
                mi_orig = pk.exports["_match_iokit_registry_entry_byname"]
                mi_bl_va = pk.new_exec_va + (mi_orig - e_vm) + 0x80
                mi_bl_fo = dst_exec_fo + (mi_orig - e_vm) + 0x80
                w_bl = struct.unpack_from("<I", new_buf, mi_bl_fo)[0]
                if (w_bl & 0xFC000000) != 0x94000000:
                    raise LookupError(f"Sandbox: expected `bl _strncmp` at _match_iokit_registry_entry_byname+0x80, got {w_bl:#010x}")
                struct.pack_into("<I", new_buf, mi_bl_fo, _encode_b(mi_bl_va, symbols["__sandbox_iokit_match_hook"], link=False))
                if verbose:
                    print(f"[kextport] Sandbox: hooked _match_iokit_registry_entry_byname+0x80 -> {symbols['__sandbox_iokit_match_hook']:#x} (IOAccel -> AGX/IOGPU ext alias)")
            # 1b) Hook match_superclasses+0x7c (`mov x0, x22`) for ALL Seatbelt IOKit class filters
            if sb_ms_hook_orig is not None and "__sandbox_iokit_superclass_hook" in symbols:
                ms_hook_va = pk.new_exec_va + (sb_ms_hook_orig - e_vm)
                ms_hook_fo = dst_exec_fo + (sb_ms_hook_orig - e_vm)
                w_mov = struct.unpack_from("<I", new_buf, ms_hook_fo)[0]
                if w_mov != 0xAA1603E0:
                    raise LookupError(f"Sandbox: expected `mov x0, x22` at match_superclasses hook, got {w_mov:#010x}")
                struct.pack_into("<I", new_buf, ms_hook_fo, _encode_b(ms_hook_va, symbols["__sandbox_iokit_superclass_hook"], link=False))
                if verbose:
                    print(f"[kextport] Sandbox: hooked match_superclasses @ {ms_hook_va:#x} -> {symbols['__sandbox_iokit_superclass_hook']:#x} (AGX/IOGPU -> IOAccelerator filter alias)")
            # 1c) Hook _sb_evaluate+4 (`pacibsp`) to allow com.macosonipad.agx_metal_proxy under all Seatbelt profiles
            if "_sb_evaluate" in pk.exports and "__sandbox_allow_agx_proxy_hook" in symbols:
                ev_orig = pk.exports["_sb_evaluate"]
                ev_hook_va = pk.new_exec_va + (ev_orig - e_vm) + 4
                ev_hook_fo = dst_exec_fo + (ev_orig - e_vm) + 4
                w_pac = struct.unpack_from("<I", new_buf, ev_hook_fo)[0]
                if w_pac != 0xD503237F:
                    raise LookupError(f"Sandbox: expected `pacibsp` at _sb_evaluate+4, got {w_pac:#010x}")
                struct.pack_into("<I", new_buf, ev_hook_fo, _encode_b(ev_hook_va, symbols["__sandbox_allow_agx_proxy_hook"], link=False))
                if verbose:
                    print(f"[kextport] Sandbox: hooked _sb_evaluate+4 @ {ev_hook_va:#x} -> {symbols['__sandbox_allow_agx_proxy_hook']:#x} (allow agx_metal_proxy mach-lookup)")
            # 2) In _hook_proc_notify_exec_complete, don't kill PLATFORM_DRIVERKIT dexts if launched
            #    without a pre-assigned sandbox profile (matches iPadOS IOUserServer dext launch).
            if "_hook_proc_notify_exec_complete" in pk.exports:
                ne_fo = dst_exec_fo + (pk.exports["_hook_proc_notify_exec_complete"] - e_vm)
                patched_dk = False
                for i in range(0x10, 0x40):
                    w0, w1 = struct.unpack_from("<II", new_buf, ne_fo + i * 4)
                    if w0 == 0x7100281F and (w1 & 0xFF00001F) == 0x54000001:  # cmp w0, #0xa; b.ne target
                        imm19 = (w1 >> 5) & 0x7FFFF
                        if imm19 & (1 << 18):
                            imm19 -= 1 << 19
                        struct.pack_into("<I", new_buf, ne_fo + (i + 1) * 4, 0x14000000 | (imm19 & 0x03FFFFFF))
                        patched_dk = True
                        if verbose:
                            print(f"[kextport] Sandbox: patched _hook_proc_notify_exec_complete+{(i+1)*4:#x} (skip unsandboxed DriverKit kill)")
                        break
                if not patched_dk:
                    raise LookupError("Sandbox: could not locate `cmp w0, #0xa; b.ne` in _hook_proc_notify_exec_complete")
            # 3) In _hook_cred_label_update_execve, bypass com.apple.dext profile assignment for
            #    PLATFORM_DRIVERKIT (jump to the clean unsandboxed label-clear epilogue) so dyld
            #    can map the DriverKit shared cache from our grafted SystemCryptex (os.dmg).
            dk_exec_hits: list[tuple[int, int]] = []
            for off in range(0, e_copy - 0x200, 4):
                w0, w1, w2, w3 = struct.unpack_from("<IIII", new_buf, dst_exec_fo + off)
                # cmp w0, #0xa; b.ne +0x98; ldr x21, [sp, #0x30]; cbz x21, ...
                if (
                    w0 == 0x7100281F
                    and (w1 & 0xFF00001F) == 0x54000001
                    and w2 == 0xF9401BF5
                    and (w3 & 0xFF00001F) == 0xB4000015
                ):
                    for fwd in range(off + 0x80, off + 0x200, 4):
                        if struct.unpack_from("<I", new_buf, dst_exec_fo + fwd)[0] == 0xF8478E90:  # ldr x16, [x20, #0x78]!
                            dk_exec_hits.append((off + 8, fwd))
                            break
            if len(dk_exec_hits) != 1:
                raise LookupError(f"Sandbox: expected 1 PLATFORM_DRIVERKIT execve site, got {len(dk_exec_hits)}")
            b_off, clr_off = dk_exec_hits[0]
            delta = (clr_off - b_off) >> 2
            struct.pack_into("<I", new_buf, dst_exec_fo + b_off, 0x14000000 | (delta & 0x03FFFFFF))
            if verbose:
                print(f"[kextport] Sandbox: patched _hook_cred_label_update_execve @ {pk.new_exec_va + b_off:#x} -> {pk.new_exec_va + clr_off:#x} (allow DriverKit unsandboxed exec)")

        # App translocation now runs natively via real in-kernel nullfs
        # (registered in kernel_patches.py::patch_nullfs_and_nvram_boot_args),
        # so Quarantine keeps full stock macOS translocation behavior.

        if pk.name == "BootPolicy":
            # Redirect BootPolicy::sendSEPCommand(this, inBuf, inLen, outBuf, outLen, lock)
            # to a self-contained read-only pure-GPR ABI shim (188 B inside the 748 B function)
            # so libbootpolicy clients (bputil, kernelmanagerd, syspolicyd, mobileassetd,
            # softwareupdated) talk to a real BootPolicy IOService/BootPolicyUserClient without
            # depending on Mac-only SEP LocalPolicy endpoints or NVRAM writes.
            sep_cmd_sym = "__ZN10BootPolicy14sendSEPCommandEPvmS0_Pjb"
            if sep_cmd_sym not in pk.exports:
                raise LookupError(f"BootPolicy: missing {sep_cmd_sym}")
            bp_fo = dst_exec_fo + (pk.exports[sep_cmd_sym] - e_vm)
            bp_shim = (
                0xD503245F,  # bti c
                0x52805840,  # mov w0, #0x2c2
                0x72BC0000,  # movk w0, #0xe000, lsl #16 (kIOReturnBadArgument)
                0xB4000561,  # cbz x1, ret
                0xF100805F,  # cmp x2, #0x20
                0x54000523,  # b.lo ret
                0xB4000503,  # cbz x3, ret
                0xB40004E4,  # cbz x4, ret
                0xB9400088,  # ldr w8, [x4] (cap)
                0x7100811F,  # cmp w8, #0x20
                0x54000483,  # b.lo ret
                0xB9400429,  # ldr w9, [x1, #4] (cmd)
                0xA9017C7F,  # stp xzr, xzr, [x3, #0x10]
                0xA9007C7F,  # stp xzr, xzr, [x3]
                0x528E4D0A,  # mov w10, #0x7268
                0x72A84A0A,  # movk w10, #0x4250, lsl #16 ("BPrh")
                0xB900006A,  # str w10, [x3]
                0x51003929,  # sub w9, w9, #0xe
                0x7100D53F,  # cmp w9, #0x35
                0x540002C8,  # b.hi enotsup
                0x5280002A,  # mov w10, #1
                0x9AC9214A,  # lsl x10, x10, x9
                0xF240095F,  # tst x10, #7 (cmds 0x0e, 0x0f, 0x10: blessed nonces)
                0x54000161,  # b.ne nonce_48
                0x5280002A,  # mov w10, #1
                0x9AC92149,  # lsl x9, x10, x9
                0xD2E0046A,  # mov x10, #0x23000000000000 (cmds 0x3e, 0x3f, 0x43)
                0xEA0A013F,  # tst x9, x10
                0x540001A0,  # b.eq enotsup
                0x7100911F,  # cmp w8, #0x24
                0x54000203,  # b.lo ret
                0xB900207F,  # str wzr, [x3, #0x20] (os_type=0 macOS / override=0 / not paired)
                0x52800488,  # mov w8, #0x24
                0x1400000B,  # b ok
                0x7101411F,  # nonce_48: cmp w8, #0x50
                0x54000163,  # b.lo ret
                0xA9047C7F,  # stp xzr, xzr, [x3, #0x40]
                0xA9037C7F,  # stp xzr, xzr, [x3, #0x30]
                0x52800A08,  # mov w8, #0x50
                0xA9027C7F,  # stp xzr, xzr, [x3, #0x20]
                0x14000004,  # b ok
                0x528005A8,  # enotsup: mov w8, #45 (ENOTSUP)
                0xB9000468,  # str w8, [x3, #4]
                0x52800408,  # mov w8, #0x20
                0x52800000,  # ok: mov w0, #0 (kIOReturnSuccess)
                0xB9000088,  # str w8, [x4]
                0xD65F03C0,  # ret
            )
            struct.pack_into(f"<{len(bp_shim)}I", new_buf, bp_fo, *bp_shim)
            if verbose:
                print(
                    f"[kextport] BootPolicy: shimmed {sep_cmd_sym} @ "
                    f"{pk.new_exec_va + (pk.exports[sep_cmd_sym] - e_vm):#x} "
                    f"({len(bp_shim) * 4} B read-only permissive ABI shim)"
                )

        if pk.name == "AppleVPKeyStore":
            def _vpks_fo(sym_nm: str) -> int:
                return dst_exec_fo + (pk.exports[sym_nm] - e_vm)
            if "_sealed_hashes_measure_cryptex" in pk.exports:
                shmc_fo = _vpks_fo("_sealed_hashes_measure_cryptex")
                struct.pack_into("<III", new_buf, shmc_fo, 0xD503245F, 0x52800000, 0xD65F03C0)  # bti c; mov w0, #0; ret
            if "_sepos_get_xart_with_gigalocker" in pk.exports:
                fo_x = _vpks_fo("_sepos_get_xart_with_gigalocker")
                struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x52800000, 0xD65F03C0)  # bti c; mov w0, #0; ret
            if "_xart_is_disabled" in pk.exports:
                fo_x = _vpks_fo("_xart_is_disabled")
                struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x52800020, 0xD65F03C0)  # bti c; mov w0, #1; ret
            for xnm in ("_xart_seed_call", "_xart_seed_storage_call", "_xart_seed_status_call", "_xart_locker_call"):
                if xnm in pk.exports:
                    fo_x = _vpks_fo(xnm)
                    struct.pack_into("<IIII", new_buf, fo_x, 0xD503245F, 0x528058E0, 0x72BC0000, 0xD65F03C0)  # bti c; kIOReturnUnsupported; ret
            # _xart_locker_detect_anomaly (void) calls _xart_locker_call(MXART_LOCKER_GET_STATE)
            # and panics ("cant get state") on non-zero return before checking _xart_is_disabled().
            if "_xart_locker_detect_anomaly" in pk.exports:
                fo_x = _vpks_fo("_xart_locker_detect_anomaly")
                struct.pack_into("<II", new_buf, fo_x, 0xD503245F, 0xD65F03C0)  # bti c; ret
            # _xart_get_mkey: when diskarbitrationd probes an encrypted stock iPadOS volume,
            # _xart_get_mkey.cold.1 panics ("M key derive-from-D failed") instead of returning -1.
            if "_xart_get_mkey" in pk.exports:
                fo_x = _vpks_fo("_xart_get_mkey")
                struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x12800000, 0xD65F03C0)  # bti c; mov w0, #-1; ret
            # _escrow_stash_destroy_internal (void): panics ("invalid configuration") when
            # _stash_is_subject_to_xart() returns 0 during applekeystored keybag unlock.
            if "_escrow_stash_destroy_internal" in pk.exports:
                fo_x = _vpks_fo("_escrow_stash_destroy_internal")
                struct.pack_into("<II", new_buf, fo_x, 0xD503245F, 0xD65F03C0)  # bti c; ret
            # Remaining 4 "invalid configuration" panic sites in AppleVPKeyStore when
            # _safe_xart_is_supported() == 0 (all xART-backed entropy/system-key paths):
            # - _system_key_get_seed / _system_key_operate return -12 (0xfffffff4, matching
            #   their existing non-panicking branches for other system key types).
            # - _syncbag_entropy_get / _syncbag_entropy_bump return -1 (matching their
            #   existing error paths).
            for xnm in ("_system_key_get_seed", "_system_key_operate"):
                if xnm in pk.exports:
                    fo_x = _vpks_fo(xnm)
                    struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x12800160, 0xD65F03C0)  # bti c; mov w0, #-12; ret
            for xnm in ("_syncbag_entropy_get", "_syncbag_entropy_bump"):
                if xnm in pk.exports:
                    fo_x = _vpks_fo(xnm)
                    struct.pack_into("<III", new_buf, fo_x, 0xD503245F, 0x12800000, 0xD65F03C0)  # bti c; mov w0, #-1; ret
            # Handle -6 (system bag) resolves to the volume bag of the boot volume. Its key was wrapped by
            # a real SEP, so the bag never opens here although the data volume is not encrypted. Root
            # daemons (searchpartyd) then wait for the first unlock forever. Answer the state query for
            # this handle like a Mac: been unlocked (4), lock state 0. User bags are not affected.
            #   cmn w20, #6 ; b.ne +0x14 ; mov w0, #0 ; mov w8, #-6 ; stur w8, [x19, #0x2a] ; b +8 ; mov w0, #0
            seq = (0x31001A9F, 0x540000A1, 0x52800000, 0x128000A8, 0xB802A268, 0x14000002, 0x52800000)
            hits = [
                off
                for off in range(0, e_copy - 28, 4)
                if struct.unpack_from("<7I", new_buf, dst_exec_fo + off) == seq
            ]
            if len(hits) != 1:
                raise LookupError(f"AppleVPKeyStore: expected 1 system bag state site, got {len(hits)}")
            # mov w8, #-6 ; stur w8, [x19, #0x2a] ; mov w8, #4 ; str x8, [x19] ; (falls into mov w0, #0)
            struct.pack_into("<4I", new_buf, dst_exec_fo + hits[0] + 8, 0x128000A8, 0xB802A268, 0x52800088, 0xF9000268)
            if verbose:
                print(f"[kextport] AppleVPKeyStore: system bag reports unlocked (@ {pk.new_exec_va + hits[0]:#x})")
            # The same bag has no usable keys for the classes "when unlocked" and "after first unlock", so
            # securityd_system cannot store such items for root daemons (errSecInteractionNotAllowed).
            # A Mac opens the system bag at boot. While this bag is locked, use its "always" class
            # instead, which is bound to the device as well: 9, 10 -> 11 and 6, 7 -> 8. User bags are not
            # affected. The code lives in the unused rest of _system_key_operate (stubbed above).
            seq = {0: 0xAA0203E0, 8: 0xAA0003F6, 12: 0x7100001F, 20: 0x710036DF, 28: 0x710012DF}
            hits = [
                off
                for off in range(0, e_copy - 32, 4)
                if all(struct.unpack_from("<I", new_buf, dst_exec_fo + off + o)[0] == w for o, w in seq.items())
            ]
            if len(hits) != 1:
                raise LookupError(f"AppleVPKeyStore: expected 1 class key lookup, got {len(hits)}")
            cave = pk.exports["_system_key_operate"] - e_vm + 0x10
            code = [
                0xB4000237,  # cbz x23, 0x44
                0x394902E8,  # ldrb w8, [x23, #0x240]
                0x360001E8,  # tbz w8, #0x0, 0x44
                0xB94256E8,  # ldr w8, [x23, #0x254]
                0x3100151F,  # cmn w8, #0x5
                0x54000181,  # b.ne 0x44
                0x12001048,  # and w8, w2, #0x1f
                0x5280D809,  # mov w9, #0x6c0
                0x1AC82529,  # lsr w9, w9, w8
                0x36000109,  # tbz w9, #0x0, 0x44
                0x7100211F,  # cmp w8, #0x8
                0x52800109,  # mov w9, #0x8
                0x5280016A,  # mov w10, #0xb
                0x1A898149,  # csel w9, w10, w9, hi
                0x121B6848,  # and w8, w2, #0xffffffe0
                0x2A090102,  # orr w2, w8, w9
                0xAA0203F9,  # mov x25, x2
                0xAA0203E0,  # mov x0, x2
            ]
            if min(v - e_vm for v in pk.exports.values() if v - e_vm > cave) < cave + 4 * len(code) + 4:
                raise LookupError("AppleVPKeyStore: no room for the class key hook")
            code.append(_encode_b(cave + 4 * len(code), hits[0] + 4))
            struct.pack_into(f"<{len(code)}I", new_buf, dst_exec_fo + cave, *code)
            struct.pack_into("<I", new_buf, dst_exec_fo + hits[0], _encode_b(hits[0], cave))
            if verbose:
                print(f"[kextport] AppleVPKeyStore: system bag class keys (@ {pk.new_exec_va + hits[0]:#x} -> {pk.new_exec_va + cave:#x})")
            # _get_session_uid: reads cred->cr_audit.as_aia_p->ai_auid ([x0, #0x80] -> [x8]),
            # which is always AU_DEFAUDITID (-1) on CONFIG_AUDIT=0 iPadOS. Read cred->cr_uid
            # ([x0, #0x18]) instead so user-session daemons (secd, transparencyd, coreauthd)
            # resolve their real UID (e.g. 501) instead of spamming unexpected session uid -1.
            if "_get_session_uid" in pk.exports:
                gsu_fo = _vpks_fo("_get_session_uid")
                patched_gsu = False
                for i in range(0x20):
                    w0, w1 = struct.unpack_from("<II", new_buf, gsu_fo + i * 4)
                    if w0 == 0xF9404008 and w1 == 0xB9400114:  # ldr x8, [x0, #0x80]; ldr w20, [x8]
                        struct.pack_into("<II", new_buf, gsu_fo + i * 4, 0xB9401814, 0xD503201F)  # ldr w20, [x0, #0x18]; nop
                        patched_gsu = True
                        if verbose:
                            print(f"[kextport] AppleVPKeyStore: patched _get_session_uid+{i*4:#x} (cr_audit.ai_auid -> cr_uid)")
                        break
                if not patched_gsu:
                    raise LookupError("AppleVPKeyStore: could not locate cr_audit load in _get_session_uid")
            if "_avp_late_init" in pk.exports:
                ali_fo = _vpks_fo("_avp_late_init")
                wait_idx = None
                epil_idx = None
                for i in range(0x10, 0x80):
                    w = struct.unpack_from("<I", new_buf, ali_fo + i * 4)[0]
                    if w == 0x92800001 and wait_idx is None:  # mov x1, #-1 (UINT64_MAX timeout)
                        # adrp x0, "AppleVirtualPlatformSealedRegisters" is 5 insns before mov x1, #-1
                        for back in range(1, 8):
                            wb = struct.unpack_from("<I", new_buf, ali_fo + (i - back) * 4)[0]
                            if (wb & 0x9F00001F) == 0x90000000:
                                wait_idx = i - back
                                break
                    elif w == 0xD65F0FFF and wait_idx is not None:  # retab
                        # epilogue is 4 ldp instructions immediately before retab
                        epil_idx = i - 4
                        break
                if wait_idx is not None and epil_idx is not None and epil_idx > wait_idx:
                    b_insn = 0x14000000 | ((epil_idx - wait_idx) & 0x03FFFFFF)
                    struct.pack_into("<I", new_buf, ali_fo + wait_idx * 4, b_insn)
                    if verbose:
                        print(f"[kextport] AppleVPKeyStore: patched _avp_late_init+{wait_idx*4:#x} -> +{epil_idx*4:#x} (skip AVPSealedRegisters wait)")
                else:
                    raise LookupError(f"AppleVPKeyStore: could not locate AVPSealedRegisters wait in _avp_late_init (wait={wait_idx}, epil={epil_idx})")

        # Copy __DATA & __DATA_CONST (BSS stays zeroed)
        new_buf[dst_data_fo : dst_data_fo + d_fs] = pk.raw_buf[d_fo : d_fo + d_fs]
        dc_rel = dc_vm - d_vm
        new_buf[dst_data_fo + dc_rel : dst_data_fo + dc_rel + dc_fs] = pk.raw_buf[dc_fo : dc_fo + dc_fs]
        # Populate kmod_info_t.address (+156, unslid VA) and .size (+164, __TEXT.vmsize) matching MH_FILESET
        kmod_fo = dst_data_fo + (pk.kmod_info_orig_va - d_vm)
        struct.pack_into("<QQ", new_buf, kmod_fo + 156, pk.new_text_va, pk.text_alloc_size)
        # Zero stripped vtable slots
        for sva in pk.vtable_stripped_slots:
            fo = dst_data_fo + (sva - d_vm)
            struct.pack_into("<Q", new_buf, fo, 0)

        # Collect effective fixups (skipping stripped slots unless remapped)
        def _record_fixup(orig_va: int, target_va: int, auth: int, key: int, adiv: int, div: int) -> None:
            rel_in_grow = (pk.new_data_va - stub_data_va) + (orig_va - d_vm)
            pidx = rel_in_grow // PAGE_SIZE
            poff = rel_in_grow % PAGE_SIZE
            if poff & 3:
                raise ValueError(f"Unaligned fixup at {orig_va:#x} in {pk.name}")
            page_fixups[pidx].append((poff, target_va, auth, key, adiv, div))

        def _reloc_orig_target(orig_tgt: int) -> int:
            if orig_tgt < e_vm:
                return pk.new_text_va + orig_tgt
            if orig_tgt < d_vm:
                return pk.new_exec_va + (orig_tgt - e_vm)
            return pk.new_data_va + (orig_tgt - d_vm)

        fix_cnt = 0
        for ova, (bnm, auth, key, adiv, div, add) in pk.binds.items():
            if ova in pk.vtable_stripped_slots:
                continue
            tgt_va = symbols[bnm] + add
            _record_fixup(ova, tgt_va, auth, key, adiv, div)
            fix_cnt += 1
        for ova, (tgt, auth, key, adiv, div) in pk.rebases.items():
            if ova in pk.vtable_stripped_slots:
                continue
            _record_fixup(ova, _reloc_orig_target(tgt), auth, key, adiv, div)
            fix_cnt += 1
        for ova, (kind, payload) in pk.vtable_remapped_fixups.items():
            if kind == "bind":
                bnm, auth, key, adiv, div, add = payload
                _record_fixup(ova, symbols[bnm] + add, auth, key, adiv, div)
            else:
                tgt, auth, key, adiv, div = payload
                _record_fixup(ova, _reloc_orig_target(tgt), auth, key, adiv, div)
            fix_cnt += 1

        stats.append(f"{pk.name}: adrp={tot_adrp}, vcalls={tot_sh} shifted/{tot_same} same, fixups={fix_cnt}")
        if verbose:
            print(f"[kextport] {stats[-1]} (text={pk.new_text_va:#x}, exec={pk.new_exec_va:#x}, data={pk.new_data_va:#x})")

    # Write chained ptr_fmt=8 pointers for each appended 16KB page
    n_new_pages = data_grow // PAGE_SIZE
    data_new_pstarts: list[int] = []
    for pidx in range(n_new_pages):
        entries = sorted(page_fixups.get(pidx, ()))
        if not entries:
            data_new_pstarts.append(0xFFFF)
            continue
        data_new_pstarts.append(entries[0][0])
        page_base_fo = s_link.fileoff + pidx * PAGE_SIZE
        for i, (poff, tgt_va, auth, key, adiv, div) in enumerate(entries):
            if i + 1 < len(entries):
                nxt_words = (entries[i + 1][0] - poff) // 4
            else:
                nxt_words = 0
            raw = _encode_pfmt8(base_va, tgt_va, auth, key, adiv, div, nxt_words)
            struct.pack_into("<Q", new_buf, page_base_fo + poff, raw)

    # Rebuild outer Mach-O header: reorder LC_SEGMENT_64 into ascending vmaddr & append LC_FILESET_ENTRY
    ncmds = struct.unpack_from("<I", new_buf, 16)[0]
    sizeofcmds = struct.unpack_from("<I", new_buf, 20)[0]
    off = 32
    seg_chunks: list[tuple[int, str, bytearray]] = []
    other_chunks: list[tuple[int, bytearray]] = []
    cf_old_off = 0
    seg_i = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", new_buf, off)
        chunk = bytearray(new_buf[off : off + csz])
        if cmd == LC_SEGMENT_64:
            sn = bytes(chunk[8:24]).rstrip(b"\x00").decode()
            if sn == "__TEXT_EXEC":
                struct.pack_into("<Q", chunk, 32, s_exec.vmsize + s_pi.vmsize)
                struct.pack_into("<Q", chunk, 48, s_exec.filesize + s_pi.filesize)
            elif sn == "__DATA":
                struct.pack_into("<Q", chunk, 32, s_data.vmsize + data_grow)
                struct.pack_into("<Q", chunk, 48, s_data.filesize + data_grow)
            elif sn == "__LINKEDIT":
                struct.pack_into("<QQQQ", chunk, 24, new_link_vm, s_link.vmsize, new_link_fo, s_link.filesize)
            elif sn == "__PRELINK_INFO":
                struct.pack_into("<QQQQ", chunk, 24, new_pi_vm, new_pi_sz, new_pi_fo, new_pi_sz)
                if struct.unpack_from("<I", chunk, 64)[0] >= 1:
                    struct.pack_into("<QQI", chunk, 72 + 32, new_pi_vm, new_pi_sz, new_pi_fo)
            seg_chunks.append((seg_i, sn, chunk))
            seg_i += 1
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            cf_old_off = struct.unpack_from("<I", chunk, 8)[0]
            other_chunks.append((cmd, chunk))
        else:
            other_chunks.append((cmd, chunk))
        off += csz

    # Sort segments by new vmaddr (keeps __LINKEDIT last, matching stock MH_FILESET layout)
    seg_chunks.sort(key=lambda t: struct.unpack_from("<Q", t[2], 24)[0])
    new_seg_idx_map = {old_i: new_i for new_i, (old_i, _sn, _c) in enumerate(seg_chunks)}
    data_new_si = next(new_i for new_i, (_oi, sn, _c) in enumerate(seg_chunks) if sn == "__DATA")

    # Update LC_DYLD_CHAINED_FIXUPS table inside shifted __LINKEDIT
    new_cf_off = cf_old_off + link_shift
    new_cf_sz = _rewrite_chained_fixups_segment(
        new_buf, new_cf_off, new_seg_idx_map, len(seg_chunks), data_new_si, s_data.fileoff, data_new_pstarts
    )

    # Preserve stock load-command order: header metadata (UUID/BUILD_VERSION/UNIXTHREAD/CHAINED_FIXUPS),
    # then LC_SEGMENT_64 in ascending vmaddr (__LINKEDIT last), then LC_FILESET_ENTRY.
    rebuilt_cmds = bytearray()
    kept_other_cnt = 0
    for cmd, c in other_chunks:
        if cmd != LC_FILESET_ENTRY:
            if cmd == LC_DYLD_CHAINED_FIXUPS:
                struct.pack_into("<II", c, 8, new_cf_off, new_cf_sz)
            rebuilt_cmds.extend(c)
            kept_other_cnt += 1
    for _, _, c in seg_chunks:
        rebuilt_cmds.extend(c)
    for cmd, c in other_chunks:
        if cmd == LC_FILESET_ENTRY:
            name_off = struct.unpack_from("<I", c, 24)[0]
            end_z = c.find(b"\x00", name_off)
            entry_bid = bytes(c[name_off : end_z if end_z >= 0 else len(c)]).decode("ascii", errors="replace")
            if entry_bid in neuter_bids:
                continue
            rebuilt_cmds.extend(c)
            kept_other_cnt += 1

    # Append LC_FILESET_ENTRY for each ported kext
    for pk in prepared:
        bid_bytes = pk.bundle_id.encode("ascii") + b"\x00"
        csz = _align_up(32 + len(bid_bytes), 8)
        entry_cmd = struct.pack("<IIQQII", LC_FILESET_ENTRY, csz, pk.new_text_va, pk.new_text_va - base_va, 32, 0)
        entry_cmd += bid_bytes + b"\x00" * (csz - 32 - len(bid_bytes))
        rebuilt_cmds.extend(entry_cmd)

    if 32 + len(rebuilt_cmds) > s_text.filesize:
        raise ValueError(f"Outer Mach-O load commands ({32+len(rebuilt_cmds):#x}) overflow __TEXT ({s_text.filesize:#x})")

    new_buf[32 : 32 + len(rebuilt_cmds)] = rebuilt_cmds
    if len(rebuilt_cmds) < sizeofcmds:
        new_buf[32 + len(rebuilt_cmds) : 32 + sizeofcmds] = b"\x00" * (sizeofcmds - len(rebuilt_cmds))
    new_ncmds = len(seg_chunks) + kept_other_cnt + len(prepared)
    struct.pack_into("<II", new_buf, 16, new_ncmds, len(rebuilt_cmds))

    # Replace fk.buf and re-parse metadata
    fk.buf = new_buf
    fk.segments.clear()
    fk.segments_by_name.clear()
    fk.entries.clear()
    fk._parse()

    # On iPadOS 27.x (where stock kext __TEXT_EXEC precedes kernel.__TEXT_EXEC, so
    # segTEXTEXECB != segKCTEXTEXECB), arm_vm_init sets segPLKTEXTEXEC = [segKCTEXTEXECB,
    # segTEXTEXECB) and never maps [segLASTB + segSizeLAST, segKCTEXTEXECB + segSizeKCTEXTEXEC).
    # Expand the ROX mapping size passed to arm_vm_page_granular_prot for segLAST inside
    # arm_vm_prot_init (leaving segSizeLAST itself untouched so arm_vm_prot_finalize still
    # only strips execute from kernel.__LAST, keeping ported kexts ROX).
    _patch_arm_vm_prot_init_kext_tail(fk, s_pi.vmaddr, s_pi.vmsize, verbose=verbose)

    return {
        "ported": [pk.name for pk in prepared],
        "reclaimed": reclaim_bids,
        "removed": sorted(neuter_bids),
        "text_used": text_used,
        "exec_used": exec_used,
        "data_grow": data_grow,
        "stats": stats,
    }


def _patch_arm_vm_prot_init_kext_tail(fk: FilesetKernel, tail_vm: int, tail_sz: int, verbose: bool = True) -> None:
    """Map the expanded __TEXT_EXEC tail [tail_vm, tail_vm+tail_sz) ROX in arm_vm_prot_init."""
    kern = fk.entries.get("com.apple.kernel")
    if kern is None:
        raise LookupError("Missing com.apple.kernel entry")
    buf = fk.buf
    k_exec_fo = k_exec_sz = 0
    k_exec_vm = 0
    last_vm = last_sz = 0
    ncmds = struct.unpack_from("<I", buf, kern.fileoff + 16)[0]
    p = kern.fileoff + 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, p)
        if cmd == LC_SEGMENT_64:
            sn = buf[p + 8 : p + 24].rstrip(b"\x00").decode("ascii", errors="replace")
            vm, vs, fo, fs = struct.unpack_from("<QQQQ", buf, p + 24)
            if sn == "__TEXT_EXEC":
                k_exec_vm, k_exec_fo, k_exec_sz = vm, fo, fs
            elif sn == "__LAST":
                last_vm, last_sz = vm, vs
        p += csz

    outer_exec = fk.segments_by_name["__TEXT_EXEC"]
    if k_exec_vm == outer_exec.vmaddr:
        # Standard layout where arm_vm_init already sets segPLKTEXTEXEC = segLAST_end..outer_exec_end
        return
    if last_vm + last_sz != tail_vm:
        raise ValueError(
            f"Expected kernel.__LAST end ({last_vm + last_sz:#x}) == kext tail ({tail_vm:#x})"
        )

    # Unique ROX call for segLAST in arm_vm_prot_init:
    #   mov x2, #0; mov w3, #0; mov w4, #2 (AP_RONA); mov w5, #0; mov w6, #1 (ALLOW_BLOCK); bl ...
    pat = struct.pack("<5I", 0xD2800002, 0x52800003, 0x52800044, 0x52800005, 0x52800026)
    hits: list[int] = []
    pos = k_exec_fo
    end = k_exec_fo + k_exec_sz
    while True:
        idx = buf.find(pat, pos, end)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + 4
    if len(hits) != 1:
        raise LookupError(f"Expected 1 segLAST ROX prot_init site in kernel.__TEXT_EXEC, found {len(hits)}")

    hit = hits[0]
    # Preceding 2 insns must be: adrp x8, ... ; ldr x1, [x8, #...]
    w_adrp = struct.unpack_from("<I", buf, hit - 8)[0]
    w_ldr = struct.unpack_from("<I", buf, hit - 4)[0]
    w_bl = struct.unpack_from("<I", buf, hit + 20)[0]
    if (w_adrp & 0x9F00001F) != 0x90000008 or (w_ldr & 0xFFC003FF) != 0xF9400101 or (w_bl & 0xFC000000) != 0x94000000:
        raise LookupError(
            f"Unexpected segLAST prot_init insns at {fk.base_va + hit - 8:#x}: "
            f"{w_adrp:#010x} {w_ldr:#010x} ... {w_bl:#010x}"
        )

    new_map_sz = last_sz + tail_sz
    if new_map_sz >= (1 << 32):
        raise ValueError(f"segLAST + kext tail size {new_map_sz:#x} exceeds 32-bit immediate")
    w_movz = 0xD2A00001 | (((new_map_sz >> 16) & 0xFFFF) << 5)  # movz x1, #hi16, lsl #16
    w_movk = 0xF2800001 | ((new_map_sz & 0xFFFF) << 5)          # movk x1, #lo16
    struct.pack_into("<II", buf, hit - 8, w_movz, w_movk)
    if verbose:
        print(
            f"[kextport] patched arm_vm_prot_init segLAST map size at {fk.base_va + hit - 8:#x}: "
            f"{last_sz:#x} -> {new_map_sz:#x} (covers {last_vm:#x}..{tail_vm + tail_sz:#x} ROX)"
        )


def verify_kextport(fk: FilesetKernel, ported_names: list[str] | None = None) -> dict:
    """Offline structural verifier for a kextport-modified MH_FILESET kernelcache."""
    buf = fk.buf
    base_va = fk.base_va
    # 1. Segments ascending & non-overlapping, vm - base_va == fileoff
    prev_end_vm = 0
    prev_end_fo = 0
    for s in fk.segments:
        if s.vmaddr < prev_end_vm or s.fileoff < prev_end_fo:
            raise AssertionError(f"Overlapping/unsorted segment {s.name}: vm={s.vmaddr:#x} fo={s.fileoff:#x}")
        if s.vmaddr - base_va != s.fileoff:
            raise AssertionError(f"Segment {s.name} vm-base ({s.vmaddr-base_va:#x}) != fo ({s.fileoff:#x})")
        prev_end_vm = s.vmaddr + s.vmsize
        prev_end_fo = s.fileoff + s.filesize
    if prev_end_fo != len(buf):
        raise AssertionError(f"Last segment ends at {prev_end_fo:#x} != file size {len(buf):#x}")

    # 2. Walk every pfmt8 chained fixup across all segments
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    cf_off = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == LC_DYLD_CHAINED_FIXUPS:
            cf_off = struct.unpack_from("<I", buf, off + 8)[0]
        off += csz
    assert cf_off, "Missing LC_DYLD_CHAINED_FIXUPS"
    so = cf_off + struct.unpack_from("<I", buf, cf_off + 4)[0]
    sc = struct.unpack_from("<I", buf, so)[0]
    assert sc == len(fk.segments), f"Fixup seg_count {sc} != {len(fk.segments)}"
    soffs = struct.unpack_from(f"<{sc}I", buf, so + 4)
    total_fixups = 0
    seg_ranges = [(s.vmaddr, s.vmaddr + s.vmsize) for s in fk.segments]
    for si, rel in enumerate(soffs):
        if not rel:
            continue
        sp = so + rel
        _, psz, pfmt, sfo, _, pc = struct.unpack_from("<IHHQIH", buf, sp)
        assert pfmt == 8, f"Expected pfmt=8 on seg[{si}], got {pfmt}"
        assert sfo == fk.segments[si].fileoff, f"seg[{si}] sfo mismatch {sfo:#x} != {fk.segments[si].fileoff:#x}"
        for pi in range(pc):
            ps = struct.unpack_from("<H", buf, sp + 22 + pi * 2)[0]
            if ps == 0xFFFF:
                continue
            cur = sfo + pi * psz + ps
            page_end = sfo + (pi + 1) * psz
            while True:
                r = struct.unpack_from("<Q", buf, cur)[0]
                tgt = base_va + (r & 0x3FFFFFFF)
                if not any(lo <= tgt <= hi for lo, hi in seg_ranges):
                    raise AssertionError(f"Fixup seg[{si}] page {pi} @ {cur:#x} -> OOB target {tgt:#x}")
                total_fixups += 1
                nxt = (r >> 51) & 0xFFF
                if nxt == 0:
                    break
                cur += nxt * 4
                if cur >= page_end:
                    raise AssertionError(f"Fixup chain escaped page {pi} at {cur:#x}")

    # 3. Validate __PRELINK_INFO XML & ported LC_FILESET_ENTRY headers
    s_pi = fk.segments_by_name["__PRELINK_INFO"]
    s_pt = fk.segments_by_name["__PRELINK_TEXT"]
    s_te = fk.segments_by_name["__TEXT_EXEC"]
    pl = plistlib.loads(bytes(buf[s_pi.fileoff : s_pi.fileoff + s_pi.filesize]).rstrip(b"\x00"))
    bid_list = [d.get("CFBundleIdentifier") for d in pl["_PrelinkInfoDictionary"] if d.get("CFBundleIdentifier")]
    bids = set(bid_list)
    assert len(bids) == len(bid_list), (
        f"Duplicate CFBundleIdentifier in __PRELINK_INFO: "
        f"{sorted({b for b in bid_list if bid_list.count(b) > 1})}"
    )
    # Guard against macOS vs embedded-iPadOS duplicate OSMetaClass kext pairs
    # (e.g. com.apple.driver.mDNSOffloadUserClient vs ...-Embedded, or
    # com.apple.macos.driver.AppleUSBEthernetHost vs com.apple.driver.AppleUSBEthernetHost).
    for b in sorted(bids):
        if f"{b}-Embedded" in bids:
            raise AssertionError(
                f"Duplicate macOS/embedded kext pair in __PRELINK_INFO: {b} and {b}-Embedded"
            )
        if b.startswith("com.apple.macos.driver."):
            alt = "com.apple.driver." + b[len("com.apple.macos.driver.") :]
            if alt in bids:
                raise AssertionError(
                    f"Duplicate macOS/iPadOS driver pair in __PRELINK_INFO: {b} and {alt}"
                )
    bpaths = {d.get("_PrelinkBundlePath", "") for d in pl["_PrelinkInfoDictionary"]}
    if ported_names:
        for nm in ported_names:
            assert any(f"/{nm}.kext" in p for p in bpaths) or any(nm.lower() in b.lower() for b in bids if b), (
                f"Missing {nm} in __PRELINK_INFO"
            )
    for d in pl["_PrelinkInfoDictionary"]:
        bid = d.get("CFBundleIdentifier")
        bpath = d.get("_PrelinkBundlePath", "")
        if ported_names and any(f"/{nm}.kext" in bpath for nm in ported_names):
            libs = d.get("OSBundleLibraries") or {}
            miss_libs = [k for k in libs if k not in bids]
            assert not miss_libs, f"Ported kext {bid} references missing OSBundleLibraries: {miss_libs}"
            for pn, pv in (d.get("IOKitPersonalities") or {}).items():
                if isinstance(pv, dict):
                    pbid = pv.get("CFBundleIdentifier")
                    assert pbid and pbid in bids, (
                        f"Ported kext {bid} personality {pn!r} has missing/unknown CFBundleIdentifier={pbid!r}"
                    )
        if bid and bid in fk.entries:
            ent = fk.entries[bid]
            magic = struct.unpack_from("<I", buf, ent.fileoff)[0]
            assert magic == 0xFEEDFACF, f"Entry {bid} @ {ent.vmaddr:#x} bad magic {magic:#x}"
            if "__TEXT" in ent.segments:
                t = ent.segments["__TEXT"]
                in_pt = s_pt.vmaddr <= t.vmaddr and t.vmaddr + t.vmsize <= s_pt.vmaddr + s_pt.vmsize
                in_te = s_te.vmaddr <= t.vmaddr and t.vmaddr + t.vmsize <= s_te.vmaddr + s_te.vmsize
                assert in_pt or in_te, f"Entry {bid} __TEXT {t.vmaddr:#x}..{t.vmaddr+t.vmsize:#x} outside RO/ROX"
            if "__TEXT_EXEC" in ent.segments:
                e = ent.segments["__TEXT_EXEC"]
                assert s_te.vmaddr <= e.vmaddr and e.vmaddr + e.vmsize <= s_te.vmaddr + s_te.vmsize, (
                    f"Entry {bid} __TEXT_EXEC {e.vmaddr:#x}..{e.vmaddr+e.vmsize:#x} outside __TEXT_EXEC"
                )

    return {"segments": len(fk.segments), "entries": len(fk.entries), "fixups_verified": total_fixups, "file_size": len(buf)}


if __name__ == "__main__":
    import sys

    scratch = get_scratch_dir()
    _, default_ib, _ = get_release_builds()
    kc_in = Path(sys.argv[1]) if len(sys.argv) > 1 else scratch / f"fw/dec/ipad_{default_ib}/kernelcache.release.ipad8b.decompressed"
    names = sys.argv[2].split(",") if len(sys.argv) > 2 else ["IOBluetoothFamily", "AppleVPCredentialManager"]
    sym_p = resolve_symmap_path(kc_in)
    fk = FilesetKernel.from_file(kc_in)
    res = port_kexts(fk, names, symmap_path=sym_p, verbose=True)
    ver = verify_kextport(fk, names)
    print(f"[kextport] VERIFIED: {ver}")
    out_p = Path(sys.argv[3]) if len(sys.argv) > 3 else scratch / "test_kextport.kc"
    out_p.write_bytes(fk.buf)
    print(f"[kextport] Wrote {out_p} ({len(fk.buf) // 1024} KB)")
