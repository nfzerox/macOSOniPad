"""Verify virtual call-site & vtable remapping on IOBluetoothFamily, AppleVPCredentialManager, Quarantine, AppleVPKeyStore."""
import json, os, struct, subprocess
from collections import defaultdict
from pathlib import Path
from patcher.config import discover_kdk_root, get_release_builds, get_scratch_dir, resolve_symmap_path
from patcher.symmap import _parse_macho_arm64e, _parse_segs, parse_kext_chained_fixups, decode_pac_ptr, read_vt
from patcher.macho_fileset import FilesetKernel

SCRATCH  = get_scratch_dir()
_, _IB, _MB = get_release_builds()
_KDK = discover_kdk_root(_MB)
KDK_KERN = _KDK / "Kernels/kernel.release.t8103"
KDK_EXT  = _KDK / "Extensions"
IPAD_KC  = SCRATCH / f"fw/dec/ipad_{_IB}/kernelcache.release.ipad8b.decompressed"

sm = json.loads(resolve_symmap_path(IPAD_KC).read_text())
# Rebuild complete (mac_off, div) -> ipad_off from ALL KDK kernel vtables (stripping _RESERVED*!)
kbuf = KDK_KERN.read_bytes()
ksegs = _parse_segs(kbuf)
kbase = ksegs["__TEXT"][0]
ke, kdc = ksegs["__TEXT_EXEC"], ksegs["__DATA_CONST"]

k_va_to_nm = defaultdict(set)
k_nm_to_va = {}
for l in subprocess.check_output(["nm", "-arch", "arm64e", str(KDK_KERN) + ".dSYM/Contents/Resources/DWARF/kernel.release.t8103"]).decode().splitlines():
    p = l.split()
    if len(p) >= 3 and not p[0].startswith("-"):
        va = int(p[0], 16)
        k_va_to_nm[va].add(p[2]); k_nm_to_va[p[2]] = va

# For every KDK vtable, compute the shift (k_idx - nr_idx)*8 for each non-reserved slot!
# Because macOS and iPadOS vtables match 100% once _RESERVED* are stripped!
vcall_map = defaultdict(set)   # (mac_byte_off, div) -> {ipad_byte_off}
base_reserved_count = {}       # kdk_class_ztv -> (total_slots, nr_slots)
for nm, va in k_nm_to_va.items():
    if not nm.startswith("__ZTV"): continue
    sl = read_vt(kbuf, kdc[0], kdc[2], kdc[3], ke[0], ke[1], kbase, va)
    if not sl: continue
    nr_idx = 0
    for k_idx, (div, fn) in enumerate(sl):
        is_res = any("_RESERVED" in n for n in k_va_to_nm.get(fn, ()))
        if not is_res:
            vcall_map[(k_idx * 8, div)].add(nr_idx * 8)
            nr_idx += 1
    base_reserved_count[nm] = (len(sl), nr_idx)

print(f"All KDK vtables: {len(base_reserved_count)}, vcall entries: {len(vcall_map)}, ambiguous: {sum(1 for v in vcall_map.values() if len(v)>1)}")
# Print ambiguous ones
for (mo, d), iset in list(vcall_map.items()):
    if len(iset) > 1:
        print(f"  AMBIG ({mo:#x}, div={d:#x}) -> {[hex(x) for x in sorted(iset)]}")

# Now scan a kext's OWN vtables (using its LC_DYLD_CHAINED_FIXUPS binds/rebases) to add its subclass methods!
for kn in ("Quarantine", "IOBluetoothFamily", "AppleVPCredentialManager", "AppleVPKeyStore"):
    kp = KDK_EXT / f"{kn}.kext/Contents/MacOS/{kn}"
    buf = _parse_macho_arm64e(kp)
    segs = _parse_segs(buf)
    _, binds, rebases = parse_kext_chained_fixups(buf)
    dc = segs["__DATA_CONST"]
    # Collect kext's own defined _RESERVED* symbol addresses
    kext_va_nm = defaultdict(set)
    for l in subprocess.check_output(["nm", "-arch", "arm64e", "-n", str(kp)]).decode().splitlines():
        p = l.split()
        if len(p) >= 3 and not p[0].startswith("-") and p[1] != "U":
            kext_va_nm[int(p[0], 16)].add(p[2])
    ztvs = [(nm, va) for va, nms in sorted(kext_va_nm.items()) for nm in nms if nm.startswith("__ZTV")]
    kext_vcall = defaultdict(set)
    for (mo, d), iset in vcall_map.items():
        kext_vcall[(mo, d)].update(iset)
    for znm, zva in ztvs:
        if not (dc[0] <= zva < dc[0] + dc[3] - 24): continue
        fo = dc[2] + (zva - dc[0])
        if struct.unpack_from("<QQ", buf, fo) != (0, 0): continue
        s = 2
        nr_idx = 0
        while True:
            sva = zva + s * 8
            if sva in binds:
                bnm, auth, key, adiv, div, add = binds[sva]
                if not auth or key != 0: break
                is_res = "_RESERVED" in bnm
                if not is_res:
                    kext_vcall[( (s-2)*8, div )].add(nr_idx * 8)
                    nr_idx += 1
            elif sva in rebases:
                tgt, auth, key, adiv, div = rebases[sva]
                if not auth or key != 0: break
                # Note: keep kext's own _RESERVED* (or strip them? check if stripped vs kept)
                kext_vcall[( (s-2)*8, div )].add(nr_idx * 8)
                nr_idx += 1
            else:
                break
            s += 1
    # Scan all blraa in __TEXT_EXEC.__text
    ncmds = struct.unpack_from("<I", buf, 16)[0]
    off = 32
    t_fo = t_sz = t_vm = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", buf, off)
        if cmd == 0x19:
            sn = struct.unpack_from("<16s", buf, off+8)[0].rstrip(b"\x00")
            ns = struct.unpack_from("<I", buf, off+64)[0]
            if sn == b"__TEXT_EXEC":
                so = off + 72
                for _s in range(ns):
                    scn, _, addr, size, sfo = struct.unpack_from("<16s16sQQI", buf, so)
                    if scn.rstrip(b"\x00") == b"__text":
                        t_vm, t_sz, t_fo = addr, size, sfo
                    so += 80
        off += csz
    words = struct.unpack_from(f"<{t_sz//4}I", buf, t_fo)
    total = shifted = same = missing = ambig = 0
    for i, w in enumerate(words):
        if (w & 0xFFFFFC00) in (0xD73F0800, 0xD71F0800): # blraa / braa
            xm = w & 0x1F
            div = None
            for j in range(max(0, i-6), i):
                if (words[j] & 0xFFE0001F) == (0xF2E00000 | xm):
                    div = (words[j] >> 5) & 0xFFFF; break
            if div is None: continue
            # Find vtable offset in last 14 insns: track base reg `cur` starting from `xm` (the ptr-address reg)
            # In arm64e C++ vcall:
            #   A) ldr x8, [x16, #simm9]! ; movk x16, #div, lsl #48 ; blraa x8, x16   (small off <= 0xf8)
            #   B) add x16, x16, #imm12  ; ldr x8, [x16] ; movk x16, #div, lsl #48 ; blraa x8, x16 (<= 0xff8)
            #   C) mov w17/x17, #imm16   ; add x16, x16, x17 ; ldr x8, [x16] ; movk x16, #div, lsl #48 ; blraa x8, x16
            #   D) ldr x8, [x16]         ; movk x16, #div, lsl #48 ; blraa x8, x16   (off == 0)
            mo = None
            seen_zero_ldr = False
            add_rm = None
            for j in range(i-1, max(-1, i-16), -1):
                wj = words[j]
                rd = wj & 0x1F
                rn = (wj >> 5) & 0x1F
                if (wj & 0xFFE00C00) == 0xF8400C00 and rn == xm: # ldr Xt, [xm, #simm9]!
                    imm9 = (wj >> 12) & 0x1FF
                    if imm9 < 256:
                        mo = imm9; break
                elif (wj & 0xFFC00000) == 0x91000000 and rd == xm: # add xm, xv, #imm12
                    shift = (wj >> 22) & 1
                    imm12 = ((wj >> 10) & 0xFFF) << (12 if shift else 0)
                    mo = imm12; break
                elif (wj & 0xFF200000) == 0x8B000000 and rd == xm: # add xm, xv, xrm
                    add_rm = (wj >> 16) & 0x1F
                elif (wj & 0x7F800000) == 0x52800000 and (add_rm is None or rd == add_rm): # mov x/w, #imm16
                    if add_rm is not None and rd == add_rm:
                        hw = (wj >> 21) & 3
                        mo = ((wj >> 5) & 0xFFFF) << (16 * hw); break
                elif (wj & 0xFFC00000) == 0xF9400000 and rn == xm: # ldr Xt, [xm, #uimm*8]
                    uoff = ((wj >> 10) & 0xFFF) * 8
                    if uoff == 0:
                        seen_zero_ldr = True
                    else:
                        mo = uoff; break
                elif (wj & 0xFFE0FC00) == 0xDAC11000 and rd == xm: # autda xm, ... (start of vtable load -> off=0!)
                    if seen_zero_ldr:
                        mo = 0
                    break
            if mo is None and seen_zero_ldr:
                mo = 0
            if mo is None:
                continue
            total += 1
            iset = kext_vcall.get((mo, div))
            if not iset:
                missing += 1
            elif len(iset) > 1:
                ambig += 1
            else:
                io = next(iter(iset))
                if io == mo: same += 1
                else: shifted += 1
    print(f"{kn:26s}: vcalls={total:4d} (same={same:4d}, shifted={shifted:4d}, missing={missing:3d}, ambig={ambig:2d})")
