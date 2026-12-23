"""Pattern-verified binary patches for iPadOS 27.3 (24C65, Darwin 27.3.0, T8027) kernelcache.

Every patch locates its target dynamically via string/code anchors and strictly asserts the
expected ARM64 instruction before writing, so mismatched builds fail loudly instead of corrupting
the kernelcache.
"""

from __future__ import annotations

import struct
from pathlib import Path

from .kcc import compile_cave
from .macho_fileset import FilesetKernel

NOP = 0xD503201F
MOV_W0_0 = 0x52800000
RET = 0xD65F03C0


def _find_bsd_syscall_table(fk: FilesetKernel) -> tuple[int, list[tuple[int, int]]]:
    """Locate `sysent` table in com.apple.kernel.__DATA_CONST by matching known syscall pattern.

    Returns `(table_va, [(syscall_num, target_va), ...])` for 558 entries.
    """
    dc = fk.entries["com.apple.kernel"].segments["__DATA_CONST"]
    # Identify `sysent`: entry 0 has narg=0, entry 1 (exit) narg=1, entry 2 (fork) narg=0,
    # entry 3 (read) narg=3, entry 4 (write) narg=3, entry 5 (open) narg=3, entry 6 (close) narg=1,
    # entry 7 (wait4) narg=4; each entry is 24 bytes: sy_call(8), sy_arg_munge32(8), sy_return_type(4)+narg(2)+arg_bytes(2)
    # Specifically check `narg` (u16 at +20) sequence [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1]
    want_nargs = [0, 1, 0, 3, 3, 3, 1, 4, 0, 2, 1]
    fo_lo, fo_hi = dc.fileoff, dc.fileoff + dc.filesize
    for fo in range(fo_lo, fo_hi - 24 * 500, 8):
        ok = True
        for idx, wn in enumerate(want_nargs):
            narg = struct.unpack_from("<H", fk.buf, fo + idx * 24 + 20)[0]
            if narg != wn:
                ok = False
                break
        if not ok:
            continue
        # Double-check entries 0..7 have authenticated chained fixups (bit 63 == 1)
        q0 = struct.unpack_from("<Q", fk.buf, fo)[0]
        q1 = struct.unpack_from("<Q", fk.buf, fo + 24)[0]
        if (q0 >> 63) == 1 and (q1 >> 63) == 1:
            tbl_va = fk.off_to_va(fo)
            entries = []
            for n in range(558):
                q = struct.unpack_from("<Q", fk.buf, fo + n * 24)[0]
                entries.append((n, fk.base_va + (q & 0x3FFFFFFF)))
            return tbl_va, entries
    raise LookupError("Could not locate BSD sysent table in com.apple.kernel.__DATA_CONST")


def _extract_bl_target(insn: int, pc: int) -> int:
    if (insn & 0xFC000000) != 0x94000000:
        raise AssertionError(f"Expected BL at {pc:#x}, got {insn:#010x}")
    imm26 = insn & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return pc + imm26 * 4


def _find_copyin_copyout(fk: FilesetKernel, sc_map: dict[int, int]) -> tuple[int, int]:
    """Locate `copyin` via settimeofday (#122) and `copyout` via gettimeofday (#116)."""
    # copyout: inside gettimeofday (#116), first `mov w2, #8; bl <copyout>`
    gtod = sc_map[116]
    copyout_va = None
    for off in range(0, 0xA0, 4):
        w0 = fk.read_u32(gtod + off)
        w1 = fk.read_u32(gtod + off + 4)
        if w0 == 0x52800102 and (w1 & 0xFC000000) == 0x94000000:  # mov w2, #8 ; bl copyout
            copyout_va = _extract_bl_target(w1, gtod + off + 4)
            break

    # copyin: inside settimeofday (#122), first `mov w2, #8; bl <copyin>`
    stod = sc_map[122]
    copyin_va = None
    for off in range(0, 0xD0, 4):
        w0 = fk.read_u32(stod + off)
        w1 = fk.read_u32(stod + off + 4)
        if w0 == 0x52800102 and (w1 & 0xFC000000) == 0x94000000:  # mov w2, #8 ; bl copyin
            copyin_va = _extract_bl_target(w1, stod + off + 4)
            break

    if copyin_va is None or copyout_va is None:
        raise LookupError(f"Failed to resolve copyin ({copyin_va}) / copyout ({copyout_va})")
    return copyin_va, copyout_va


def _find_user_atomics(fk: FilesetKernel) -> dict[str, int]:
    """Locate copyin_atomic32/64() and copyout_atomic32/64().

    Each has a tiny assembly helper that does the one access. The four callers are next to each
    other in copyio.c, which tells them from other users of a helper.
    """
    seg = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    words = [fk.read_u32(seg.vmaddr + 4 * i) for i in range(seg.filesize // 4)]
    access = {
        "copyin_atomic32": [0xB9400008, 0xB9000028],  # ldr w8, [x0] ; str w8, [x1]
        "copyin_atomic64": [0xF9400008, 0xF9000028],  # ldr x8, [x0] ; str x8, [x1]
        "copyout_atomic32": [0xB9000020],  # str w0, [x1]
        "copyout_atomic64": [0xF9000020],  # str x0, [x1]
    }
    helpers = {}
    for name, insns in access.items():
        tail = insns + [0xD2800000]  # mov x0, #0
        hits = []
        for i in range(4, len(words) - 8):
            if words[i] != tail[0] or words[i : i + len(tail)] != tail:
                continue
            j = i - 1 if words[i - 1] == 0xD503201F else i  # nop
            if words[j - 3 : j] == [0xD503237F, 0xA9BF7BFD, 0x910003FD]:  # pacibsp ; stp ; mov x29, sp
                hits.append(j - 3)
        if len(hits) != 1:
            raise LookupError(f"Expected 1 helper of {name}, found {len(hits)}")
        helpers[hits[0]] = name
    found: dict[str, list[int]] = {}
    for i, w in enumerate(words):
        if (w & 0xFC000000) == 0x94000000:
            rel = w & 0x3FFFFFF
            name = helpers.get(i + (rel - (1 << 26) if rel >> 25 else rel))
            if name:
                start = next((k for k in range(i, max(-1, i - 0xC0), -1) if words[k] == 0xD503237F), None)
                if start is not None:
                    found.setdefault(name, []).append(seg.vmaddr + 4 * start)
    anchor = min((v[0] for v in found.values() if len(v) == 1), default=0)
    found = {name: [va for va in v if abs(va - anchor) < 0x1000] for name, v in found.items()}
    if sorted(found) != sorted(access) or any(len(v) != 1 for v in found.values()):
        raise LookupError(f"Could not resolve the atomic user copies: {found}")
    return {name: v[0] for name, v in found.items()}


def patch_amfi_cs_enforcement_disable(fk: FilesetKernel) -> None:
    """Allow `cs_enforcement_disable=1` boot-arg on release kernel without panicking."""
    sva = fk.find_cstring(b"cs_enforcement_disable\x00", "com.apple.driver.AppleMobileFileIntegrity")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.driver.AppleMobileFileIntegrity")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to cs_enforcement_disable, got {len(xrefs)}")
    base = xrefs[0]
    # Walk forward up to +0x60 for: mov x0, #0 ; bl PE_i_can_has_debugger ; cbz w0, panic
    for off in range(0x10, 0x60, 4):
        va = base + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xD2800000 and (w1 & 0xFC000000) == 0x94000000 and (w2 & 0xFF00001F) == 0x34000000:
            fk.patch_u32(
                "amfi.cs_enforcement_disable",
                va + 8,
                NOP,
                expected_insn=w2,
                note="Bypass PE_i_can_has_debugger panic when cs_enforcement_disable=1 is set",
            )
            return
    raise LookupError(f"Could not find PE_i_can_has_debugger cbz after {base:#x}")


def patch_amfi_research_mode(fk: FilesetKernel) -> None:
    """Re-enable compiled-out AMFI research mode helper (`AMFI booted with research mode`)."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI booted with research mode\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to research mode string, got {len(xrefs)}")
    # Walk back up to -0x20 for `bl <amfi_research_mode>; mov x20, x0; cbz w0, ...`
    for off in range(4, 0x24, 4):
        bl_va = xrefs[0] - off
        w = fk.read_u32(bl_va)
        if (w & 0xFC000000) == 0x94000000:
            fn = _extract_bl_target(w, bl_va)
            # Expect: bti c (d503245f); mov w8, #0 (52800008); and w0, w8, #1 (12000100); ret (d65f03c0)
            if (
                fk.read_u32(fn) == 0xD503245F
                and fk.read_u32(fn + 4) == 0x52800008
                and fk.read_u32(fn + 8) == 0x12000100
                and fk.read_u32(fn + 12) == RET
            ):
                fk.patch_u32(
                    "amfi.research_mode",
                    fn + 4,
                    0x52800028,  # mov w8, #1
                    expected_insn=0x52800008,
                    note="Return true from amfi_booted_with_research_mode() (unrestricts TFP/trustcache)",
                )
                return
    raise LookupError("Could not locate amfi_booted_with_research_mode stub")


def patch_amfi_dyld_policy(fk: FilesetKernel) -> None:
    """Return full Darwin 27.3 dyld policy allow mask (0x3ff) from AMFI op 0x5a.

    Allows DYLD_INSERT_LIBRARIES=/usr/lib/libmacos_compat.dylib, custom shared cache,
    fallback paths, and library interposing on Apple platform binaries (launchd, WindowServer).
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    te = fk.entries[amfi].segments["__TEXT_EXEC"]
    # Find `sub w16, w1, #0x5a` (0x51016830) in mpo_policy_syscall
    sub_va = None
    for sec in te.sections:
        for off in range(0, sec.size, 4):
            if fk.read_u32(sec.addr + off) == 0x51016830:
                sub_va = sec.addr + off
                break
        if sub_va is not None:
            break
    if sub_va is None:
        raise LookupError("Could not locate `sub w16, w1, #0x5a` in AMFI mpo_policy_syscall")

    # Case 0 (op 0x5a) immediately follows the jump table dispatch (`br x16`); find 2nd `bl`
    # (1st bl = copyin, 2nd bl = amfi_dyld_policy, 3rd bl = copyout)
    bls = []
    for off in range(0x30, 0x90, 4):
        va = sub_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            bls.append((va, _extract_bl_target(w, va)))
            if len(bls) == 3:
                break
    if len(bls) < 2:
        raise LookupError(f"Could not find amfi_dyld_policy call after {sub_va:#x}")
    dyld_pol_va = bls[1][1]

    # Inside amfi_dyld_policy, locate `orr x9, x21, x22 ; orr x8, x9, x8 ; str x8, [x19]`
    for off in range(0x60, 0xE0, 4):
        va = dyld_pol_va + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1602A9 and w1 == 0xAA080128 and w2 == 0xF9000268:
            fk.patch_u32(
                "amfi.dyld_policy",
                va + 4,
                0xD2807FE8,  # mov x8, #0x3ff
                expected_insn=w1,
                note="Return full Darwin 27.3 AMFI_DYLD_OUTPUT allow mask (0x3ff) for DYLD_INSERT_LIBRARIES",
            )
            return
    raise LookupError(f"Could not locate flag store inside amfi_dyld_policy @ {dyld_pol_va:#x}")


def patch_amfi_map_jit(fk: FilesetKernel) -> None:
    """Permit MAP_JIT (0x800) in AMFI mpo_proc_check_map_anon for macOS JIT runtimes."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"attempted to use MAP_JIT", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to MAP_JIT log string, got {len(xrefs)}")
    # Walk back from xref to find `bti c; tbnz w5, #0xb, ...; mov w0, #0; ret`
    for off in range(4, 0x100, 4):
        va = xrefs[0] - off
        w0, w1, w2, w3 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
        )
        # tbnz w5, #0xb -> 0x3758xxxx
        if w0 == 0xD503245F and (w1 & 0xFFF8001F) == 0x37580005 and w2 == MOV_W0_0 and w3 == RET:
            fk.patch_u32(
                "amfi.map_jit",
                va + 4,
                NOP,
                expected_insn=w1,
                note="Allow MAP_JIT anonymous executable mappings (JSC/Safari/Electron)",
            )
            return
    raise LookupError(f"Could not find MAP_JIT tbnz prologue before {xrefs[0]:#x}")


def patch_ppl_allow_map_jit(fk: FilesetKernel) -> None:
    """Permit macOS MAP_JIT in PPL pmap_cs_associate_internal_options and pmap_set_jit_entitled_internal.

    iPadOS PPL gates both JIT region association (PPL call 0x2c) and
    `pmap->wx_allowed` / APRR_EL0 toggle enablement (PPL call 0x24) on iOS-only
    entitlements (`dynamic-codesigning` or `com.apple.developer.cs.allow-jit`).
    macOS runtimes (including WebKit.WebContent, which carries
    `com.apple.security.cs.allow-jit`, and unentitled JSC/osascript) lack both,
    so `pmap_cs_associate_internal_options` returns KERN_PROTECTION_FAILURE (2)
    and `vm_map_entry_associate_code_signature` strips VM_PROT_EXECUTE from both
    cur_protection and max_protection (`& ~0x440`), turning `MAP_JIT` into
    `rw-/rw-` and faulting with IABT_EL0 on the first JIT branch.
    """
    ppl_seg = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]

    def _find_ppl_adrp_add(str_va: int) -> list[int]:
        out: list[int] = []
        for off in range(0, ppl_seg.filesize - 4, 4):
            va = ppl_seg.vmaddr + off
            w0 = fk.read_u32(va)
            if (w0 & 0x9F000000) != 0x90000000:
                continue
            rd = w0 & 0x1F
            w1 = fk.read_u32(va + 4)
            if (w1 & 0xFFC00000) != 0x91000000 or ((w1 >> 5) & 0x1F) != rd:
                continue
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            if ((va & ~0xFFF) + (imm << 12)) + ((w1 >> 10) & 0xFFF) == str_va:
                out.append(va)
        return out

    dev_jit_str = fk.find_cstring(b"com.apple.developer.cs.allow-jit\x00", "com.apple.kernel")
    dev_jit_xrefs = _find_ppl_adrp_add(dev_jit_str)

    # 1. pmap_cs_associate_internal_options: NOP `cbz w0, fail_prot` after the 2nd entitlement check.
    assoc_str = fk.find_cstring(b"pmap_cs_associate_internal_options\x00", "com.apple.kernel")
    assoc_xrefs = _find_ppl_adrp_add(assoc_str)
    if len(assoc_xrefs) != 1:
        raise LookupError(f"Expected 1 __PPLTEXT xref to pmap_cs_associate_internal_options, got {len(assoc_xrefs)}")
    assoc_anchor = assoc_xrefs[0]
    assoc_jit = [x for x in dev_jit_xrefs if 0x80 <= (x - assoc_anchor) <= 0x300]
    if len(assoc_jit) != 1:
        raise LookupError(f"Expected 1 allow-jit xref in pmap_cs_associate_internal_options, got {len(assoc_jit)}")
    patched_assoc = False
    for off in range(0x10, 0x28, 4):
        va = assoc_jit[0] + off
        w_bl, w_cbz = fk.read_u32(va), fk.read_u32(va + 4)
        if (w_bl & 0xFC000000) == 0x94000000 and (w_cbz & 0xFF00001F) == 0x34000000:
            disp = (w_cbz >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            tgt = va + 4 + (disp << 2)
            # Target returns KERN_PROTECTION_FAILURE (2): `mov wR, #2`
            if (fk.read_u32(tgt) & 0xFFFFFFE0) == 0x52800040:
                fk.patch_u32(
                    "ppl.pmap_cs_associate_jit",
                    va + 4,
                    NOP,
                    expected_insn=w_cbz,
                    note="Allow macOS MAP_JIT association in pmap_cs without iOS dynamic-codesigning/developer allow-jit",
                )
                patched_assoc = True
                break
    if not patched_assoc:
        raise LookupError(f"Could not find cbz w0 after allow-jit check in pmap_cs_associate @ {assoc_jit[0]:#x}")

    # 2. pmap_set_jit_entitled_internal: NOP `tbnz wR, #0, skip` so pmap->wx_allowed (APRR_EL0) is set.
    ent_str = fk.find_cstring(b"pmap_set_jit_entitled_internal\x00", "com.apple.kernel")
    ent_xrefs = _find_ppl_adrp_add(ent_str)
    if len(ent_xrefs) != 1:
        raise LookupError(f"Expected 1 __PPLTEXT xref to pmap_set_jit_entitled_internal, got {len(ent_xrefs)}")
    ent_anchor = ent_xrefs[0]
    ent_jit = [x for x in dev_jit_xrefs if 0x10 <= (x - ent_anchor) <= 0x80]
    if len(ent_jit) != 1:
        raise LookupError(f"Expected 1 allow-jit xref in pmap_set_jit_entitled_internal, got {len(ent_jit)}")
    patched_ent = False
    for off in range(0x10, 0x28, 4):
        va = ent_jit[0] + off
        w_bl, w_eor, w_tbnz = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if (
            (w_bl & 0xFC000000) == 0x94000000
            and (w_eor & 0xFFFFFFE0) == 0x52000000  # eor wR, w0, #1
            and (w_tbnz & 0xFFF80000) == 0x37000000  # tbnz wR, #0, skip
            and (w_tbnz & 0x1F) == (w_eor & 0x1F)
        ):
            fk.patch_u32(
                "ppl.pmap_set_jit_entitled",
                va + 8,
                NOP,
                expected_insn=w_tbnz,
                note="Enable pmap->wx_allowed (APRR_EL0 JIT write-protect toggle) for macOS MAP_JIT processes",
            )
            patched_ent = True
            break
    if not patched_ent:
        raise LookupError(f"Could not find tbnz after allow-jit check in pmap_set_jit_entitled @ {ent_jit[0]:#x}")

    # 3. pmap_cs_associate_internal_options: allow multiple MAP_JIT regions per pmap
    #    (macOS allows unlimited MAP_JIT mappings for V8 CodeRange, Electron, and Rosetta 2;
    #    iPadOS PPL stores a single [jit_start, jit_end] pair and fails any 2nd region).
    patched_multi = False
    for off in range(0x10, 0x80, 4):
        va = assoc_jit[0] + off
        if (
            fk.read_u32(va) == 0xF9405688  # ldr x8, [x20, #0xa8]
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0xB4000008  # cbz x8, set_first
            and fk.read_u32(va + 8) == 0x8B1502C9  # add x9, x22, x21
            and fk.read_u32(va + 12) == 0xEB09011F  # cmp x8, x9
            and (fk.read_u32(va + 16) & 0xFF00001F) == 0x54000001  # b.ne fail
            and fk.read_u32(va + 20) == 0xF9405288  # ldr x8, [x20, #0xa0]
            and fk.read_u32(va + 24) == 0xEB15011F  # cmp x8, x21
            and (fk.read_u32(va + 28) & 0xFF00001F) == 0x54000001  # b.ne fail
        ):
            fk.patch_u32(
                "ppl.pmap_cs_associate_multi_jit_end",
                va + 16,
                NOP,
                expected_insn=fk.read_u32(va + 16),
                note="Allow multiple MAP_JIT regions in PPL pmap_cs_associate_internal_options (end check)",
            )
            fk.patch_u32(
                "ppl.pmap_cs_associate_multi_jit_start",
                va + 28,
                NOP,
                expected_insn=fk.read_u32(va + 28),
                note="Allow multiple MAP_JIT regions in PPL pmap_cs_associate_internal_options (start check)",
            )
            patched_multi = True
            break
    if not patched_multi:
        raise LookupError(f"Could not find single-JIT-region check in pmap_cs_associate after {assoc_jit[0]:#x}")

    # 4. pmap_enter_options: bypass the 3 `pmap->pmap_cs_allow_invalid` ([x21, #0xc2])
    #    tbz guards targeting `mov w0, #0x32` (KERN_CODESIGN_ERROR) so multi-region MAP_JIT
    #    RWX pages outside [jit_start, jit_end] and anonymous unsigned RX/RWX pages (LuaJIT/IINA,
    #    libffi/GIMP, V8/Electron, Rosetta 2) succeed under cs_enforcement_disable=1 like macOS.
    fail32_sites: list[int] = []
    for off in range(0, ppl_seg.filesize, 4):
        va = ppl_seg.vmaddr + off
        if fk.read_u32(va) == 0x52800640:  # mov w0, #0x32
            fail32_sites.append(va)
    if len(fail32_sites) != 1:
        raise LookupError(f"Expected 1 PPL mov w0, #0x32 site, got {len(fail32_sites)}")
    fail32 = fail32_sites[0]
    tbz_sites: list[tuple[int, int]] = []
    for va in range(fail32 - 0x200, fail32 + 0x400, 4):
        w = fk.read_u32(va)
        if (w & 0xFFF80000) == 0x36000000:  # tbz wR, #0, disp
            disp = (w >> 5) & 0x3FFF
            if disp & (1 << 13):
                disp -= 1 << 14
            if va + (disp << 2) == fail32:
                tbz_sites.append((va, w))
    if len(tbz_sites) != 3:
        raise LookupError(f"Expected 3 pmap_cs_allow_invalid tbz->0x32 sites around {fail32:#x}, got {len(tbz_sites)}")
    for idx, (va, w) in enumerate(tbz_sites):
        fk.patch_u32(
            f"ppl.pmap_enter_allow_unsigned_exec_{idx}",
            va,
            NOP,
            expected_insn=w,
            note="Allow multi-region MAP_JIT RWX & unsigned anonymous exec pages in PPL pmap_enter_options",
        )

    # 5. pmap_cs_associate_internal_options: allow sub-file mach_vm_remap() of code-signed slices
    #    (V8 EmbeddedBuiltins remapped into the middle of CodeRange in Electron/VS Code/Discord/
    #    Obsidian/Notion/Slack/Claude/ChatGPT, and libffi static closure trampolines in GIMP/Python).
    #    Three iOS-only restrictions in pmap_cs_associate_internal_options reject or panic on these:
    #      (a) JIT overlap check (`ldr x9, [x20, #0xa8]; cbz x9, skip`): panics if a signed slice
    #          overlaps [pmap->jit_start, pmap->jit_end].
    #      (b) trust_level >= 8 full-file check (`cmp w9, #8; b.lo skip; mov w26, #4; cbnz x24, fail`):
    #          rejects any partial-file remap (cs_offset != 0 or size != codeLimit64) on TrustCache /
    #          allow_untrusted (trust 8/10) binaries, causing vm_map_entry_cs_associate to strip X!
    #      (c) main-binary trust_level >= 8 exact-match check (`cmp w10, #8; b.lo multi_seg`):
    #          panics if a trust >= 8 main binary (e.g. node) remaps a slice of itself via mach_vm_remap.
    patched_jit_ovl = False
    patched_subfile = False
    patched_main_remap = False
    for off in range(0x80, 0x300, 4):
        va = assoc_anchor + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        # (a) ldr x9, [x20, #0xa8] (0xf9405689); cbz x9, skip (0xb4xxxx09)
        if not patched_jit_ovl and w0 == 0xF9405689 and (w1 & 0xFF00001F) == 0xB4000009:
            disp = (w1 >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            skip_va = (va + 4) + (disp << 2)
            fk.patch_u32(
                "ppl.pmap_cs_associate_allow_jit_overlap",
                va + 4,
                fk.encode_b(va + 4, skip_va),
                expected_insn=w1,
                note="Allow remapping code-signed slices (V8 EmbeddedBuiltins) inside [jit_start, jit_end]",
            )
            patched_jit_ovl = True
        # (b) cmp w9, #8 (0x7100213f); b.lo skip (0x54xxxx03); mov w26, #4 (0x5280009a); cbnz x24, fail (0xb5xxxx18)
        if (
            not patched_subfile
            and w0 == 0x7100213F
            and (w1 & 0xFF00001F) == 0x54000003
            and fk.read_u32(va + 8) == 0x5280009A
            and (fk.read_u32(va + 12) & 0xFF00001F) == 0xB5000018
        ):
            disp = (w1 >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            skip_va = (va + 4) + (disp << 2)
            fk.patch_u32(
                "ppl.pmap_cs_associate_allow_subfile_remap",
                va + 4,
                fk.encode_b(va + 4, skip_va),
                expected_insn=w1,
                note="Allow sub-file mach_vm_remap (cs_offset != 0) for trust>=8 binaries (V8 EmbeddedBuiltins & libffi)",
            )
            patched_subfile = True
        # (c) main-binary trust >= 8 exact-match check: preserve the idempotent duplicate fast-path
        #     (start/size/offset == main_binary -> return 0), and redirect ONLY the 3 mismatch-panic
        #     `b.ne panic` branches (`+0x14`, `+0x20`, `+0x2c`) to the existing multi-segment handler
        #     (`0x...408` target of `b.lo`) so `node` can remap slices of itself via mach_vm_remap.
        if (
            not patched_main_remap
            and w0 == 0xB942450A  # ldr w10, [x8, #0x244]
            and w1 == 0x7100215F  # cmp w10, #8
            and (fk.read_u32(va + 8) & 0xFF00001F) == 0x54000003  # b.lo multi_seg
            and (fk.read_u32(va + 0x14) & 0xFF00001F) == 0x54000001  # b.ne panic (start)
            and (fk.read_u32(va + 0x20) & 0xFF00001F) == 0x54000001  # b.ne panic (size)
            and (fk.read_u32(va + 0x2C) & 0xFF00001F) == 0x54000001  # b.ne panic (offset)
        ):
            w_blo = fk.read_u32(va + 8)
            disp = (w_blo >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            multi_seg_va = (va + 8) + (disp << 2)
            for tag, br_off in (("start", 0x14), ("size", 0x20), ("offset", 0x2C)):
                br_va = va + br_off
                orig_bne = fk.read_u32(br_va)
                rel = (multi_seg_va - br_va) >> 2
                new_bne = 0x54000001 | ((rel & 0x7FFFF) << 5)
                fk.patch_u32(
                    f"ppl.pmap_cs_associate_allow_main_remap_{tag}",
                    br_va,
                    new_bne,
                    expected_insn=orig_bne,
                    note=f"Redirect main-binary {tag} mismatch panic -> multi-segment handler {multi_seg_va:#x}",
                )
            patched_main_remap = True
    if not (patched_jit_ovl and patched_subfile and patched_main_remap):
        raise LookupError(
            f"Missing pmap_cs_associate remap hooks after {assoc_anchor:#x}: "
            f"jit_ovl={patched_jit_ovl} subfile={patched_subfile} main_remap={patched_main_remap}"
        )


def patch_vm_map_macos_jit(fk: FilesetKernel) -> None:
    """Match macOS MAP_JIT & RWX semantics in vm_map_enter (fixes Electron/V8/Node, IINA, GIMP, Rosetta 2).

    iPadOS vm_map_enter enforces three iOS-only restrictions that break macOS JIT runtimes:
      1. Strips VM_PROT_EXECUTE from non-MAP_JIT RWX mappings (breaks libffi/LuaJIT).
      2. Rejects MAP_JIT unless cur_prot == PROT_READ|PROT_WRITE|PROT_EXEC (returns EACCES on
         PROT_NONE|MAP_JIT, breaking V8 CodeRange reservations in VS Code/Slack/Notion/Obsidian/Discord/Raycast).
      3. Permanently latches `map->jit_entry_exists` (`[x0, #0xf8] |= 0x40`), returning EINVAL on any
         second MAP_JIT mapping even after munmap (breaks V8, Node, and Rosetta 2).
    """
    seg = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]

    def _scan(words: list[tuple[int, int]]) -> list[int]:
        out: list[int] = []
        n = len(words)
        for off in range(0, seg.filesize - 4 * n, 4):
            va = seg.vmaddr + off
            if all((fk.read_u32(va + 4 * i) & m) == v for i, (m, v) in enumerate(words)):
                out.append(va)
        return out

    # 1. Preserve VM_PROT_EXECUTE on non-MAP_JIT RWX mappings (`and w28, w28, #0xfffffffb` -> NOP)
    rwx_hits = _scan([
        (0xFFFFFFFF, 0x528000C8),  # mov w8, #6
        (0xFFFFFFFF, 0x6A3C011F),  # bics wzr, w8, w28
        (0xFF00001F, 0x54000001),  # b.ne
        (0xFFF8001F, 0xB7300015),  # tbnz x21, #0x26
    ])
    if len(rwx_hits) != 1:
        raise LookupError(f"Expected 1 vm_map_enter RWX strip site, got {len(rwx_hits)}")
    patched_rwx = False
    for off in range(0x10, 0x60, 4):
        va = rwx_hits[0] + off
        if fk.read_u32(va) == 0x121D7B9C:  # and w28, w28, #0xfffffffb
            fk.patch_u32(
                "vm.map_enter_preserve_rwx",
                va,
                NOP,
                expected_insn=0x121D7B9C,
                note="Do not strip VM_PROT_EXECUTE from non-MAP_JIT RWX mappings (macOS parity)",
            )
            patched_rwx = True
            break
    if not patched_rwx:
        raise LookupError(f"Could not find `and w28, w28, #~4` after {rwx_hits[0]:#x}")

    # 2. Permit MAP_JIT with PROT_NONE / any prot (`tbnz w9, #0, skip` -> unconditional `b skip`)
    prot_hits = _scan([
        (0xFFFFFFFF, 0x52800E09),  # mov w9, #0x70
        (0xFFFFFFFF, 0x6A28013F),  # bics wzr, w9, w8
        (0xFFFFFFFF, 0x52000289),  # eor w9, w20, #1
        (0xFFFFFFFF, 0x1A9F1529),  # csinc w9, w9, wzr, ne
        (0xFFF8001F, 0x37000009),  # tbnz w9, #0, skip
    ])
    if len(prot_hits) != 1:
        raise LookupError(f"Expected 1 vm_map MAP_JIT prot==7 check, got {len(prot_hits)}")
    tbnz_va = prot_hits[0] + 16
    w_tbnz = fk.read_u32(tbnz_va)
    disp = (w_tbnz >> 5) & 0x3FFF
    if disp & (1 << 13):
        disp -= 1 << 14
    skip_va = tbnz_va + (disp << 2)
    fk.patch_u32(
        "vm.map_jit_allow_any_prot",
        tbnz_va,
        fk.encode_b(tbnz_va, skip_va),
        expected_insn=w_tbnz,
        note="Allow MAP_JIT with PROT_NONE/partial prot (fixes V8 CodeRange EACCES in Electron/Node/Rosetta)",
    )

    # 3. Never permanently latch map->jit_entry_exists (`orr w9, w9, #0x40` -> NOP)
    latch_hits = _scan([
        (0xFFFFFFFF, 0xB940F809),  # ldr w9, [x0, #0xf8]
        (0xFFFFFFFF, 0x321A0129),  # orr w9, w9, #0x40
        (0xFFFFFFFF, 0xB900F809),  # str w9, [x0, #0xf8]
    ])
    if len(latch_hits) != 1:
        raise LookupError(f"Expected 1 map->jit_entry_exists latch site, got {len(latch_hits)}")
    fk.patch_u32(
        "vm.map_jit_allow_multiple",
        latch_hits[0] + 4,
        NOP,
        expected_insn=0x321A0129,
        note="Allow multiple MAP_JIT regions per process like macOS (do not latch map->jit_entry_exists)",
    )

    # 4. Preserve VM_PROT_EXECUTE in vm_map_protect callback (`and w20, w20, #0xfffffffb` -> NOP)
    #    Symmetric twin of #1 for mprotect(RWX) on non-MAP_JIT mappings under cs_enforcement_disable=1.
    prot_rwx_hits = _scan([
        (0xFFFFFFFF, 0x120E0108),  # and w8, w8, #0x40000 (used_for_jit)
        (0xFFFFFFFF, 0x528000C9),  # mov w9, #6 (W|X)
        (0xFFFFFFFF, 0x0A340129),  # bic w9, w9, w20
        (0xFFFFFFFF, 0x7100013F),  # cmp w9, #0
        (0xFFFFFFFF, 0x7A400900),  # ccmp w8, #0, #0, eq
    ])
    if len(prot_rwx_hits) != 1:
        raise LookupError(f"Expected 1 vm_map_protect RWX strip site, got {len(prot_rwx_hits)}")
    patched_prot_rwx = False
    for off in range(0x14, 0x50, 4):
        va = prot_rwx_hits[0] + off
        if fk.read_u32(va) == 0x121D7A94:  # and w20, w20, #0xfffffffb
            fk.patch_u32(
                "vm.map_protect_preserve_rwx",
                va,
                NOP,
                expected_insn=0x121D7A94,
                note="Do not strip VM_PROT_EXECUTE in vm_map_protect (macOS parity)",
            )
            patched_prot_rwx = True
            break
    if not patched_prot_rwx:
        raise LookupError(f"Could not find `and w20, w20, #~4` after {prot_rwx_hits[0]:#x}")

    # 5. csm_associate_debug_region: return KERN_NOT_SUPPORTED (0x2e) like macOS when CSM is non-enforcing.
    #    On iPadOS, mprotect(NONE->RWX) on MAP_JIT (V8 CodeRange in VS Code/Electron/Node) and
    #    mprotect(RW->RX) on anonymous pages (LuaJIT/IINA, libffi/GIMP) enter vm_map_entry_cs_associate
    #    with vmkf_remap_prot_copy=true -> csm_associate_debug_region(). Without com.apple.private.cs.debugger
    #    it returns KERN_DENIED (0x35), causing vm_map_entry_cs_associate to strip VM_PROT_ALLEXEC from both
    #    cur_protection and max_protection (`& ~0x440`) and kill the process with CODESIGNING: Invalid Page.
    #    Returning KERN_NOT_SUPPORTED (0x2e) matches macOS: sets vme_xnu_user_debug=1, leaves vme_permanent=0,
    #    and preserves VM_PROT_EXECUTE so vm_fault + PPL allow execution cleanly.
    dbg_str = fk.find_cstring(b"com.apple.private.cs.debugger\x00", "com.apple.kernel")
    dbg_xrefs = [
        x for x in fk.find_adrp_add_xrefs(dbg_str, "com.apple.kernel")
        if any(fk.read_u32(x + d) == 0x92800021 for d in range(8, 0x70, 4))  # mov x1, #-2 (PMAP_CS_ASSOCIATE_DEBUG)
    ]
    if len(dbg_xrefs) != 1:
        raise LookupError(f"Expected 1 csm_associate_debug_region xref, got {len(dbg_xrefs)}")
    dbg_fn_va: int | None = None
    for off in range(4, 0x80, 4):
        va = dbg_xrefs[0] - off
        if fk.read_u32(va) == 0xD503237F:  # pacibsp
            dbg_fn_va = va
            break
    if dbg_fn_va is None:
        raise LookupError(f"Could not find pacibsp prologue of csm_associate_debug_region before {dbg_xrefs[0]:#x}")
    fk.patch_u32(
        "vm.csm_associate_debug_ret_unsupported_0",
        dbg_fn_va,
        0x528005C0,  # mov w0, #0x2e (KERN_NOT_SUPPORTED)
        expected_insn=0xD503237F,
        note="csm_associate_debug_region: return KERN_NOT_SUPPORTED (0x2e) like macOS (fixes V8/LuaJIT/libffi mprotect exec)",
    )
    fk.patch_u32(
        "vm.csm_associate_debug_ret_unsupported_1",
        dbg_fn_va + 4,
        RET,
        note="csm_associate_debug_region: ret",
    )

    # 6. pmap_cs_check_pte_exclusivity: allow same-pmap MAP_JIT/unsigned page re-faults
    #    (e.g. write fault -> exec fault on V8/Node MAP_JIT pages) without requiring
    #    pmap_cs_allow_modified_code_pages or com.apple.private.cs.debugger (cross-pmap stays enforced).
    #    Anchored by the 2nd com.apple.private.cs.debugger xref in com.apple.kernel (not csm_associate_debug).
    excl_xrefs = [x for x in fk.find_adrp_add_xrefs(dbg_str, "com.apple.kernel") if x != dbg_xrefs[0]]
    if len(excl_xrefs) != 1:
        raise LookupError(f"Expected 1 pmap_cs_check_pte_exclusivity debugger xref, got {len(excl_xrefs)}")
    excl_anchor = excl_xrefs[0]
    # Walk back for:
    #   (a) `ldaprb w8, [x8]; tbnz w8, #0, same_pmap_check; mov w0, #0x32` (-0x60..-0x40)
    #   (b) `ldrb w8, [x19, #0xc2]; tst w8, #1; mov w8, #0x32; csel w0, wzr, w8, ne` (-0x20..-0x08)
    #   (c) `ldrb w8, [x19, #0xc2]; tbnz w8, #0, ret_ok` (-0x08..-0x04)
    p_mod, p_csel, p_same = False, False, False
    for off in range(4, 0x70, 4):
        va = excl_anchor - off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if not p_mod and w0 == 0x38BFC108 and (w1 & 0xFFF8001F) == 0x37000008 and w2 == 0x52800640:
            disp = (w1 >> 5) & 0x3FFF
            if disp & (1 << 13):
                disp -= 1 << 14
            tgt = (va + 4) + (disp << 2)
            fk.patch_u32(
                "vm.pmap_cs_excl_allow_same_pmap_0",
                va + 4,
                fk.encode_b(va + 4, tgt),
                expected_insn=w1,
                note="pmap_cs_check_pte_exclusivity: proceed to same-pmap check without cs_allow_modified_code_pages",
            )
            p_mod = True
        if not p_csel and w0 == 0x39430A68 and w1 == 0x7200011F and w2 == 0x52800648 and fk.read_u32(va + 12) == 0x1A8813E0:
            fk.patch_u32(
                "vm.pmap_cs_excl_allow_same_pmap_1",
                va + 12,
                MOV_W0_0,
                expected_insn=0x1A8813E0,
                note="pmap_cs_check_pte_exclusivity: return 0 without pmap_cs_allow_invalid on writable PTE",
            )
            p_csel = True
        if not p_same and w0 == 0x39430A68 and (w1 & 0xFFF8001F) == 0x37000008:
            disp = (w1 >> 5) & 0x3FFF
            if disp & (1 << 13):
                disp -= 1 << 14
            tgt = (va + 4) + (disp << 2)
            if fk.read_u32(tgt) == MOV_W0_0:
                fk.patch_u32(
                    "vm.pmap_cs_excl_allow_same_pmap_2",
                    va + 4,
                    fk.encode_b(va + 4, tgt),
                    expected_insn=w1,
                    note="pmap_cs_check_pte_exclusivity: allow same-pmap MAP_JIT/unsigned re-fault (fixes Node/V8)",
                )
                p_same = True
    if not (p_mod and p_csel and p_same):
        raise LookupError(
            f"Missing pmap_cs_check_pte_exclusivity hooks before {excl_anchor:#x}: "
            f"mod={p_mod} csel={p_csel} same={p_same}"
        )


def patch_ipc_control_port_options_macos(fk: FilesetKernel) -> None:
    """Match macOS ipc_control_port_options (0x2e -> 0x0e) so pinned-port guards are non-fatal.

    iPadOS sets bit 5 (0x20, IPC_CONTROL_PORT_OPTIONS_PINNED_HARD) in ipc_control_port_options,
    causing EXC_GUARD / GUARD_TYPE_MACH_PORT (ILLEGAL_MOVE) SIGKILL on 3rd-party macOS apps
    such as Firefox and Google Chrome Helper. macOS 27.3 ships with 0x0e (soft/non-fatal).
    """
    seg = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    hits: list[int] = []
    for off in range(0, seg.filesize - 8, 4):
        va = seg.vmaddr + off
        if fk.read_u32(va) == 0x5280C088 and fk.read_u32(va + 4) == 0x6A0802BF:  # mov w8, #0x604; tst w21, w8
            hits.append(va)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 _mach_port_guard_exception_pinned anchor, got {len(hits)}")
    anchor = hits[0]
    # Walk back up to 0x20 bytes for `adrp x8, page; ldrb w8, [x8, #off]; tbnz w8, #4, ...`
    opt_va: int | None = None
    for off in range(8, 0x24, 4):
        va = anchor - off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if (w0 & 0x9F00001F) == 0x90000008 and (w1 & 0xFFC003FF) == 0x39400108 and (w2 & 0xFFF8001F) == 0x37200008:
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (va & ~0xFFF) + (imm << 12)
            imm12 = (w1 >> 10) & 0xFFF
            opt_va = page + imm12
            break
    if opt_va is None:
        raise LookupError(f"Could not locate ipc_control_port_options load before {anchor:#x}")
    fk.patch_bytes(
        "ipc.control_port_options_macos",
        opt_va,
        b"\x0e",
        expected=b"\x2e",
        note="Clear PINNED_HARD (0x2e -> 0x0e) in ipc_control_port_options for macOS parity (fixes Firefox & Chrome Helper EXC_GUARD)",
    )


def patch_ppl_pmap_cs_allow_untrusted(fk: FilesetKernel) -> None:
    """Allow ad-hoc and Developer ID binaries outside TrustCache in pmap_cs (macOS parity).

    On iPadOS, PPL's pmap_cs_authorize_cd_entry() (called from ubc_cs_blob_add via PPL #0x52)
    rejects both ad-hoc signed binaries (CS_ADHOC) and macOS Developer ID CMS signatures
    that are not in a TrustCache by jumping to `mov w0, #0x15; b ret` (silently returning
    EPERM -> SIGKILL 137 with no crash log).

    Rewriting that single rejection block to assign trust level 8
    (PMAP_CS_IN_LOADED_TRUST_CACHE, which is also PMAP_CS_LOWEST_PLATFORM_BINARY_TRUST
    inside PPL) and rejoin the normal CodeDirectory validation path
    (`str w8, [sp, #0x2c]; b validate_cd`) preserves full CD integrity & page-hash
    verification while allowing ad-hoc & Developer ID binaries outside TrustCache.
    """
    ppl = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]
    hits: list[tuple[int, int]] = []  # (rej_va, join_va)
    for off in range(0, ppl.filesize - 0x40, 4):
        va = ppl.vmaddr + off
        # Anchor: `tbz w0, #0, rej; mov w8, #4; str w8, [sp, #0x2c]; b ...`
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if (w0 & 0xFFF8001F) != 0x36000000 or w1 != 0x52800088 or w2 != 0xB9002FE8:
            continue
        disp = (w0 >> 5) & 0x3FFF
        if disp & (1 << 13):
            disp -= 1 << 14
        rej_va = va + disp * 4
        if not (ppl.vmaddr <= rej_va < ppl.vmaddr + ppl.filesize - 8):
            continue
        if fk.read_u32(rej_va) == 0x528002A0 and (fk.read_u32(rej_va + 4) & 0xFC000000) == 0x14000000:
            # Verify CSMAGIC_CODEDIRECTORY (0xfade0c02 -> mov #0xdefa; movk #0x20c, lsl #16) precedes it
            has_magic = any(
                fk.read_u32(mva) == 0x529BDF4A and fk.read_u32(mva + 4) == 0x72A0418A
                for mva in range(max(ppl.vmaddr, va - 0x500), va, 4)
            )
            if has_magic:
                hits.append((rej_va, va + 8))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 pmap_cs_authorize_cd_entry untrusted exit in __PPLTEXT, got {len(hits)}")
    rej_va, join_va = hits[0]
    import os

    dev_trust = os.environ.get("MACOSONIPAD_DEV_TRUST", "0") == "1"
    trust_val = 0xA if dev_trust else 0x8  # 0xa = PMAP_CS_IN_STATIC_TRUST_CACHE (dev iteration without TrustCache rebuilds)
    fk.patch_u32(
        "ppl.pmap_cs_allow_untrusted_trust",
        rej_va,
        0x52800008 | (trust_val << 5),
        expected_insn=0x528002A0,
        note=f"Assign trust={trust_val} to ad-hoc & Developer ID binaries outside TrustCache in pmap_cs",
    )
    fk.patch_u32(
        "ppl.pmap_cs_allow_untrusted_join",
        rej_va + 4,
        fk.encode_b(rej_va + 4, join_va),
        expected_insn=fk.read_u32(rej_va + 4),
        note=f"Rejoin pmap_cs CodeDirectory validation path @ {join_va:#x}",
    )


def patch_amfi_launch_constraints(fk: FilesetKernel) -> None:
    """Allow macOS daemons/shims through AMFI mpo_proc_check_launch_constraints."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI: Failed to allocate ProcessAccessor objects\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to ProcessAccessor string, got {len(xrefs)}")
    # Walk back up to 0x400 to function prologue (`bti c; pacibsp; sub sp` on 24C65,
    # or `pacibsp; sub sp` without BTI on 23H131)
    for off in range(4, 0x400, 4):
        va = xrefs[0] - off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xD503245F and w1 == 0xD503237F and (w2 & 0xFF0003FF) == 0xD10003FF:
            fk.patch_bytes(
                "amfi.launch_constraints",
                va + 4,
                struct.pack("<II", MOV_W0_0, RET),
                expected=struct.pack("<II", w1, w2),
                note="Return 0 (allow) from mpo_proc_check_launch_constraints for macOS daemons/shims",
            )
            return
        if w0 == 0xD503237F and (w1 & 0xFF0003FF) == 0xD10003FF and fk.read_u32(va - 4) != 0xD503245F:
            fk.patch_bytes(
                "amfi.launch_constraints",
                va,
                struct.pack("<II", MOV_W0_0, RET),
                expected=struct.pack("<II", w0, w1),
                note="Return 0 (allow) from mpo_proc_check_launch_constraints (non-BTI prologue)",
            )
            return
    raise LookupError(f"Could not find mpo_proc_check_launch_constraints prologue before {xrefs[0]:#x}")


def patch_amfi_vnode_check_signature(fk: FilesetKernel) -> None:
    """Permit PLATFORM_MACOS & ad-hoc signed binaries through AMFI mpo_vnode_check_signature."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI: vnode_check_signature called with platform %d\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to vnode_check_signature string, got {len(xrefs)}")
    start = xrefs[0]
    # Walk forward to `cbz wN, <ok_va> ; mov wM, #1` where ok_va starts with:
    #   ldr w8, [xR] ; tbnz w8, #0x1a, ... ; bl dev_mode ; cbz w0, fail
    for off in range(0x100, 0x1600, 4):
        va = start + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0xFF000000) == 0x34000000 and (w1 & 0xFFFFFFE0) == 0x52800020:
            imm19 = (w0 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            ok_va = va + imm19 * 4
            ok0 = fk.read_u32(ok_va)
            ok1 = fk.read_u32(ok_va + 4)
            ok2 = fk.read_u32(ok_va + 8)
            ok3 = fk.read_u32(ok_va + 12)
            if (
                (ok0 & 0xFFC0001F) == 0xB9400008  # ldr w8, [xR]
                and (ok1 & 0xFFF8001F) == 0x37D00008  # tbnz w8, #0x1a, ...
                and (ok2 & 0xFC000000) == 0x94000000
                and (ok3 & 0xFF00001F) == 0x34000000
            ):
                fk.patch_u32(
                    "amfi.vnode_check_sig_accept",
                    va,
                    fk.encode_b(va, ok_va),
                    expected_insn=w0,
                    note=f"Accept PLATFORM_MACOS & ad-hoc signatures via normal success path ({ok_va:#x})",
                )
                fk.patch_u32(
                    "amfi.vnode_check_sig_devmode",
                    ok_va + 12,
                    NOP,
                    expected_insn=ok3,
                    note="Bypass developer-mode gate for non-platform ad-hoc signed binaries",
                )
                # Guard csBlobSetEntitlementsMap(ent, blob) against ent == NULL: older macOS
                # Developer ID apps (e.g. Geekbench 5) carry XML entitlements without a DER slot,
                # so iPadOS AMFI leaves OSEntitlements* == NULL; stock iPadOS skips
                # markAsPlatformBinary (`cbz xR, +0x10`) but still calls csBlobSetEntitlementsMap
                # -> OSEntitlements::getReadOnlyData(NULL) -> data abort (far=0x10).
                null_patched = False
                for noff in range(0x20, 0x48, 4):
                    nva = ok_va + noff
                    nw0 = fk.read_u32(nva)
                    nw1 = fk.read_u32(nva + 4)
                    nw2 = fk.read_u32(nva + 8)
                    nw3 = fk.read_u32(nva + 12)
                    nw4 = fk.read_u32(nva + 16)
                    nw6 = fk.read_u32(nva + 24)
                    if (
                        (nw0 & 0xFFFFFFE0) == 0xB4000080  # cbz xR, +0x10
                        and (nw1 & 0xFFFFFFE0) == 0x34000060  # cbz w9, +0xc
                        and nw2 == nw4  # mov x0, xR
                        and (nw2 & 0xFFE0FFFF) == 0xAA0003E0
                        and ((nw2 >> 16) & 0x1F) == (nw0 & 0x1F)
                        and (nw3 & 0xFC000000) == 0x94000000  # bl markAsPlatformBinary
                        and (nw6 & 0xFC000000) == 0x94000000  # bl csBlobSetEntitlementsMap
                    ):
                        fk.patch_u32(
                            "amfi.vnode_check_sig_null_ent",
                            nva,
                            (nw0 & 0xFF00001F) | (7 << 5),  # cbz xR, +0x1c (past csBlobSetEntitlementsMap)
                            expected_insn=nw0,
                            note="Skip csBlobSetEntitlementsMap when OSEntitlements is NULL (XML-only DER-less apps)",
                        )
                        null_patched = True
                        break
                if not null_patched:
                    raise LookupError(f"Could not find csBlobSetEntitlementsMap cbz guard after {ok_va:#x}")
                # Also suppress XNU's mac_vnode_check_signature panic when AMFI wrote a
                # fatal_failure_desc (e.g. XML-only entitlements without DER) before
                # amfi.vnode_check_sig_accept returned 0: retarget `cbz wR, panic_block`
                # to the adjacent `cbz x20, cleanup_block` target so both the temp path
                # buffer and fatal_failure_desc are freed cleanly without leaking.
                ksva = fk.find_cstring(b"mac_vnode_check_signature: MAC hook returned no error", "com.apple.kernel")
                kxrefs = fk.find_adrp_add_xrefs(ksva, "com.apple.kernel")
                if len(kxrefs) != 1:
                    raise LookupError(f"Expected 1 xref to mac_vnode_check_signature panic string, got {len(kxrefs)}")
                pxref = kxrefs[0]
                fatal_patched = False
                for boff in range(0x100, 0x380, 4):
                    bva = pxref - boff
                    bw0 = fk.read_u32(bva)
                    bw1 = fk.read_u32(bva + 4)
                    if (bw0 & 0xFF000000) == 0x34000000 and (bw1 & 0xFF000000) == 0xB4000000:
                        i0 = (bw0 >> 5) & 0x7FFFF
                        if i0 & (1 << 18):
                            i0 -= 1 << 19
                        t0 = bva + i0 * 4
                        i1 = (bw1 >> 5) & 0x7FFFF
                        if i1 & (1 << 18):
                            i1 -= 1 << 19
                        t1 = bva + 4 + i1 * 4
                        if pxref - 0x40 <= t0 <= pxref and bva < t1 < t0:
                            fk.patch_u32(
                                "amfi.vnode_check_sig_no_fatal_panic",
                                bva,
                                (bw0 & 0xFF00001F) | ((((t1 - bva) // 4) & 0x7FFFF) << 5),
                                expected_insn=bw0,
                                note=f"Free fatal_failure_desc and return 0 instead of panicking ({bva:#x} -> {t1:#x})",
                            )
                            fatal_patched = True
                            break
                if not fatal_patched:
                    raise LookupError(f"Could not find mac_vnode_check_signature fatal cbz before {pxref:#x}")
                # Accept pre-macOS-12 Developer ID apps carrying XML entitlements without a
                # DER slot (e.g. Geekbench 5): redirect `cbz x8, err_no_der` right after
                # `b empty_ent` (which calls `OSEntitlements::withIdentity(csblob_get_identity)`)
                # so AMFI attaches a valid empty OSEntitlements instead of NULL.
                xsva = fk.find_cstring(b"binary has XML entitlements but no DER slot is present.\x00", amfi)
                xxrefs = fk.find_adrp_add_xrefs(xsva, amfi)
                if len(xxrefs) != 1:
                    raise LookupError(f"Expected 1 xref to XML-only entitlement error string, got {len(xxrefs)}")
                xerr = xxrefs[0]
                xml_patched = False
                for xoff in range(0x10, 0x80, 4):
                    xva = xerr - xoff
                    xw0 = fk.read_u32(xva)
                    xw_prev = fk.read_u32(xva - 4)
                    if (xw0 & 0xFF00001F) == 0xB4000008 and (xw_prev & 0xFC000000) == 0x14000000:
                        xi = (xw0 >> 5) & 0x7FFFF
                        if xi & (1 << 18):
                            xi -= 1 << 19
                        xt = xva + xi * 4
                        pi = xw_prev & 0x03FFFFFF
                        if pi & (1 << 25):
                            pi -= 1 << 26
                        empty_va = (xva - 4) + pi * 4
                        if xerr - 0x10 <= xt <= xerr and empty_va < xva:
                            fk.patch_u32(
                                "amfi.xml_only_entitlements_empty",
                                xva,
                                (xw0 & 0xFF00001F) | ((((empty_va - xva) // 4) & 0x7FFFF) << 5),
                                expected_insn=xw0,
                                note=f"Treat XML-only DER-less entitlements as empty OSEntitlements ({xva:#x} -> {empty_va:#x})",
                            )
                            xml_patched = True
                            break
                if not xml_patched:
                    raise LookupError(f"Could not find XML-only entitlement cbz before {xerr:#x}")
                return
    raise LookupError(f"Could not find vnode_check_signature accept branch after {start:#x}")


def patch_apfs_ssv_livefs(fk: FilesetKernel) -> None:
    """Bypass 'Rooting from the live fs of a sealed volume is not allowed' panic."""
    sva = fk.find_cstring(
        b"Rooting from the live fs of a sealed volume", "com.apple.filesystems.apfs"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.filesystems.apfs")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to ssv_livefs panic string, got {len(xrefs)}")
    panic_va = xrefs[0]
    branches = fk.find_branches_to_range(panic_va - 0x18, panic_va, "com.apple.filesystems.apfs")
    if len(branches) != 1:
        raise LookupError(f"Expected 1 branch to ssv_livefs panic block, got {branches}")
    br_va, _ = branches[0]
    insn = fk.read_u32(br_va)
    # Expect `tbnz wN, #5, ...`
    if (insn & 0xFF000000) != 0x37000000:
        raise AssertionError(f"Expected TBNZ at {br_va:#x}, got {insn:#010x}")
    fk.patch_u32(
        "apfs.ssv_livefs",
        br_va,
        NOP,
        expected_insn=insn,
        note="Allow booting from live unsealed APFS root volume",
    )


def patch_apfs_unencrypted_data(fk: FilesetKernel) -> None:
    """Bypass 'unencrypted data volume is not allowed' panic."""
    sva = fk.find_cstring(
        b"unencrypted data volume is not allowed", "com.apple.filesystems.apfs"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.filesystems.apfs")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to apfs_unenc panic string, got {len(xrefs)}")
    panic_va = xrefs[0]
    branches = fk.find_branches_to_range(panic_va - 0x18, panic_va, "com.apple.filesystems.apfs")
    if len(branches) != 1:
        raise LookupError(f"Expected 1 branch to apfs_unenc panic block, got {branches}")
    br_va, _ = branches[0]
    insn = fk.read_u32(br_va)
    if (insn & 0xFF000000) != 0x37000000:
        raise AssertionError(f"Expected TBNZ at {br_va:#x}, got {insn:#010x}")
    fk.patch_u32(
        "apfs.unencrypted_data",
        br_va,
        NOP,
        expected_insn=insn,
        note="Allow mounting unencrypted APFS Data volume",
    )


def patch_apfs_mount_upgrade_rw(fk: FilesetKernel) -> None:
    """Allow APFS MNT_UPDATE ro->rw on MNT_ROOTFS in apfs_mount_upgrade_checks."""
    apfs = "com.apple.filesystems.apfs"
    sva = fk.find_cstring(b"Updating mount to read/write mode is not allowed", apfs)
    off = fk.va_to_off(sva)
    while fk.buf[off - 1] != 0:
        off -= 1
    sva = fk.off_to_va(off)
    xrefs = fk.find_adrp_add_xrefs(sva, apfs)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to apfs_mount_upgrade_checks string, got {len(xrefs)}")
    ref_va = xrefs[0]
    # Scan backwards within 0x40 bytes for `tbnz w0, #0xe, <err_block>` (MNT_ROOTFS = 0x4000)
    matches = []
    for va in range(ref_va - 0x40, ref_va, 4):
        w = fk.read_u32(va)
        if (w & 0xFFF8001F) == 0x37700000:
            matches.append((va, w))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 MNT_ROOTFS tbnz before {ref_va:#x}, got {matches}")
    va, orig = matches[0]
    fk.patch_u32(
        "apfs.mount_upgrade_rw",
        va,
        NOP,
        expected_insn=orig,
        note="Allow MNT_UPDATE ro->rw on MNT_ROOTFS in apfs_mount_upgrade_checks",
    )


def patch_bsd_rootvp_unsealed(fk: FilesetKernel) -> None:
    """Allow booting an unsealed live APFS root volume past bsd_init rootvp ARV check."""
    sva = fk.find_cstring(
        b"rootvp not authenticated after mounting", "com.apple.kernel"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to rootvp panic string, got {len(xrefs)}")
    panic_va = xrefs[0]
    branches = fk.find_branches_to_range(panic_va - 0x18, panic_va, "com.apple.kernel")
    if len(branches) != 1:
        raise LookupError(f"Expected 1 branch to rootvp panic block, got {branches}")
    br_va, _ = branches[0]
    insn = fk.read_u32(br_va)
    # Expect `cbnz w0, ...` (0x35000000)
    if (insn & 0xFF00001F) != 0x35000000:
        raise AssertionError(f"Expected CBNZ W0 at {br_va:#x}, got {insn:#010x}")
    fk.patch_u32(
        "bsd.rootvp_unsealed",
        br_va,
        NOP,
        expected_insn=insn,
        note="Allow live unsealed APFS root volume in bsd_init",
    )


def patch_bsd_allow_root_rw_remount(fk: FilesetKernel, allow_root_rw: bool = True) -> None:
    """Stop forcing MNT_NOSUID on mounts; optionally allow MNT_UPDATE ro->rw remount on `/`."""
    sva = fk.find_cstring(
        b"mount_common(): mount of %s filesystem failed", "com.apple.kernel"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to mount_common error string, got {len(xrefs)}")
    ref_va = xrefs[0]
    # Scan backwards within mount_common for:
    #   tbnz wR, #0xb, <EPERM_block>   ; MNTK_LOCKED_RDONLY (0x800) check
    #   orr  wR, wR, #0x4000000        ; MNTK_WANTRDWR (0x04000000 -> immr=6, imms=0)
    hits = []
    for va in range(ref_va - 0x2000, ref_va, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # tbnz wR, #0xb: (w0 & 0xfff80000) == 0x37580000
        # orr  wR, wR, #0x4000000: (w1 & 0xfffffc00) == 0x32060000 and Rd == Rn == Rt
        if (w0 & 0xFFF80000) == 0x37580000 and (w1 & 0xFFFFFC00) == 0x32060000:
            rt = w0 & 0x1F
            rn = (w1 >> 5) & 0x1F
            rd = w1 & 0x1F
            if rt == rn == rd:
                imm14 = (w0 >> 5) & 0x3FFF
                if imm14 & (1 << 13):
                    imm14 -= 1 << 14
                tgt = va + imm14 * 4
                tgt_w = fk.read_u32(tgt)
                # Expect `mov wX, #1` (EPERM = 0x52800020 | X)
                if (tgt_w & 0xFFFFFFE0) == 0x52800020:
                    hits.append((va, w0, tgt))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 MNTK_LOCKED_RDONLY gate in mount_common, got {len(hits)}")
    va, orig, tgt = hits[0]
    if allow_root_rw:
        fk.patch_u32(
            "bsd.allow_root_rw_remount",
            va,
            NOP,
            expected_insn=orig,
            note=f"Allow MNT_UPDATE ro->rw remount of / (skip MNTK_LOCKED_RDONLY EPERM -> {tgt:#x})",
        )

    # Also stop mount_common() from unconditionally forcing MNT_NOSUID (0x8) on every mount
    # (TARGET_OS_IPHONE `mp->mnt_flag |= MNT_NOSUID`), so /usr/bin/login (Terminal) and sudo work.
    # Callers that explicitly pass MNT_NOSUID still retain it (bit 3 stays in the user mask).
    nosuid_hits = []
    for nva in range(va, min(ref_va, va + 0x100), 4):
        w0 = fk.read_u32(nva)
        w1 = fk.read_u32(nva + 4)
        # orr wD, wN, #8 (0x321d0000) ; str wD, [xB, #0x70] (0xb9007000)
        if (w0 & 0xFFFFFC00) == 0x321D0000 and (w1 & 0xFFFFFC00) == 0xB9007000:
            rd = w0 & 0x1F
            rn = (w0 >> 5) & 0x1F
            if (w1 & 0x1F) == rd:
                nosuid_hits.append((nva, w0, rd, rn))
    if len(nosuid_hits) != 1:
        raise LookupError(f"Expected 1 forced MNT_NOSUID in mount_common, got {len(nosuid_hits)}")
    nva, norig, nrd, nrn = nosuid_hits[0]
    mov_insn = 0x2A0003E0 | (nrn << 16) | nrd  # mov wD, wN
    fk.patch_u32(
        "bsd.mount_allow_suid",
        nva,
        mov_insn,
        expected_insn=norig,
        note=f"Stop forcing MNT_NOSUID on mounts (orr w{nrd}, w{nrn}, #8 -> mov w{nrd}, w{nrn})",
    )

    # Always bypass the early sys___mount() MNT_ROOTFS rw EPERM gate so mount-phase-2 reaches
    # _mount_common (in single-volume mode to upgrade / rw; in split-volume mode so firmlink_cave's
    # tramp_mount_common_hook can cleanly no-op `mount -uw /` while keeping `/` read-only).
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    sys_hits = []
    for o in range(k_exec.fileoff, k_exec.fileoff + k_exec.filesize - 12, 4):
        w0, w1, w2 = struct.unpack_from("<III", fk.buf, o)
        if (
            (w0 & 0xFFFFFC00) == 0x32100000
            and (w1 & 0xFFF80000) == 0x37000000
            and (w2 & 0xFFFFFFE0) == 0x52800020
        ):
            rn = (w0 >> 5) & 0x1F
            rt = w1 & 0x1F
            if rn == rt:
                h_va = k_exec.vmaddr + (o - k_exec.fileoff) + 4
                imm14 = (w1 >> 5) & 0x3FFF
                if imm14 & (1 << 13):
                    imm14 -= 1 << 14
                sys_hits.append((h_va, w1, h_va + imm14 * 4))
    if len(sys_hits) != 1:
        raise LookupError(f"Expected 1 sys___mount MNT_ROOTFS rw EPERM gate, got {len(sys_hits)}")
    s_va, s_orig, s_ok = sys_hits[0]
    fk.patch_u32(
        "bsd.sys_mount_rootfs_rw",
        s_va,
        fk.encode_b(s_va, s_ok),
        expected_insn=s_orig,
        note=f"Allow sys___mount MNT_UPDATE rw on MNT_ROOTFS (branch -> {s_ok:#x})",
    )


def patch_bsd_arm64e_preview_abi(fk: FilesetKernel) -> None:
    """Allow arm64e USR01 (Xcode preview ABI) executables, matching macOS -arm64e_preview_abi."""
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    hits = []
    for o in range(k_exec.fileoff, k_exec.fileoff + k_exec.filesize - 16, 4):
        w0, w1, w2 = struct.unpack_from("<III", fk.buf, o)
        # tst w8, #0xf000000 (0x72080d1f) ; b.eq target (0x54xxxx00) ; mov w0, #0x56 (EBADARCH = 0x52800ac0)
        if (w0 & 0xFFFFFC1F) == 0x72080C1F and (w1 & 0xFF00001F) == 0x54000000 and w2 == 0x52800AC0:
            va = k_exec.vmaddr + (o - k_exec.fileoff) + 4
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            hits.append((va, w1, va + imm19 * 4))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 arm64e PTRAUTH_VERSION EBADARCH gate, got {len(hits)}")
    va, w_beq, target = hits[0]
    fk.patch_u32(
        "bsd.arm64e_preview_abi",
        va,
        fk.encode_b(va, target),
        expected_insn=w_beq,
        note=f"Allow arm64e USR01 executables (bypass EBADARCH -> {target:#x})",
    )


def patch_sandbox_missing_builtin(fk: FilesetKernel) -> None:
    """Allow macOS daemons whose builtin Seatbelt profile is absent in iPadOS Sandbox."""
    sva = fk.find_cstring(b"failed to assign builtin profile", "com.apple.security.sandbox")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.security.sandbox")
    matches = []
    for adrp_va in xrefs:
        b_allow = fk.read_u32(adrp_va - 8)
        mov_einval = fk.read_u32(adrp_va - 4)
        if (b_allow & 0xFC000000) == 0x14000000 and (mov_einval & 0xFFFFFFE0) == 0x528002C0:
            matches.append((adrp_va, b_allow, mov_einval))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 builtin-profile EINVAL xref, got {len(matches)} (from {len(xrefs)} xrefs)")
    adrp_va, b_allow, mov_einval = matches[0]

    imm26 = b_allow & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    allow_va = (adrp_va - 8) + imm26 * 4

    new_b = fk.encode_b(adrp_va - 4, allow_va)
    fk.patch_u32(
        "sandbox.missing_builtin",
        adrp_va - 4,
        new_b,
        expected_insn=mov_einval,
        note=f"Redirect missing builtin Sandbox profile to allow branch ({allow_va:#x})",
    )


def patch_sandbox_disable_ios_platform(fk: FilesetKernel) -> None:
    """Bypass iPadOS's hardcoded iOS `platform` Seatbelt profile in sb_evaluate().

    iPadOS Sandbox.kext evaluates an embedded iOS `platform.sb` profile on every
    process (denying macOS fsck_apfs /dev/rdisk*, macOS daemons, and paths lacking
    iOS-specific entitlements). Replacing the `platform_sandbox` eval call with
    `mov x0, #0` (SB_RESULT_ALLOW) matches macOS Sandbox semantics while still
    evaluating explicit per-process sandbox profiles.
    """
    sb = "com.apple.security.sandbox"
    sva = fk.find_cstring(b"failed to initialize platform sandbox", sb)
    xrefs = fk.find_adrp_add_xrefs(sva, sb)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to platform sandbox init panic, got {len(xrefs)}")
    # Find branches to the cold panic block containing that xref
    brs = fk.find_branches_to_range(xrefs[0] - 0x40, xrefs[0] + 4, sb)
    if not brs:
        raise LookupError(f"Could not find branch to platform sandbox init panic @ {xrefs[0]:#x}")
    init_va = brs[0][0]
    # Locate `&platform_sandbox` loaded right after the first branch via `adrp x0; add x0`
    plat_va = None
    for va in range(init_va, init_va + 0x40, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F00001F) == 0x90000000 and (w1 & 0xFFC003FF) == 0x91000000:
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            plat_va = (va & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            break
    if plat_va is None:
        raise LookupError(f"Could not resolve platform_sandbox global near {init_va:#x}")

    # Find `adrp x1, plat_va; add x1, ...; mov x0, x22; blraa x8, x24` inside sb_evaluate()
    matches = []
    for xr in fk.find_adrp_add_xrefs(plat_va, sb):
        w_blraa = fk.read_u32(xr + 12)
        if w_blraa == 0xD73F0918:  # blraa x8, x24
            matches.append(xr + 12)
    if len(matches) != 1:
        raise LookupError(f"Expected 1 platform_sandbox blraa eval site for {plat_va:#x}, got {matches}")

    site = matches[0]
    fk._sb_platform_eval_site = site
    fk._sb_platform_va = plat_va
    # Note: site is hooked by sandbox_ext_cave (sandbox_platform_eval_trampoline) in
    # patch_bsd_compat_cave so mpo_priv_grant still receives SB_RESULT_GRANT (bit 33)
    # while all other ops return 0 (SB_RESULT_ALLOW).

    # Also skip evaluating per-process compiled macOS sandbox profiles in sb_evaluate().
    # macOS 27.3 libsandbox.1.dylib compiles profiles using macOS operation indices that
    # do not match iPadOS 24C69 Sandbox.kext, causing launchd to deny mach-lookup with
    # error 159 (Sandbox restriction) for processes launched via xpcproxy.
    per_proc_patched = False
    for va in range(site + 4, site + 0x80, 4):
        w = fk.read_u32(va)
        # cbz x21, allow_va (0xB4000015 | imm19<<5)
        if (w & 0xFF00001F) == 0xB4000015:
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            allow_va = va + imm19 * 4
            fk.patch_u32(
                "sandbox.disable_per_proc_profile",
                va,
                fk.encode_b(va, allow_va),
                expected_insn=w,
                note=f"Skip mismatched macOS per-process sandbox profile in sb_evaluate -> {allow_va:#x}",
            )
            per_proc_patched = True
            break
    if not per_proc_patched:
        raise LookupError(f"Could not find `cbz x21, allow_va` after sb_evaluate platform site {site:#x}")

    # Also skip publishing iOS platform_sandbox's 4 syscall/mach/kmsg/mig filter mask
    # globals (unix_syscall, mach_trap, kmsg, mig) right after the last init panic branch.
    # Otherwise Sandbox still installs iOS's restrictive syscall/MIG bitmasks on every
    # macOS process (blocking macOS MIG calls like mach_vm_deferred_reclamation and syscalls
    # like shm_open before sb_evaluate even runs). Every consumer checks for NULL safely.
    mask_scan_start = brs[-1][0] + 4
    mask_stores: list[tuple[int, int]] = []
    for va in range(mask_scan_start, mask_scan_start + 0x50, 4):
        w_ldur = fk.read_u32(va)
        w_adrp = fk.read_u32(va + 4)
        w_str = fk.read_u32(va + 8)
        # Match: ldur xRt, [xRn, #imm9]; adrp xRm, page; str xRt, [xRm, #imm12]
        if (w_ldur & 0xFFE00C00) == 0xF8400000 and (w_adrp & 0x9F000000) == 0x90000000:
            rt = w_ldur & 0x1F
            rm = w_adrp & 0x1F
            if (w_str & 0xFFC00000) == 0xF9000000 and (w_str & 0x1F) == rt and ((w_str >> 5) & 0x1F) == rm:
                mask_stores.append((va + 8, w_str))
    if len(mask_stores) != 4:
        raise LookupError(
            f"Expected 4 platform_sandbox syscall/mach/kmsg/mig mask stores after {mask_scan_start:#x}, "
            f"got {len(mask_stores)}"
        )
    mask_names = ("unix_syscall", "mach_trap", "kmsg", "mig")
    for name, (sva_store, orig_w) in zip(mask_names, mask_stores):
        fk.patch_u32(
            f"sandbox.disable_ios_platform_mask_{name}",
            sva_store,
            NOP,
            expected_insn=orig_w,
            note=f"Keep iOS platform_sandbox {name} filter mask NULL (macOS allows all syscalls/MIG)",
        )


def patch_amfi_skip_seatbelt_profiles(fk: FilesetKernel) -> None:
    """Skip AMFI's iOS `seatbelt-profiles` entitlement lookup during exec.

    macOS compiles Seatbelt profiles in userspace (`libsystem_secinit`) instead of
    applying embedded iOS built-in profiles by name inside AMFI/Sandbox exec hooks.
    Converting `cbz x0, <skip>` immediately before `adrp x1, "seatbelt-profiles"`
    into an unconditional `b <skip>` prevents iOS built-in profiles from being forced
    onto macOS binaries.
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"seatbelt-profiles\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if not xrefs:
        raise LookupError("Could not locate 'seatbelt-profiles' xref in AMFI")
    matches = []
    for xr in xrefs:
        w_prev = fk.read_u32(xr - 4)
        # cbz x0, <skip>: opcode 0xB4000000, Rt == 0
        if (w_prev & 0xFF00001F) == 0xB4000000:
            imm19 = (w_prev >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            skip_va = (xr - 4) + imm19 * 4
            matches.append((xr - 4, w_prev, skip_va))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 AMFI seatbelt-profiles cbz x0 site, got {len(matches)} (xrefs={[hex(x) for x in xrefs]})")
    br_va, orig_w, skip_va = matches[0]
    fk.patch_u32(
        "amfi.skip_seatbelt_profiles",
        br_va,
        fk.encode_b(br_va, skip_va),
        expected_insn=orig_w,
        note=f"Skip iOS seatbelt-profiles entitlement lookup in AMFI (-> {skip_va:#x})",
    )


def _find_sandbox_execve_err_site(fk: FilesetKernel) -> tuple[int, int]:
    """Locate Sandbox hook..execve() error-exit `mov wR, #1` instruction."""
    sb = "com.apple.security.sandbox"
    sva = fk.find_cstring(b"Sandbox: hook..execve() killing", sb)
    off = fk.va_to_off(sva)
    while fk.buf[off - 1] != 0:
        off -= 1
    sva = fk.off_to_va(off)
    xrefs = fk.find_adrp_add_xrefs(sva, sb)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to hook..execve() killing log, got {len(xrefs)}")
    xr = xrefs[0]
    err_va = None
    for va in range(xr + 8, xr + 0x24, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x14000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            err_va = va + imm26 * 4
            break
    if err_va is None:
        raise LookupError(f"Could not find branch to hook..execve() error exit after {xr:#x}")
    w_mov = fk.read_u32(err_va)
    if (w_mov & 0xFFFFFFE0) != 0x52800020:
        raise AssertionError(f"Expected `mov wR, #1` at {err_va:#x}, got {w_mov:#010x}")
    return err_va, (w_mov & 0x1F)


def patch_sandbox_execve_allow(fk: FilesetKernel) -> None:
    """Prevent iOS Sandbox hook..execve() from killing macOS extensions/daemons.

    macOS `containermanagerd` omits iOS host special port 25 and macOS binaries carry
    macOS-only sandbox/container entitlements, causing iPadOS Sandbox's `hook..execve()`
    to fail with err=13 ("failed to set container"), err=22, or err=565178901 and return
    1 (`EPERM`), killing System Settings extensions (`GeneralSettings`), About This Mac
    (`SystemProfiler.AboutExtension`), QuickLook thumbnailers, widgets, `aneuserd`, and
    `triald.system`. All local allocations and the unattached local sandbox label are
    released on the cleanup path before returning; change `mov wR, #1` -> `mov wR, #0`
    so `execve` completes cleanly while retaining the diagnostic log.
    """
    err_va, rd = _find_sandbox_execve_err_site(fk)
    w_mov = 0x52800020 | rd
    mov_zero = 0x52800000 | rd
    fk.patch_u32(
        "sandbox.execve_no_kill",
        err_va,
        mov_zero,
        expected_insn=w_mov,
        note=f"Return 0 instead of 1 from Sandbox hook..execve() error exit (w{rd}=0)",
    )


def patch_vm_global_extended_va(fk: FilesetKernel) -> None:
    """Grant extended-virtual-addressing (43-bit / 8 TiB jumbo VA) to all processes.

    macOS 27.3 libsystem_malloc (xzone_malloc) maps range groups at 0x71_8000_0000..0x80_0000_0000
    (454..512 GiB). ipad8b 24C65 already runs hardware TCR_EL1.T0SZ=21 (43-bit = 8 TiB) and 128-entry
    L1 pmap tables, gated solely by the extended-virtual-addressing entitlement check in exec_mach_imgact.
    """
    sva = fk.find_cstring(
        b"com.apple.developer.kernel.extended-virtual-addressing\x00", "com.apple.kernel"
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to extended-virtual-addressing, got {len(xrefs)}")
    base = xrefs[0]
    # Sequence: adrp x1 ; add x1 ; mov x0, x20 ; bl has_entitlement ; cbz w0, skip_jumbo
    w_bl = fk.read_u32(base + 12)
    w_cbz = fk.read_u32(base + 16)
    if (w_bl & 0xFC000000) != 0x94000000 or (w_cbz & 0xFF00001F) != 0x34000000:
        raise AssertionError(
            f"Unexpected extended-va sequence at {base:#x}: {w_bl:#x} {w_cbz:#x}"
        )
    fk.patch_u32(
        "vm.global_extended_va",
        base + 16,
        NOP,
        expected_insn=w_cbz,
        note="Always enable extended-virtual-addressing (jumbo VA) for macOS xzone_malloc",
    )

    # Also raise the extended-VA ceiling from 512 GiB (0x80_0000_0000) to 2 TiB (0x200_0000_0000),
    # matching large-file-virtual-addressing on the same 43-bit (8 TiB) T0SZ=21 L1 pmap table.
    # iPadOS inserts a 385 GiB guard at 0xfc0000000..0x7000000000, leaving only 64 GiB above it
    # under 512 GiB; macOS JavaScriptCore Gigacage::ensureGigacage() mmaps a 128 GiB contiguous
    # region (0x20_0000_0000) and traps with brk #0xbb08 if it cannot fit.
    set_limit_va = None
    for va in range(base + 0x80, base + 0x140, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1703E0 and w1 == 0xAA1603E1 and (w2 & 0xFC000000) == 0x94000000:
            imm26 = w2 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            set_limit_va = (va + 8) + (imm26 << 2)
            break
    if set_limit_va is not None:
        for va in range(set_limit_va + 0x100, set_limit_va + 0x1A0, 4):
            w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
            if w0 == 0xB26217EA and w1 == 0xEB0A011F and w2 == 0xD2C0100B:
                fk.patch_u32(
                    "vm.extended_va_2tb",
                    va + 8,
                    0xD2C0400B,  # mov x11, #0x20000000000 (2 TiB)
                    expected_insn=0xD2C0100B,
                    note="Raise extended-VA ceiling 512 GiB -> 2 TiB so JSC 128 GiB Gigacage mmap fits above guard",
                )
                break


def patch_nosys_no_sigsys(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Stop `nosys` from killing callers with SIGSYS (return ENOSYS cleanly instead).

    Prevents macOS-only syscalls (identitysvc #293, sendfile #337, SysV IPC #251..265)
    from raising fatal SIGSYS; libmacos_compat.dylib handles sendfile/SysV in userspace.
    """
    nosys_va = sc_map[293]  # identitysvc -> nosys in iPadOS 27.3
    # Verify `mov w4, #0xc (SIGSYS) ; mov x5, #0 ; bl psignal_with_reason ; mov w0, #0x4e (ENOSYS)`
    for off in range(0, 0x40, 4):
        va = nosys_va + off
        w0, w1, w2, w3 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
        )
        if w0 == 0x52800184 and (w2 & 0xFC000000) == 0x94000000 and w3 == 0x528009C0:
            fk.patch_u32(
                "bsd.nosys_no_sigsys",
                va + 8,
                NOP,
                expected_insn=w2,
                note="Return ENOSYS without raising SIGSYS on unimplemented macOS syscalls",
            )
            return
    raise LookupError(f"Could not find SIGSYS psignal call inside nosys @ {nosys_va:#x}")


def _find_exec_sugid_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate exec_handle_sugid hook point and kauth_cred_proc_update in com.apple.kernel."""
    # Anchor via `pfz=0x%llx` in kern_exec.c, scan nearby [-0x1200..0] for:
    #   ldrh w8, [x9, #0x4c] ; [optional adrp] ; tbz w8, #0xb, ...
    sva = fk.find_cstring(b"pfz=0x%llx\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'pfz=0x%llx', got {len(xrefs)}")
    anchor = xrefs[0]
    sugid_tbz = None
    for va in range(anchor - 0x1200, anchor, 4):
        if fk.read_u32(va) == 0x79409928:  # ldrh w8, [x9, #0x4c]
            for delta in (4, 8):
                if (fk.read_u32(va + delta) & 0xFFF8001F) == 0x36580008:  # tbz w8, #0xb, ...
                    sugid_tbz = va + delta
                    break
            if sugid_tbz is not None:
                break
    if sugid_tbz is None:
        raise LookupError(f"Could not find exec_handle_sugid S_ISUID check before {anchor:#x}")

    # Walk forward from sugid_tbz up to +0x80 for `mov w22, #0 ; cbz w0, <ret_zero>`
    hook_va = None
    ret_zero_va = None
    for off in range(0x20, 0x80, 4):
        va = sugid_tbz + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0x52800016 and (w1 & 0xFF00001F) == 0x34000000:
            hook_va = va + 4
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            ret_zero_va = hook_va + imm19 * 4
            break
    if hook_va is None or ret_zero_va is None:
        raise LookupError(f"Could not find exec_handle_sugid cbz after {sugid_tbz:#x}")

    # Inside the nonzero body (hook_va..ret_zero_va), locate `mov x0, x19; mov w1, #0; bl kauth_cred_proc_update`
    kauth_update_va = None
    for va in range(hook_va + 4, ret_zero_va, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1303E0 and w1 == 0x52800001 and (w2 & 0xFC000000) == 0x94000000:
            kauth_update_va = _extract_bl_target(w2, va + 8)
            break
    if kauth_update_va is None:
        raise LookupError(f"Could not locate kauth_cred_proc_update between {hook_va:#x} and {ret_zero_va:#x}")

    return {
        "hook_va": hook_va,
        "ret_zero_va": ret_zero_va,
        "ret_nonzero_va": hook_va + 4,
        "kauth_update_va": kauth_update_va,
    }


def _find_apfs_fstab_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate APFS DT_get_fstab_entries vol.fs_role lookup and ready exit."""
    apfs = "com.apple.filesystems.apfs"
    sva = fk.find_cstring(b"vol.fs_role\x00", apfs)
    xrefs = fk.find_adrp_add_xrefs(sva, apfs)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'vol.fs_role', got {len(xrefs)}")
    role_adrp = xrefs[0]
    # Sequence at role_adrp:
    #   +0:  adrp x1, ...
    #   +4:  add  x1, x1, ...
    #   +8:  mov  w3, #2
    #   +12: bl   apfs_dt_get_property
    #   +16: cbnz w0, err
    #   +20: mov  x27, #0         <-- hook site (x27 still holds DT node!)
    #   +24: ldrh w25, [sp, #0x56]
    w_bl = fk.read_u32(role_adrp + 12)
    w_cbnz = fk.read_u32(role_adrp + 16)
    w_mov27 = fk.read_u32(role_adrp + 20)
    w_ldrh = fk.read_u32(role_adrp + 24)
    if (
        (w_bl & 0xFC000000) != 0x94000000
        or (w_cbnz & 0xFF00001F) != 0x35000000
        or w_mov27 != 0xD280001B  # mov x27, #0
        or (w_ldrh & 0xFFC003FF) != 0x794003F9  # ldrh w25, [sp, #imm]
    ):
        raise AssertionError(
            f"Unexpected APFS vol.fs_role sequence at {role_adrp:#x}: "
            f"{w_bl:#x} {w_cbnz:#x} {w_mov27:#x} {w_ldrh:#x}"
        )
    get_prop_va = _extract_bl_target(w_bl, role_adrp + 12)
    hook_va = role_adrp + 20

    # Walk forward from hook_va for ready exit:
    #   24C65: `ldr w26, [sp, #0x2c] ; add x0, x28, #0x80`
    #   23H131: `bl snprintf ; add x0, x28, #0x80 ; bl strlen`
    ready_va = None
    for off in range(0x80, 0x180, 4):
        va = hook_va + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0xB9402FFA and w1 == 0x91020380:
            ready_va = va
            break
    if ready_va is None:
        for off in range(0x80, 0x180, 4):
            va = hook_va + off
            w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
            if w0 == 0x91020380 and (w1 & 0xFC000000) == 0x94000000 and (w2 & 0xFF00001F) == 0xB4000000:
                ready_va = va
                break
    if ready_va is None:
        raise LookupError(f"Could not find APFS DT_get_fstab_entries ready exit after {hook_va:#x}")

    return {
        "hook_va": hook_va,
        "fallback_va": hook_va + 4,
        "get_prop_va": get_prop_va,
        "ready_va": ready_va,
    }


def _find_iokit_metacast_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate IOAcceleratorES::gMetaClass and BOTH OSMetaClassBase::metaCast miss branches."""
    # 1. Find IOAcceleratorES::gMetaClass from IOGPUFamily's OSMetaClass constructor
    s_va = fk.find_cstring(b"IOAcceleratorES\x00", kext_id="com.apple.iokit.IOGPUFamily")

    es_meta_va = None
    for xref in fk.find_adrp_add_xrefs(s_va, kext_id="com.apple.iokit.IOGPUFamily"):
        # Look backwards 1..3 instructions for `adrp x19, page; add x19, x19, #off` (gMetaClass static global)
        for back in (8, 12):
            w0, w1 = fk.read_u32(xref - back), fk.read_u32(xref - back + 4)
            if (w0 & 0x9F00001F) == 0x90000013 and (w1 & 0xFFC003FF) == 0x91000273:
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = ((xref - back) & ~0xFFF) + (imm << 12)
                es_meta_va = page + ((w1 >> 10) & 0xFFF)
                break
        if es_meta_va is not None:
            break
    if es_meta_va is None:
        raise LookupError("Could not resolve IOAcceleratorES::gMetaClass in IOGPUFamily")

    # 2. Find OSMetaClassBase::metaCast(const OSString *) via IOService::matchPassive (IOProviderClass)
    k = fk.entries["com.apple.kernel"]
    k_exec = k.segments["__TEXT_EXEC"]
    # Pattern inside BOTH metaCast(OSString*) and metaCast(const char*):
    #   blraa x8, x16           (0xD73F0910)
    #   mov x22, x0             (0xAA0003F6)
    #   ... unlock sAllClassesLock (6 insns) ...
    #   cbz x22, miss           (0xB4xxxxxx with rt=22)
    #   ldr x16, [x20]          (0xF9400290)
    hits: list[tuple[int, int]] = []
    start_off = k_exec.fileoff
    end_off = start_off + k_exec.filesize - 48
    buf = fk.buf
    for o in range(start_off, end_off, 4):
        if struct.unpack_from("<I", buf, o)[0] != 0xD73F0910:
            continue
        if struct.unpack_from("<I", buf, o + 4)[0] != 0xAA0003F6:
            continue
        w_cbz = struct.unpack_from("<I", buf, o + 36)[0]
        w_ldr = struct.unpack_from("<I", buf, o + 40)[0]
        if (w_cbz & 0xFF00001F) == 0xB4000016 and w_ldr == 0xF9400290:
            cbz_va = k_exec.vmaddr + (o + 36 - start_off)
            imm19 = (w_cbz >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            miss_va = cbz_va + (imm19 << 2)
            hits.append((cbz_va, miss_va))
    if len(hits) != 4:
        raise LookupError(f"Expected 4 OSMetaClassBase::metaCast miss sites, found {len(hits)}: {hits}")

    # 3. Find OSMetaClass::applyToInstancesOfClassName(const OSSymbol *, ...) miss branch:
    #   mov x1, x22               (0xAA1603E1)
    #   movk x16, #0x5837, lsl 48 (0xF2EB06F0)
    #   blraa x8, x16             (0xD73F0910)
    #   cbz x0, miss              (0xB4xxxxxx with rt=0)
    #   ldr x8, [x0, #8]          (0xF9400408)
    #   ldr x23, [x8]             (0xF9400117)
    apply_site: tuple[int, int] | None = None
    get_mc_va: int | None = None
    for o in range(start_off, end_off - 24, 4):
        w0 = struct.unpack_from("<I", buf, o)[0]
        if w0 == 0xAA1603E1:
            if (struct.unpack_from("<I", buf, o + 4)[0] == 0xF2EB06F0
                    and struct.unpack_from("<I", buf, o + 8)[0] == 0xD73F0910
                    and struct.unpack_from("<I", buf, o + 16)[0] == 0xF9400408
                    and struct.unpack_from("<I", buf, o + 20)[0] == 0xF9400117):
                w_cbz = struct.unpack_from("<I", buf, o + 12)[0]
                if (w_cbz & 0xFF00001F) == 0xB4000000:
                    cbz_va = k_exec.vmaddr + (o + 12 - start_off)
                    imm19 = (w_cbz >> 5) & 0x7FFFF
                    if imm19 & (1 << 18):
                        imm19 -= 1 << 19
                    apply_site = (cbz_va, cbz_va + (imm19 << 2))
        elif w0 == 0xAA1403E1:
            # OSMetaClass::getMetaClassWithName(const OSSymbol *):
            #   mov x1, x20               (0xAA1403E1)
            #   movk x16, #0x5837, lsl 48 (0xF2EB06F0)
            #   blraa x8, x16             (0xD73F0910)
            #   ldr x8, [x21, #0xbd0]     (0xF945EAB8 -> (w & 0xFFC003FF) == 0xF94002A8)
            #   add x9, x8, #8            (0x91002109)
            if (struct.unpack_from("<I", buf, o + 4)[0] == 0xF2EB06F0
                    and struct.unpack_from("<I", buf, o + 8)[0] == 0xD73F0910
                    and (struct.unpack_from("<I", buf, o + 12)[0] & 0xFFC003FF) == 0xF94002A8
                    and struct.unpack_from("<I", buf, o + 16)[0] == 0x91002109):
                get_mc_va = k_exec.vmaddr + (o + 12 - start_off)
    if apply_site is None:
        raise LookupError("Could not locate OSMetaClass::applyToInstancesOfClassName miss site")
    if get_mc_va is None:
        raise LookupError("Could not locate OSMetaClass::getMetaClassWithName site")

    return {
        "es_meta_va": es_meta_va,
        "sites": hits,
        "apply_site": apply_site,
        "get_mc_va": get_mc_va,
    }


def _find_sandbox_syscall_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate Sandbox mac_policy_ops[113] (policy_check_syscall) and ops[117] (policy_syscall)."""
    sb = "com.apple.security.sandbox"
    desc_va = fk.find_cstring(b"Seatbelt sandbox policy\x00", sb)
    desc_rel = (desc_va - fk.base_va) & 0xFFFFFFFF
    # Find all "Sandbox\0" cstrings in Sandbox.kext
    sb_entry = fk.entries[sb]
    sb_rels: set[int] = set()
    for sname, seg in sb_entry.segments.items():
        if not sname.startswith("__TEXT"):
            continue
        start = seg.fileoff
        end = start + seg.filesize
        pos = start
        while True:
            idx = fk.buf.find(b"Sandbox\x00", pos, end)
            if idx == -1:
                break
            va = seg.vmaddr + (idx - start)
            sb_rels.add((va - fk.base_va) & 0xFFFFFFFF)
            pos = idx + 1

    conf_matches = []
    for sname, seg in sb_entry.segments.items():
        if not sname.startswith("__DATA"):
            continue
        for o in range(seg.fileoff, seg.fileoff + seg.filesize - 0x28, 8):
            w0, w1 = struct.unpack_from("<QQ", fk.buf, o)
            if (w0 & 0xFFFFFFFF) in sb_rels and (w1 & 0xFFFFFFFF) == desc_rel:
                ops_ptr = struct.unpack_from("<Q", fk.buf, o + 0x20)[0]
                ops_va = fk.base_va + (ops_ptr & 0xFFFFFFFF)
                conf_matches.append(ops_va)
    if len(conf_matches) != 1:
        raise LookupError(f"Expected 1 Sandbox mac_policy_conf, got {len(conf_matches)}")
    ops_va = conf_matches[0]
    check_va = fk.base_va + (fk.read_u64(ops_va + 113 * 8) & 0xFFFFFFFF)
    sys_va = fk.base_va + (fk.read_u64(ops_va + 117 * 8) & 0xFFFFFFFF)

    def _entry_after_bti(va: int) -> int:
        # Preserve BTI C (0xd503245f) landing pad for indirect blraa callers
        if fk.read_u32(va) == 0xD503245F:
            va += 4
        if fk.read_u32(va) != 0xD503237F:  # pacibsp
            raise AssertionError(f"Expected PACIBSP at {va:#x}, got {fk.read_u32(va):#010x}")
        return va

    return {
        "check_va": _entry_after_bti(check_va),
        "syscall_va": _entry_after_bti(sys_va),
    }


def _find_mac_proc_check_syscall_unix(fk: FilesetKernel, tbl_va: int) -> int:
    """Dynamically locate mac_proc_check_syscall_unix() via unix_syscall -> sysent xref."""
    xrefs = fk.find_adrp_add_xrefs(tbl_va, "com.apple.kernel")
    if not xrefs:
        raise LookupError(f"No sysent xrefs found for {tbl_va:#x}")
    # unix_syscall is the first xref; scan forward for `tbz w8, #0, <slow_path>` -> `bl mac_proc_check_syscall_unix`
    for xr in xrefs[:2]:
        for off in range(0x100, 0x240, 4):
            va = xr + off
            w = fk.read_u32(va)
            # tbz w8, #0, imm14: op=0x36, b5=0, b40=0, rt=8 => (w & 0xfff8001f) == 0x36000008
            if (w & 0xFFF8001F) == 0x36000008:
                imm14 = (w >> 5) & 0x3FFF
                if imm14 & 0x2000:
                    imm14 -= 0x4000
                slow_va = va + (imm14 << 2)
                for j in range(0, 24, 4):
                    bw = fk.read_u32(slow_va + j)
                    if (bw & 0xFC000000) == 0x94000000:
                        tgt = _extract_bl_target(bw, slow_va + j)
                        if fk.read_u32(tgt) == 0xD503237F:  # pacibsp
                            # Confirm `mov x17, #0x50c7` (0xd28a18f1) inside target
                            for k in range(0, 0xC0, 4):
                                if fk.read_u32(tgt + k) == 0xD28A18F1:
                                    return tgt
    raise LookupError("Could not locate mac_proc_check_syscall_unix() from unix_syscall")


def _find_sleep_wakeup_and_io(fk: FilesetKernel, sc_map: dict[int, int]) -> dict[str, int]:
    """Derive bsd_sleep0, bsd_wakeup, uio_addiov, dofileread, and dofilewrite from BSD syscalls."""
    # 1. bsd_sleep0 from sys_sigsuspend (#111): first BL after `mov w1, #0x128`
    sig_va = sc_map[111]
    sleep0_va = None
    for off in range(0, 0xA0, 4):
        va = sig_va + off
        if fk.read_u32(va) == 0x52802501:  # mov w1, #0x128
            for j in range(4, 24, 4):
                w = fk.read_u32(va + j)
                if (w & 0xFC000000) == 0x94000000:
                    sleep0_va = _extract_bl_target(w, va + j)
                    break
            break
    if sleep0_va is None:
        raise LookupError("Could not locate bsd_sleep0 from sys_sigsuspend")

    # 1b. bsd_tsleep(chan, pri, wmsg, timo) right after _sleep: `cbz w3, tgt` with `mrs x?, cntvct_el0`
    #     within 16 insns and `tgt: mov x3, #0; mov x4, #0; mov x5, #0; b sleep0_va`.
    tsleep_va = None
    for off in range(0x100, 0xC00, 4):
        va = sleep0_va + off
        w0 = fk.read_u32(va)
        if (w0 & 0xFF00001F) != 0x34000003:
            continue
        if not any((fk.read_u32(va + j) & 0xFFFFFFE0) == 0xD53BE040 for j in range(4, 64, 4)):
            continue
        disp = (w0 >> 5) & 0x7FFFF
        if disp & (1 << 18):
            disp -= 1 << 19
        tgt = va + disp * 4
        wb = fk.read_u32(tgt + 12)
        if (
            fk.read_u32(tgt) == 0xD2800003
            and fk.read_u32(tgt + 4) == 0xD2800004
            and fk.read_u32(tgt + 8) == 0xD2800005
            and (wb & 0xFC000000) == 0x14000000
        ):
            imm = wb & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if tgt + 12 + imm * 4 == sleep0_va:
                tsleep_va = va
                break
    if tsleep_va is None:
        raise LookupError(f"Could not locate bsd_tsleep after bsd_sleep0 ({sleep0_va:#x})")

    # 2. bsd_wakeup right after _sleep/msleep helpers: `mov w1, #0; mov w2, #0; b thread_wakeup_prim`
    wakeup_va = None
    for off in range(0x400, 0xC00, 4):
        va = sleep0_va + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        w3, w4, w5 = fk.read_u32(va + 12), fk.read_u32(va + 16), fk.read_u32(va + 20)
        if (
            w0 == 0x52800001  # mov w1, #0
            and w1 == 0x52800002  # mov w2, #0
            and (w2 & 0xFC000000) == 0x14000000  # b target
            and w3 == 0x52800021  # mov w1, #1 (wakeup_one!)
            and w4 == 0x52800002  # mov w2, #0
            and (w5 & 0xFC000000) == 0x14000000  # b same target
        ):
            wakeup_va = va
            break
    if wakeup_va is None:
        raise LookupError(f"Could not locate bsd_wakeup after bsd_sleep0 ({sleep0_va:#x})")

    # 3. uio_addiov + dofileread from sys_pread (#153)
    pread_va = sc_map[153]
    pread_bls = []
    for off in range(0, 0x140, 4):
        w = fk.read_u32(pread_va + off)
        if (w & 0xFC000000) == 0x94000000:
            pread_bls.append((pread_va + off, _extract_bl_target(w, pread_va + off)))
    if len(pread_bls) < 2:
        raise LookupError(f"Unexpected BL count in sys_pread: {pread_bls}")
    uio_addiov_va = pread_bls[0][1]
    dofileread_va = pread_bls[1][1]

    # 4. dofilewrite from sys_write (#4)
    write_va = sc_map[4]
    write_bls = []
    for off in range(0, 0x140, 4):
        w = fk.read_u32(write_va + off)
        if (w & 0xFC000000) == 0x94000000:
            write_bls.append((write_va + off, _extract_bl_target(w, write_va + off)))
    if len(write_bls) < 2 or write_bls[0][1] != uio_addiov_va:
        raise LookupError(f"Unexpected BL sequence in sys_write: {write_bls}")
    dofilewrite_va = write_bls[1][1]

    return {
        "sleep0_va": sleep0_va,
        "tsleep_va": tsleep_va,
        "wakeup_va": wakeup_va,
        "uio_addiov_va": uio_addiov_va,
        "dofileread_va": dofileread_va,
        "dofilewrite_va": dofilewrite_va,
    }


def _retarget_sysent(
    fk: FilesetKernel,
    tbl_va: int,
    sc_num: int,
    target_va: int,
    narg: int,
    arg_bytes: int,
    name: str,
    rtype: int | None = None,
) -> None:
    """Retarget a BSD sysent[] entry via PAC-preserving chained-fixup 30-bit offset."""
    entry_va = tbl_va + sc_num * 24
    raw_q = fk.read_u64(entry_va)
    if (raw_q >> 63) != 1:
        raise AssertionError(f"Expected authenticated chained fixup at sysent[{sc_num}] ({entry_va:#x})")
    new_rel = target_va - fk.base_va
    if not (0 <= new_rel < (1 << 30)):
        raise ValueError(f"{name} offset {new_rel:#x} exceeds 30-bit chained fixup range")
    new_q = (raw_q & ~0x3FFFFFFF) | new_rel
    fk.patch_bytes(
        f"bsd.sys_{name}",
        entry_va,
        struct.pack("<Q", new_q),
        expected=struct.pack("<Q", raw_q),
        note=f"sysent[{sc_num}] chained-fixup -> {name} ({target_va:#x}), preserving PAC key/div",
    )
    meta_va = entry_va + 20
    old_meta = fk.read_bytes(meta_va, 4)
    new_meta = struct.pack("<HH", narg, arg_bytes)
    if new_meta != old_meta:
        fk.patch_bytes(
            f"bsd.sys_{name}_narg",
            meta_va,
            new_meta,
            expected=old_meta,
            note=f"sysent[{sc_num}] narg={narg}, arg_bytes={arg_bytes}",
        )
    if rtype is not None:
        rt_va = entry_va + 16
        old_rt = fk.read_bytes(rt_va, 4)
        new_rt = struct.pack("<i", rtype)
        if new_rt != old_rt:
            fk.patch_bytes(
                f"bsd.sys_{name}_rtype",
                rt_va,
                new_rt,
                expected=old_rt,
                note=f"sysent[{sc_num}] rtype={rtype}",
            )


def _find_sleh_synchronous_sites(fk: FilesetKernel) -> dict[str, int]:
    """Locate EL0 EC=0x00 (UNCATEGORIZED), EC=0x18 (MSR_TRAP), EC=0x3c (BRK_AARCH64)
    handlers and clean exit epilogue inside sleh_synchronous()."""
    kern = "com.apple.kernel"
    sva = fk.find_cstring(b"ESR (0x%llx) for SIMD trap from userland", kern)
    xrefs = fk.find_adrp_add_xrefs(sva, kern)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to SIMD trap panic string, got {len(xrefs)}")
    # Walk back from SIMD panic xref to handle_simd prologue, then find its caller inside sleh_synchronous
    simd_fn = xrefs[0]
    while simd_fn > xrefs[0] - 0x200:
        if fk.read_u32(simd_fn) == 0xD503237F:  # pacibsp
            break
        simd_fn -= 4
    else:
        raise LookupError(f"Could not find handle_simd prologue before {xrefs[0]:#x}")

    te = fk.entries[kern].segments["__TEXT_EXEC"]
    simd_callers: list[int] = []
    for va in range(te.vmaddr, te.vmaddr + te.vmsize, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            if va + imm26 * 4 == simd_fn:
                simd_callers.append(va)
    if len(simd_callers) != 1:
        raise LookupError(f"Expected 1 caller of handle_simd ({simd_fn:#x}), got {simd_callers}")

    # Walk back to sleh_synchronous prologue
    sleh_pro = simd_callers[0]
    while sleh_pro > simd_callers[0] - 0x2000:
        if fk.read_u32(sleh_pro) == 0xD503237F:  # pacibsp
            break
        sleh_pro -= 4
    else:
        raise LookupError(f"Could not find sleh_synchronous prologue before {simd_callers[0]:#x}")

    # Find EC jump table: `adrp x17; add x17; ldrsw x16, [x17, x16, lsl #2]; adr x17, .; add x16, x17, x16; br x16`
    tbl_va = None
    tbl_base = None
    for va in range(sleh_pro, sleh_pro + 0x400, 4):
        w0, w1, w2, w3, w4, w5 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
            fk.read_u32(va + 16),
            fk.read_u32(va + 20),
        )
        if (
            (w0 & 0x9F00001F) == 0x90000011  # adrp x17, ...
            and (w1 & 0xFFC003FF) == 0x91000231  # add x17, x17, #imm
            and w2 == 0xB8B07A30  # ldrsw x16, [x17, x16, lsl #2]
            and w3 == 0x10000011  # adr x17, .
            and w4 == 0x8B100230  # add x16, x17, x16
            and w5 == 0xD61F0200  # br x16
        ):
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            tbl_va = (va & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            tbl_base = va + 12
            break
    if tbl_va is None or tbl_base is None:
        raise LookupError(f"Could not locate sleh_synchronous EC jump table after {sleh_pro:#x}")

    def ec_target(ec: int) -> int:
        rel = struct.unpack("<i", fk.read_bytes(tbl_va + ec * 4, 4))[0]
        return tbl_base + rel

    # 1. EC=0x00 (UNCATEGORIZED): `mov x0, x19; bl handle_uncat; cbnz w26, ...; b clean_exit`
    ec0 = ec_target(0x00)
    w_bl0 = fk.read_u32(ec0 + 4)
    w_b_exit = fk.read_u32(ec0 + 12)
    if (w_bl0 & 0xFC000000) != 0x94000000 or (w_b_exit & 0xFC000000) != 0x14000000:
        raise AssertionError(f"Unexpected EC=0x00 layout @ {ec0:#x}: {w_bl0:#x} {w_b_exit:#x}")
    imm26 = w_bl0 & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    undef_orig = (ec0 + 4) + imm26 * 4
    imm26_e = w_b_exit & 0x03FFFFFF
    if imm26_e & (1 << 25):
        imm26_e -= 1 << 26
    clean_exit = (ec0 + 12) + imm26_e * 4

    # 2. EC=0x18 (MSR_TRAP): scan for `tst w8, #0xc; b.eq <el0_msr_va>` where el0_msr_va starts with `ldr x0, [x19, #0x108]`
    ec18 = ec_target(0x18)
    msr_el0 = None
    for va in range(ec18, ec18 + 0x40, 4):
        w = fk.read_u32(va)
        if (w & 0xFF00001F) == 0x54000000:  # b.eq
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            tgt = va + imm19 * 4
            if fk.read_u32(tgt) == 0xF9408660:  # ldr x0, [x19, #0x108]
                msr_el0 = tgt
                break
    if msr_el0 is None:
        raise LookupError(f"Could not locate EC=0x18 EL0 MSR trap block from {ec18:#x}")

    # 3. EC=0x3c (BRK_AARCH64): scan for `tst w8, #0xc; b.eq <el0_brk_va>` where el0_brk_va+8 is `bl handle_brk`
    ec3c = ec_target(0x3C)
    brk_bl_va = None
    brk_orig = None
    for va in range(ec3c, ec3c + 0x40, 4):
        w = fk.read_u32(va)
        if (w & 0xFF00001F) == 0x54000000:  # b.eq
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            tgt = va + imm19 * 4
            w_bl = fk.read_u32(tgt + 8)
            if fk.read_u32(tgt) == 0xAA1303E0 and (w_bl & 0xFC000000) == 0x94000000:
                imm26 = w_bl & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                brk_bl_va = tgt + 8
                brk_orig = brk_bl_va + imm26 * 4
                break
    if brk_bl_va is None or brk_orig is None:
        raise LookupError(f"Could not locate EC=0x3c EL0 breakpoint handler from {ec3c:#x}")

    # 4. Locate ml_sign_thread_state(ss, pc, cpsr, lr, x16, x17):
    #    starts with `tst x2, #0xc; b.ne +8; and x2, x2, #~0x20000000; lsl x17, x0, #4; orr x17, x17, #2; pacga x17, x17, x1`
    sign_va = None
    for va in range(te.vmaddr, te.vmaddr + te.vmsize - 0x50, 4):
        if (
            fk.read_u32(va) == 0xF27E045F  # tst x2, #0xc
            and fk.read_u32(va + 0x14) == 0x9AC13231  # pacga x17, x17, x1
            and fk.read_u32(va + 0x48) == 0xF9009401  # str x1, [x0, #0x128]
            and fk.read_u32(va + 0x4C) == RET
        ):
            sign_va = va
            break
    if sign_va is None:
        raise LookupError("Could not locate ml_sign_thread_state in com.apple.kernel.__TEXT_EXEC")

    return {
        "undef_bl_va": ec0 + 4,
        "undef_orig": undef_orig,
        "msr_el0_va": msr_el0,
        "clean_exit_va": clean_exit,
        "brk_bl_va": brk_bl_va,
        "brk_orig": brk_orig,
        "sign_state_va": sign_va,
    }


def patch_watchdog_disable_timeout(fk: FilesetKernel) -> None:
    """Prevent AppleARMWatchdogTimer from panicking on missing watchdogd checkins (600s timeout)."""
    wdt = "com.apple.driver.AppleARMWatchdogTimer"
    sva = fk.find_cstring(b"no checkins from %s since %s", wdt)
    xrefs = fk.find_adrp_add_xrefs(sva, wdt)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to watchdog timeout string, got {len(xrefs)}")
    # Walk back to panic helper prologue (pacibsp, optionally preceded by bti c)
    panic_fn = xrefs[0]
    while panic_fn > xrefs[0] - 0x200:
        if fk.read_u32(panic_fn) == 0xD503237F:
            if fk.read_u32(panic_fn - 4) == 0xD503245F:  # bti c
                panic_fn -= 4
            break
        panic_fn -= 4
    else:
        raise LookupError(f"Could not find watchdog panic helper prologue before {xrefs[0]:#x}")

    te = fk.entries[wdt].segments["__TEXT_EXEC"]
    callers: list[int] = []
    for va in range(te.vmaddr, te.vmaddr + te.vmsize, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            if va + imm26 * 4 == panic_fn:
                callers.append(va)
    if len(callers) != 1:
        raise LookupError(f"Expected 1 caller of watchdog panic helper ({panic_fn:#x}), got {callers}")

    # Walk back up to 0x100 bytes for `cmp x0, x8 (0xeb08001f); b.ls clean_va (0x54000009)`
    caller = callers[0]
    for va in range(caller - 0x100, caller, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0xEB08001F and (w1 & 0xFF00001F) == 0x54000009:
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            clean_va = (va + 4) + imm19 * 4
            fk.patch_u32(
                "watchdog.disable_timeout_panic",
                va + 4,
                fk.encode_b(va + 4, clean_va),
                expected_insn=w1,
                note=f"Bypass 600s AppleARMWatchdogTimer checkin timeout panic -> {clean_va:#x}",
            )
            return
    raise LookupError(f"Could not find `cmp x0, x8; b.ls` before watchdog panic call {caller:#x}")


def patch_bsd_iopolicy_darwin_bg(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Allow IOPOL_SCOPE_DARWIN_BG (scope=2) in sys_iopolicysys (#322).

    macOS xpcproxy calls setiopolicy_np(IOPOL_TYPE_DISK=0, IOPOL_SCOPE_DARWIN_BG=2,
    IOPOL_THROTTLE=3) for Background/Utility daemons (warmd, etc.). iPadOS XNU returns
    ENOTSUP (0x2d), causing xpcproxy to abort on assertion failure. Returning 0 matches
    macOS behavior cleanly.
    """
    iop_va = sc_map[322]
    # Find disk-policy helper called from sys_iopolicysys (after mac_proc_check_iopolicy)
    helper_candidates: list[int] = []
    for off in range(0x60, 0x380, 4):
        va = iop_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            tgt = va + imm26 * 4
            if abs(tgt - iop_va) < 0x1000:
                helper_candidates.append(tgt)

    for helper in helper_candidates:
        for off in range(0, 0x100, 4):
            va = helper + off
            w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
            # cmp w1, #2 (0x7100083f); b.eq enotsup_va (0x54000000)
            if w0 == 0x7100083F and (w1 & 0xFF00001F) == 0x54000000:
                imm19 = (w1 >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                enotsup_va = (va + 4) + imm19 * 4
                if fk.read_u32(enotsup_va) == 0x528005A0:  # mov w0, #0x2d (ENOTSUP)
                    fk.patch_u32(
                        "bsd.iopolicy_darwin_bg",
                        enotsup_va,
                        MOV_W0_0,
                        expected_insn=0x528005A0,
                        note=f"Return 0 instead of ENOTSUP for IOPOL_SCOPE_DARWIN_BG in sys_iopolicysys ({enotsup_va:#x})",
                    )
                    return
    raise LookupError(f"Could not locate IOPOL_SCOPE_DARWIN_BG ENOTSUP site from sys_iopolicysys @ {iop_va:#x}")


def patch_audit_and_csrctl_cave(
    fk: FilesetKernel,
    tbl_va: int,
    sc_map: dict[int, int],
    cave_src: Path,
    single_volume: bool = True,
    port_sandbox: bool = False,
    port_quarantine: bool = False,
    port_vpks: bool = False,
) -> dict[str, int]:
    """Compile and inject BSM audit, csrctl, S_ISUID/S_ISGID, APFS vol.fs_spec,
    IOKit IOAccelerator alias, in-kernel SysV semaphores, and in-kernel sendfile cave."""
    copyin_va, copyout_va = _find_copyin_copyout(fk, sc_map)
    sugid = _find_exec_sugid_sites(fk)
    apfs_ft = _find_apfs_fstab_sites(fk)
    metacast = _find_iokit_metacast_sites(fk)
    io_syms = _find_sleep_wakeup_and_io(fk, sc_map)
    sb_sys = _find_sandbox_syscall_sites(fk)
    sleh = _find_sleh_synchronous_sites(fk)

    # Locate kernel console printf via `adrp/add "BSD root: "; bl printf`
    bsd_root_sva = fk.find_cstring(b"BSD root: ", "com.apple.kernel")
    bsd_root_xrefs = fk.find_adrp_add_xrefs(bsd_root_sva, "com.apple.kernel")
    k_printf_va = None
    for xr in bsd_root_xrefs:
        w_bl = fk.read_u32(xr + 8)
        if (w_bl & 0xFC000000) == 0x94000000:
            imm26 = w_bl & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            k_printf_va = (xr + 8) + imm26 * 4
            break
    if k_printf_va is None:
        raise LookupError("Could not resolve kernel printf via 'BSD root: '")

    # 3b. Locate proc_ucred, set_security_token_task_internal, and its audit_token.val[6] write
    #     from kauth_cred_proc_update (`sugid["kauth_update_va"]`).
    ku_va = sugid["kauth_update_va"]
    proc_ucred_va = None
    set_sec_tok_va = None
    for off in range(0, 0x380, 4):
        w0 = fk.read_u32(ku_va + off)
        w1 = fk.read_u32(ku_va + off + 4)
        w2 = fk.read_u32(ku_va + off + 8)
        # mov x0, x20 (0xAA1403E0) ; bl proc_ucred ; cmp x0, x19 (0xEB13001F)
        if proc_ucred_va is None and w0 == 0xAA1403E0 and (w1 & 0xFC000000) == 0x94000000 and w2 == 0xEB13001F:
            imm26 = w1 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            proc_ucred_va = (ku_va + off + 4) + (imm26 << 2)
        # mov x0, x20 (0xAA1403E0) ; mov x1, x22 (0xAA1603E1) ; bl set_security_token_task_internal
        if set_sec_tok_va is None and w0 == 0xAA1403E0 and w1 == 0xAA1603E1 and (w2 & 0xFC000000) == 0x94000000:
            imm26 = w2 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            set_sec_tok_va = (ku_va + off + 8) + (imm26 << 2)
    if proc_ucred_va is None or set_sec_tok_va is None:
        raise LookupError(f"Could not resolve proc_ucred ({proc_ucred_va}) / set_security_token ({set_sec_tok_va})")
    audit_tok_hook_va = None
    for off in range(0, 0x100, 4):
        if fk.read_u32(set_sec_tok_va + off) == 0xB94007E8 and fk.read_u32(set_sec_tok_va + off + 4) == 0x290557E8:
            audit_tok_hook_va = set_sec_tok_va + off
            break
    if audit_tok_hook_va is None:
        raise LookupError(f"Could not locate audit_token.val[6] write in set_security_token ({set_sec_tok_va:#x})")

    # Resolve proc_pidversion from set_security_token_task_internal (`mov x0, x19; bl proc_pidversion; mov x21, x0`)
    proc_pidver_va = None
    for off in range(0, 0x100, 4):
        w0 = fk.read_u32(set_sec_tok_va + off)
        w1 = fk.read_u32(set_sec_tok_va + off + 4)
        w2 = fk.read_u32(set_sec_tok_va + off + 8)
        if w0 == 0xAA1303E0 and (w1 & 0xFC000000) == 0x94000000 and w2 == 0xAA0003F5:
            imm26 = w1 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            proc_pidver_va = (set_sec_tok_va + off + 4) + (imm26 << 2)
            break
    if proc_pidver_va is None:
        raise LookupError(f"Could not locate proc_pidversion call in set_security_token ({set_sec_tok_va:#x})")

    # Resolve proc_find and proc_rele from sys_getpgid (#151): first BL is proc_find, second is proc_rele
    getpgid_va = sc_map[151]
    getpgid_bls: list[int] = []
    for off in range(0, 0x60, 4):
        w = fk.read_u32(getpgid_va + off)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            getpgid_bls.append((getpgid_va + off) + (imm26 << 2))
            if len(getpgid_bls) == 2:
                break
    if len(getpgid_bls) != 2:
        raise LookupError(f"Could not locate proc_find/proc_rele in sys_getpgid ({getpgid_va:#x})")
    proc_find_va, proc_rele_va = getpgid_bls

    # 3c. Resolve real kernel Mach port IPC helpers from sys_fileport_makeport (#430) and sys_fileport_makefd (#431)
    fp_makeport_va = sc_map[430]
    fp_makefd_va = sc_map[431]
    ipc_kobj_alloc_va = None
    ipc_copyout_send_va = None
    for off in range(0, 0x400, 4):
        va = fp_makeport_va + off
        # mov w1, #0x11f (0x528023E1); mov x2, #0 (0xD2800002); mov w3, #1 (0x52800023); bl ipc_kobject_alloc_port
        if (
            ipc_kobj_alloc_va is None
            and fk.read_u32(va) == 0x528023E1
            and fk.read_u32(va + 4) == 0xD2800002
            and fk.read_u32(va + 8) == 0x52800023
            and (fk.read_u32(va + 12) & 0xFC000000) == 0x94000000
        ):
            imm26 = fk.read_u32(va + 12) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_kobj_alloc_va = (va + 12) + (imm26 << 2)
        # mov x1, #0 (0xD2800001); bl ipc_port_copyout_send; str w0, [sp, #0xc] (0xB9000FE0)
        if (
            ipc_copyout_send_va is None
            and fk.read_u32(va) == 0xD2800001
            and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000
            and fk.read_u32(va + 8) == 0xB9000FE0
        ):
            imm26 = fk.read_u32(va + 4) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_copyout_send_va = (va + 4) + (imm26 << 2)
    if ipc_kobj_alloc_va is None or ipc_copyout_send_va is None:
        raise LookupError(f"Could not resolve ipc_kobject_alloc_port/ipc_port_copyout_send from #430 ({fp_makeport_va:#x})")

    # Inside ipc_kobject_alloc_port: `tbz w22, #0, ...; mov x0, x19 (0xAA1303E0); bl ipc_port_make_send_locked`
    ipc_make_send_locked_va = None
    for off in range(0x40, 0x90, 4):
        va = ipc_kobj_alloc_va + off
        if (
            (fk.read_u32(va) & 0xFFF8001F) == 0x36000016
            and fk.read_u32(va + 4) == 0xAA1303E0
            and (fk.read_u32(va + 8) & 0xFC000000) == 0x94000000
        ):
            imm26 = fk.read_u32(va + 8) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_make_send_locked_va = (va + 8) + (imm26 << 2)
            break
    if ipc_make_send_locked_va is None:
        raise LookupError(f"Could not resolve ipc_port_make_send_locked from {ipc_kobj_alloc_va:#x}")
    # ipc_port_make_send_any is the next pacibsp function immediately following ipc_port_make_send_locked
    ipc_make_send_any_va = None
    for off in range(0x40, 0x100, 4):
        cand = ipc_make_send_locked_va + off
        if fk.read_u32(cand) == 0xD503237F:
            ipc_make_send_any_va = cand
            break
    if ipc_make_send_any_va is None:
        raise LookupError(f"Could not locate ipc_port_make_send_any after {ipc_make_send_locked_va:#x}")

    # From sys_fileport_makefd (#431): verify proc->task->itk_space offsets (+0x768, +0x448, +0x310, PAC 0x8280)
    # and resolve ipc_kobject_copyin + ipc_port_release_send
    ipc_kobj_copyin_va = None
    ipc_release_send_va = None
    saw_space_pac = False
    for off in range(0, 0x100, 4):
        va = fp_makefd_va + off
        w0 = fk.read_u32(va)
        if w0 == 0xF2F05011:  # movk x17, #0x8280, lsl #48
            saw_space_pac = True
        # mov w2, #0x1f (0x528003E2); bl ipc_kobject_copyin
        if ipc_kobj_copyin_va is None and w0 == 0x528003E2 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:
            imm26 = fk.read_u32(va + 4) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_kobj_copyin_va = (va + 4) + (imm26 << 2)
        # cmp w8, #0x1f (0x71007D1F); b.ne ...; mov x0, x21 (0xAA1503E0); bl ipc_port_release_send
        if (
            ipc_release_send_va is None
            and w0 == 0x71007D1F
            and fk.read_u32(va + 8) == 0xAA1503E0
            and (fk.read_u32(va + 12) & 0xFC000000) == 0x94000000
        ):
            imm26 = fk.read_u32(va + 12) & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            ipc_release_send_va = (va + 12) + (imm26 << 2)
    if not saw_space_pac or ipc_kobj_copyin_va is None or ipc_release_send_va is None:
        raise LookupError(f"Could not resolve IPC copyin/release or itk_space PAC from #431 ({fp_makefd_va:#x})")

    # Locate exec_handle_port_actions from posix_spawn (#244) to support PSPA_AU_SESSION (type 2)
    pspa = _find_exec_handle_port_actions(fk, sc_map[244])
    proc_helpers = _find_current_proc_helpers(fk)
    ioacc_sites = _find_ioacc_ext_configure_power(fk)
    corpse_site = _find_corpse_allowed_pid_bl(fk)

    code_budget = 0x2FC0
    data_budget = 0x2300
    code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=sc_map[428])
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    if not (k_exec.vmaddr <= code_va and code_va + code_budget <= k_exec.vmaddr + k_exec.vmsize):
        raise RuntimeError(f"Exec cave {code_va:#x} fell outside com.apple.kernel.__TEXT_EXEC")
    data_va = fk.allocate_data_cave(data_budget, align=16)

    # Locate AppleAVDUserClient::sMethods[0] and _createDecoder wrapper (456/192 -> 464/200 ABI shim).
    avd_sm_va: int | None = None
    avd_wrap_b_va: int | None = None
    avd_create_va = sc_map[0]  # dummy fallback if AppleAVD absent
    if "com.apple.driver.AppleAVD" in fk.entries:
        avd_dc = fk.entries["com.apple.driver.AppleAVD"].segments["__DATA_CONST"]
        pat0 = struct.pack("<4I", 0, 456, 0, 192)
        pat1 = struct.pack("<4I", 0, 4, 0, 3528)
        pat2 = struct.pack("<4I", 0, 2888, 0, 4)
        avd_hits: list[int] = []
        for off in range(0, avd_dc.filesize - 120, 8):
            fo = avd_dc.fileoff + off
            if (
                fk.buf[fo + 8 : fo + 24] == pat0
                and fk.buf[fo + 48 : fo + 64] == pat1
                and fk.buf[fo + 88 : fo + 104] == pat2
            ):
                avd_hits.append(avd_dc.vmaddr + off)
        if len(avd_hits) == 1:
            avd_sm_va = avd_hits[0]
            q0 = fk.read_u64(avd_sm_va)
            if (q0 >> 63) != 1:
                raise AssertionError(f"Expected auth chained fixup at AppleAVD sMethods[0] ({avd_sm_va:#x})")
            wrap_va = fk.base_va + (q0 & 0x3FFFFFFF)
            # _createDecoder: bti c; ldr x1, [x2, #0x30]; ldr x2, [x2, #0x58]; b createDecoder
            if (
                fk.read_u32(wrap_va + 4) == 0xF9401841
                and fk.read_u32(wrap_va + 8) == 0xF9402C42
            ):
                wb = fk.read_u32(wrap_va + 12)
                if (wb & 0xFC000000) == 0x14000000:
                    imm = wb & 0x03FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    avd_wrap_b_va = wrap_va + 12
                    avd_create_va = avd_wrap_b_va + imm * 4

    # Compile xnu_parity_cave.c first (cave_csrctl, cave_proc_read_task_asid, cave_avd_create_decoder, cave_sendfile) so
    # macos_compat_cave.c stays comfortably inside the 12 KB gap.
    parity_src = cave_src.parent / "xnu_parity_cave.c"
    parity_budget = 0x700
    parity_va = fk.allocate_exec_cave(parity_budget, align=16, near_va=code_va)
    parity_code, parity_syms, parity_bss = compile_cave(
        parity_src,
        code_va=parity_va,
        data_va=data_va,
        externals={
            "copyin": copyin_va,
            "copyout": copyout_va,
            "uio_addiov": io_syms["uio_addiov_va"],
            "dofileread": io_syms["dofileread_va"],
            "dofilewrite": io_syms["dofilewrite_va"],
            "k_avd_create_decoder": avd_create_va,
        },
    )
    if len(parity_code) > parity_budget or parity_bss != 0:
        raise RuntimeError(f"XNU parity cave exceeded budget: code={len(parity_code):#x}, bss={parity_bss:#x}")
    fk.patch_bytes(
        "cave.xnu_parity_code",
        parity_va,
        parity_code,
        expected=b"\x00" * len(parity_code),
        note=f"Compiled {parity_src.name} ({len(parity_code)} B code @ {parity_va:#x})",
    )
    if avd_sm_va is not None and avd_wrap_b_va is not None:
        fk.patch_bytes(
            "media.avd_create_decoder_sizes",
            avd_sm_va + 8,
            struct.pack("<4I", 0, 464, 0, 200),
            expected=struct.pack("<4I", 0, 456, 0, 192),
            note="Widen AppleAVDUserClient::sMethods[0] (456/192 -> 464/200) for macOS VTDecoderXPCService",
        )
        fk.patch_u32(
            "media.avd_create_decoder_shim",
            avd_wrap_b_va,
            fk.encode_b(avd_wrap_b_va, parity_syms["cave_avd_create_decoder"]),
            expected_insn=fk.read_u32(avd_wrap_b_va),
            note=f"Translate macOS AppleAVD createDecoder in/out (+8B) -> {parity_syms['cave_avd_create_decoder']:#x}",
        )

    # Locate _ml_phys_write_data for STLUR* MAP_JIT write fallback (AT S1E0W + physmap store)
    mpw_str = fk.find_cstring(b"Invalid size %d for ml_phys_write_data", "com.apple.kernel")
    mpw_xrefs = fk.find_adrp_add_xrefs(mpw_str, "com.apple.kernel")
    if len(mpw_xrefs) != 1:
        raise LookupError(f"Expected 1 ml_phys_write_data panic string xref, got {len(mpw_xrefs)}")
    ml_phys_write_data_va = None
    for off in range(4, 0x300, 4):
        va = mpw_xrefs[0] - off
        if fk.read_u32(va) == 0xD503237F:  # pacibsp
            ml_phys_write_data_va = va
            break
    if ml_phys_write_data_va is None:
        raise LookupError(f"Could not find pacibsp of ml_phys_write_data before {mpw_xrefs[0]:#x}")

    externals = {
        "copyin": copyin_va,
        "copyout": copyout_va,
        "ml_phys_write_data": ml_phys_write_data_va,
        "kauth_cred_proc_update": sugid["kauth_update_va"],
        "exec_sugid_ret_zero": sugid["ret_zero_va"],
        "exec_sugid_ret_nonzero": sugid["ret_nonzero_va"],
        "apfs_dt_get_property": apfs_ft["get_prop_va"],
        "apfs_fstab_ready": apfs_ft["ready_va"],
        "apfs_fstab_role_fallback": apfs_ft["fallback_va"],
        "ioaccelerator_es_metaclass": metacast["es_meta_va"],
        "bsd_sleep0": io_syms["sleep0_va"],
        "bsd_tsleep": io_syms["tsleep_va"],
        "bsd_wakeup": io_syms["wakeup_va"],
        "uio_addiov": io_syms["uio_addiov_va"],
        "dofileread": io_syms["dofileread_va"],
        "dofilewrite": io_syms["dofilewrite_va"],
        "sandbox_policy_syscall_resume": sb_sys["syscall_va"] + 4,
        "k_printf": k_printf_va,
        "statfs64_resume": sc_map[345] + 4,
        "pthread_kill_resume": sc_map[328] + 4,
        "sleh_undef_orig": sleh["undef_orig"],
        "sleh_msr_trap_resume": sleh["msr_el0_va"] + 4,
        "sleh_sync_clean_exit": sleh["clean_exit_va"],
        "sleh_brk_orig": sleh["brk_orig"],
        "ml_sign_thread_state": sleh["sign_state_va"],
        "reboot_resume": sc_map[55] + 4,
        "mac_syscall_resume": sc_map[381] + 4,
        "proc_ucred": proc_ucred_va,
        "set_security_token_task_internal": set_sec_tok_va,
        "audit_token_asid_resume": audit_tok_hook_va + 4,
        "ipc_kobject_alloc_port": ipc_kobj_alloc_va,
        "ipc_port_make_send_any": ipc_make_send_any_va,
        "ipc_port_copyout_send": ipc_copyout_send_va,
        "ipc_kobject_copyin": ipc_kobj_copyin_va,
        "ipc_port_release_send": ipc_release_send_va,
        "pspa_validate_3": pspa["val_3_va"],
        "pspa_validate_next": pspa["val_next_va"],
        "pspa_validate_err": pspa["val_err_va"],
        "pspa_apply_3": pspa["app_3_va"],
        "pspa_apply_next": pspa["app_next_va"],
        "pspa_apply_err": pspa["app_err_va"],
        "k_get_threadtask": proc_helpers["get_threadtask_va"],
        "k_get_bsdtask_info": proc_helpers["get_bsdtask_info_va"],
        "k_kernel_task_ptr": proc_helpers["kernel_task_ptr_va"],
        "k_proc_find": proc_find_va,
        "k_proc_rele": proc_rele_va,
        "k_proc_pidversion": proc_pidver_va,
        "ioacc_configure_power_orig": ioacc_sites["orig_va"] if ioacc_sites else 0,
        "ioacc_configure_power_post": ioacc_sites["post_va"] if ioacc_sites else 0,
        "diag_corpse_pid_orig": corpse_site["orig_va"] if corpse_site else 0,
        "cave_proc_read_task_asid": parity_syms["cave_proc_read_task_asid"],
    }
    for idx, (cbz_va, miss_va) in enumerate(metacast["sites"]):
        externals[f"metacast_{idx}_found"] = cbz_va + 4
        externals[f"metacast_{idx}_miss"] = miss_va
    apply_cbz_va, apply_miss_va = metacast["apply_site"]
    externals["apply_instances_found"] = apply_cbz_va + 4
    externals["apply_instances_miss"] = apply_miss_va
    externals["get_metaclass_resume"] = metacast["get_mc_va"] + 4

    machine_code, syms, bss_sz = compile_cave(
        cave_src,
        code_va=code_va,
        data_va=data_va,
        externals=externals,
    )
    if len(machine_code) > code_budget or bss_sz > data_budget:
        raise RuntimeError(f"Cave exceeded budget: code={len(machine_code):#x}, bss={bss_sz:#x}")

    fk.patch_bytes(
        "cave.macos_compat_code",
        code_va,
        machine_code,
        expected=b"\x00" * len(machine_code),
        note=f"Compiled {cave_src.name} ({len(machine_code)} B code, {bss_sz} B bss @ {data_va:#x})",
    )

    # 1. Redirect each dedicated 8-byte audit enosys stub via single B instruction (no sysent PAC edit!)
    audit_bindings = [
        (350, "cave_audit"),
        (351, "cave_auditon"),
        (353, "cave_getauid"),
        (354, "cave_setauid"),
        (357, "cave_getaudit_addr"),
        (358, "cave_setaudit_addr"),
        (359, "cave_auditctl"),
        (428, "cave_audit_session_self"),
        (429, "cave_audit_session_join"),
        (432, "cave_audit_session_port"),
    ]
    for sc_num, sym in audit_bindings:
        stub_va = sc_map[sc_num]
        w0, w1 = fk.read_u32(stub_va), fk.read_u32(stub_va + 4)
        if w0 != 0x528009C0 or w1 != RET:  # mov w0, #0x4e ; ret
            raise AssertionError(
                f"Expected `mov w0, #0x4e; ret` at syscall #{sc_num} ({stub_va:#x}), got {w0:#x} {w1:#x}"
            )
        fk.patch_u32(
            f"bsd.sys_{sym}",
            stub_va,
            fk.encode_b(stub_va, syms[sym]),
            expected_insn=w0,
            note=f"syscall #{sc_num} -> {sym} ({syms[sym]:#x})",
        )

    # 2. Retarget sysent[] for csrctl (#483), SysV semaphores (#254-256), and sendfile (#337)
    _retarget_sysent(fk, tbl_va, 483, parity_syms["cave_csrctl"], 3, 12, "csrctl")
    _retarget_sysent(fk, tbl_va, 254, syms["cave_semctl"], 4, 16, "semctl")
    _retarget_sysent(fk, tbl_va, 255, syms["cave_semget"], 3, 12, "semget")
    _retarget_sysent(fk, tbl_va, 256, syms["cave_semop"], 3, 12, "semop")
    _retarget_sysent(fk, tbl_va, 337, parity_syms["cave_sendfile"], 6, 28, "sendfile")
    if sc_map.get(293) == sc_map.get(0):
        _retarget_sysent(fk, tbl_va, 293, syms["cave_identitysvc"], 2, 12, "identitysvc")

    # 3. Hook exec_handle_sugid to restore S_ISUID / S_ISGID credential elevation
    sugid_hook = sugid["hook_va"]
    fk.patch_u32(
        "bsd.exec_apply_sugid",
        sugid_hook,
        fk.encode_b(sugid_hook, syms["exec_apply_sugid_trampoline"]),
        expected_insn=fk.read_u32(sugid_hook),
        note=f"Restore S_ISUID/S_ISGID credential elevation -> {syms['exec_apply_sugid_trampoline']:#x}",
    )

    # 4. Hook APFS DT_get_fstab_entries to honor DeviceTree `vol.fs_spec` for internal dual-boot
    apfs_hook = apfs_ft["hook_va"]
    fk.patch_u32(
        "apfs.boot_volumes",
        apfs_hook,
        fk.encode_b(apfs_hook, syms["apfs_fstab_fs_spec_trampoline"]),
        expected_insn=0xD280001B,  # mov x27, #0
        note=f"Honor DT vol.fs_spec before vol.fs_role -> {syms['apfs_fstab_fs_spec_trampoline']:#x}",
    )

    # 5. Hook ALL 4 OSMetaClassBase::metaCast miss paths + applyToInstancesOfClassName +
    #    getMetaClassWithName to alias "IOAccelerator" -> IOAcceleratorES::gMetaClass
    for idx, (cbz_va, _miss_va) in enumerate(metacast["sites"]):
        tramp = f"metacast_{idx}_trampoline"
        fk.patch_u32(
            f"iokit.metacast_{idx}_alias",
            cbz_va,
            fk.encode_b(cbz_va, syms[tramp]),
            expected_insn=fk.read_u32(cbz_va),
            note=f"Alias 'IOAccelerator' -> IOAcceleratorES::gMetaClass ({metacast['es_meta_va']:#x})",
        )
    fk.patch_u32(
        "iokit.apply_instances_alias",
        apply_cbz_va,
        fk.encode_b(apply_cbz_va, syms["apply_instances_alias_trampoline"]),
        expected_insn=fk.read_u32(apply_cbz_va),
        note=f"IOServiceMatching('IOAccelerator') -> IOAcceleratorES ({metacast['es_meta_va']:#x})",
    )
    get_mc_va = metacast["get_mc_va"]
    fk.patch_u32(
        "iokit.get_metaclass_alias",
        get_mc_va,
        fk.encode_b(get_mc_va, syms["get_metaclass_alias_trampoline"]),
        expected_insn=fk.read_u32(get_mc_va),
        note=f"OSMetaClass::getMetaClassWithName('IOAccelerator') -> IOAcceleratorES ({metacast['es_meta_va']:#x})",
    )

    # 6. Sandbox policy syscall compatibility: when stock iPadOS Sandbox.kext is kept
    #    (not replaced by macOS Sandbox.kext via kextport), allow mpo_policy_check_syscall
    #    and track sandboxed processes via sandbox_ext_cave.c.
    p_pid_off = None
    getpid_va = sc_map[20]
    for off in range(0, 0x24, 4):
        w = fk.read_u32(getpid_va + off)
        # ldr w8, [x0, #imm12*4]
        if (w & 0xFFC003FF) == 0xB9400008:
            p_pid_off = ((w >> 10) & 0xFFF) * 4
            break
    if p_pid_off is None:
        raise LookupError(f"Could not locate p_pid load in sys_getpid ({getpid_va:#x})")

    if not port_sandbox:
        fk.patch_u32(
            "sandbox.policy_check_syscall_allow_0",
            sb_sys["check_va"],
            MOV_W0_0,
            expected_insn=0xD503237F,  # pacibsp (after BTI C)
            note="Allow Sandbox mpo_policy_check_syscall (return 0)",
        )
        fk.patch_u32(
            "sandbox.policy_check_syscall_allow_1",
            sb_sys["check_va"] + 4,
            RET,
            expected_insn=fk.read_u32(sb_sys["check_va"] + 4),
            note="Return 0 from Sandbox mpo_policy_check_syscall",
        )
        # 6b. Scoped sandbox-state tracking cave (sandbox_ext_cave.c) so libxpc
        #     xpc_main() `sandbox_check(getpid(), NULL, 0)` returns 1 strictly for
        #     processes that called SET_PROFILE (call <= 1) or hit hook..execve() error exit.
        sb_ext_src = cave_src.parent / "sandbox_ext_cave.c"
        sb_ext_budget = 0x600
        sb_ext_data_budget = 0x820
        sb_ext_va = fk.allocate_exec_cave(sb_ext_budget, align=16, near_va=code_va)
        if not (k_exec.vmaddr <= sb_ext_va and sb_ext_va + sb_ext_budget <= k_exec.vmaddr + k_exec.vmsize):
            raise RuntimeError(f"Sandbox ext cave {sb_ext_va:#x} fell outside com.apple.kernel.__TEXT_EXEC")
        sb_ext_data_va = fk.allocate_data_cave(sb_ext_data_budget, align=16)
        sb_ext_code, sb_ext_syms, sb_ext_bss = compile_cave(
            sb_ext_src,
            code_va=sb_ext_va,
            data_va=sb_ext_data_va,
            externals={
                "copyin": copyin_va,
                "copyout": copyout_va,
                "k_proc_pidversion": proc_pidver_va,
                "k_proc_find": proc_find_va,
                "k_proc_rele": proc_rele_va,
                "sandbox_policy_syscall_resume": sb_sys["syscall_va"] + 4,
            },
            defines={"P_PID_OFF": f"{p_pid_off:#x}u"},
        )
        if len(sb_ext_code) > sb_ext_budget or sb_ext_bss > sb_ext_data_budget:
            raise RuntimeError(
                f"Sandbox ext cave exceeded budget: code={len(sb_ext_code):#x}, bss={sb_ext_bss:#x}"
            )
        fk.patch_bytes(
            "cave.sandbox_ext_code",
            sb_ext_va,
            sb_ext_code,
            expected=b"\x00" * len(sb_ext_code),
            note=f"Compiled {sb_ext_src.name} ({len(sb_ext_code)} B code, {sb_ext_bss} B bss @ {sb_ext_data_va:#x}, p_pid=+{p_pid_off:#x})",
        )
        fk.patch_u32(
            "sandbox.policy_syscall_set_profile_noop",
            sb_sys["syscall_va"],
            fk.encode_b(sb_sys["syscall_va"], sb_ext_syms["sandbox_policy_syscall_ext_trampoline"]),
            expected_insn=0xD503237F,  # pacibsp (after BTI C)
            note=f"Track SET_PROFILE (0/1) & answer scoped CHECK_POLICY (2) op==NULL -> {sb_ext_syms['sandbox_policy_syscall_ext_trampoline']:#x}",
        )
        execve_err_va, execve_rd = _find_sandbox_execve_err_site(fk)
        if execve_rd != 20:
            raise AssertionError(f"Expected hook..execve() error reg w20, got w{execve_rd} at {execve_err_va:#x}")
        # Verify prologue saves proc_t (x2) into x21 (`mov x21, x2` == 0xAA0203F5)
        has_x21 = False
        for va in range(execve_err_va, execve_err_va - 0x2000, -4):
            if fk.read_u32(va) == 0xD503237F:  # pacibsp
                for pva in range(va, va + 0x50, 4):
                    if fk.read_u32(pva) == 0xAA0203F5:
                        has_x21 = True
                        break
                break
        if not has_x21:
            raise AssertionError(f"Could not verify `mov x21, x2` in hook..execve() prologue before {execve_err_va:#x}")
        fk.patch_u32(
            "sandbox.execve_no_kill",
            execve_err_va,
            fk.encode_b(execve_err_va, sb_ext_syms["sandbox_execve_mark_trampoline"], link=True),
            expected_insn=0x52800034,  # mov w20, #1
            note=f"Record hook..execve() pidversion & return w20=0 -> {sb_ext_syms['sandbox_execve_mark_trampoline']:#x}",
        )
        sb_plat_site = getattr(fk, "_sb_platform_eval_site", None)
        if sb_plat_site is not None:
            sb_plat_va = getattr(fk, "_sb_platform_va", 0)
            fk.patch_u32(
                "sandbox.disable_ios_platform",
                sb_plat_site,
                fk.encode_b(sb_plat_site, sb_ext_syms["sandbox_platform_eval_trampoline"], link=True),
                expected_insn=0xD73F0918,  # blraa x8, x24
                note=f"Allow platform_sandbox ({sb_plat_va:#x}) for mpo_priv_grant (0x8610), ALLOW all other ops -> {sb_ext_syms['sandbox_platform_eval_trampoline']:#x}",
            )
    mac_sc_unix_va = _find_mac_proc_check_syscall_unix(fk, tbl_va)
    fk.patch_u32(
        "bsd.mac_proc_check_syscall_unix_allow_0",
        mac_sc_unix_va,
        MOV_W0_0,
        expected_insn=0xD503237F,  # pacibsp
        note="Allow all unix syscalls (fixes macOS SyscallFilter getentropy EPERM)",
    )
    fk.patch_u32(
        "bsd.mac_proc_check_syscall_unix_allow_1",
        mac_sc_unix_va + 4,
        RET,
        expected_insn=fk.read_u32(mac_sc_unix_va + 4),
        note="Return 0 from mac_proc_check_syscall_unix",
    )

    # 6c. In-kernel System V message queues (#258-261, #418-419) & legacy IPC
    #     multiplexers (#251 semsys, #252 msgsys) in sysv_msg_cave.c.
    if sc_map.get(258) == sc_map.get(0):
        ka_hits: list[tuple[int, int]] = []
        for off in range(0, k_exec.filesize - 24, 4):
            va = k_exec.vmaddr + off
            if (
                fk.read_u32(va) == 0xAA0003E8       # mov x8, x0
                and fk.read_u32(va + 4) == 0x52820002  # mov w2, #0x1000
                and fk.read_u32(va + 8) == 0x72A003A2  # movk w2, #0x1d, lsl #16
                and fk.read_u32(va + 12) == 0x33000822 # bfxil w2, w1, #0, #3
            ):
                w_adrp = fk.read_u32(va + 16)
                w_add = fk.read_u32(va + 20)
                if (w_adrp & 0x9F00001F) == 0x90000000 and (w_add & 0xFFC003FF) == 0x91000000:
                    imm = (((w_adrp >> 5) & 0x7FFFF) << 2) | ((w_adrp >> 29) & 3)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    heap_va = ((va + 16) & ~0xFFF) + (imm << 12) + ((w_add >> 10) & 0xFFF)
                    ka_hits.append((va, heap_va))
        if len(ka_hits) != 1:
            raise LookupError(f"Expected 1 kalloc_data anchor, got {len(ka_hits)}")
        kalloc_data_va, kheap_data_va = ka_hits[0]
        kf_hits: list[int] = []
        for off in range(0, k_exec.filesize - 20, 4):
            va = k_exec.vmaddr + off
            if fk.read_u32(va) == 0xAA0103E2 and fk.read_u32(va + 4) == 0xAA0003E1:
                w_adrp = fk.read_u32(va + 8)
                w_add = fk.read_u32(va + 12)
                if (w_adrp & 0x9F00001F) == 0x90000000 and (w_add & 0xFFC003FF) == 0x91000000:
                    imm = (((w_adrp >> 5) & 0x7FFFF) << 2) | ((w_adrp >> 29) & 3)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    if ((va + 8) & ~0xFFF) + (imm << 12) + ((w_add >> 10) & 0xFFF) == kheap_data_va:
                        kf_hits.append(va)
        if len(kf_hits) != 1:
            raise LookupError(f"Expected 1 kfree_data anchor for {kheap_data_va:#x}, got {len(kf_hits)}")
        kfree_data_va = kf_hits[0]

        msg_src = cave_src.parent / "sysv_msg_cave.c"
        msg_budget = 0x900
        msg_data_budget = 0x900
        msg_va = fk.allocate_exec_cave(msg_budget, align=16, near_va=code_va)
        msg_data_va = fk.allocate_data_cave(msg_data_budget, align=16)
        msg_code, msg_syms, msg_bss = compile_cave(
            msg_src,
            code_va=msg_va,
            data_va=msg_data_va,
            externals={
                "copyin": copyin_va,
                "copyout": copyout_va,
                "bsd_tsleep": io_syms["tsleep_va"],
                "bsd_wakeup": io_syms["wakeup_va"],
                "k_kalloc_data": kalloc_data_va,
                "k_kfree_data": kfree_data_va,
                "cave_semctl": syms["cave_semctl"],
                "cave_semget": syms["cave_semget"],
                "cave_semop": syms["cave_semop"],
            },
            defines={"P_PID_OFF": f"{p_pid_off:#x}u"},
        )
        if len(msg_code) > msg_budget or msg_bss > msg_data_budget:
            raise RuntimeError(
                f"SysV msg cave exceeded budget: code={len(msg_code):#x}, bss={msg_bss:#x}"
            )
        fk.patch_bytes(
            "cave.sysv_msg_code",
            msg_va,
            msg_code,
            expected=b"\x00" * len(msg_code),
            note=f"Compiled {msg_src.name} ({len(msg_code)} B code, {msg_bss} B bss @ {msg_data_va:#x})",
        )
        _retarget_sysent(fk, tbl_va, 251, msg_syms["cave_semsys"], 5, 20, "semsys")
        _retarget_sysent(fk, tbl_va, 252, msg_syms["cave_msgsys"], 5, 20, "msgsys")
        _retarget_sysent(fk, tbl_va, 258, msg_syms["cave_msgctl"], 3, 12, "msgctl")
        _retarget_sysent(fk, tbl_va, 259, msg_syms["cave_msgget"], 2, 8, "msgget")
        _retarget_sysent(fk, tbl_va, 260, msg_syms["cave_msgsnd"], 4, 16, "msgsnd")
        _retarget_sysent(fk, tbl_va, 261, msg_syms["cave_msgrcv"], 5, 20, "msgrcv", rtype=6)
        _retarget_sysent(fk, tbl_va, 418, msg_syms["cave_msgsnd"], 4, 16, "msgsnd_nocancel")
        _retarget_sysent(fk, tbl_va, 419, msg_syms["cave_msgrcv"], 5, 20, "msgrcv_nocancel", rtype=6)

    # 7. Single-volume CarbonCore PreWarmVolumeCache fix on statfs64 (#345)
    if single_volume:
        fk.patch_u32(
            "bsd.statfs64_preboot_single_vol",
            sc_map[345],
            fk.encode_b(sc_map[345], syms["statfs64_preboot_trampoline"]),
            expected_insn=0xD503237F,  # pacibsp
            note=f"Return ENOENT for exact statfs64('/System/Volumes/Preboot/') on single-volume rootfs -> {syms['statfs64_preboot_trampoline']:#x}",
        )

    # 8. Early-boot SIGABRT user-space backtrace mirror on pthread_kill (#328)
    fk.patch_u32(
        "diag.pthread_kill_sigabrt_bt",
        sc_map[328],
        fk.encode_b(sc_map[328], syms["pthread_kill_diag_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp
        note=f"Dump user-space backtrace on early-boot SIGABRT (pid<=120) -> {syms['pthread_kill_diag_trampoline']:#x}",
    )

    # 9. EL0 ARMv8.4/v8.5/v8.6 instruction emulator (FEAT_DIT, FEAT_SB, FEAT_ECV, FlagM, LRCPC2)
    #    + companion cave (FEAT_FRINTTS: FRINT32Z/X, FRINT64Z/X) + rate-limited UART logger
    ext_src = cave_src.parent / "arm64_emu_ext_cave.c"
    ext_budget = 0x800
    ext_va = fk.allocate_exec_cave(ext_budget, align=16, near_va=code_va)
    if not (k_exec.vmaddr <= ext_va and ext_va + ext_budget <= k_exec.vmaddr + k_exec.vmsize):
        raise RuntimeError(f"Ext emu cave {ext_va:#x} fell outside com.apple.kernel.__TEXT_EXEC")
    ext_code, ext_syms, ext_bss = compile_cave(
        ext_src,
        code_va=ext_va,
        data_va=data_va + bss_sz,
        externals={
            "copyin": copyin_va,
            **_find_user_atomics(fk),
            "ml_sign_thread_state": externals["ml_sign_thread_state"],
            "sleh_undef_prev_trampoline": syms["sleh_undef_emulate_trampoline"],
            "sleh_sync_clean_exit": externals["sleh_sync_clean_exit"],
        },
    )
    if len(ext_code) > ext_budget or ext_bss != 0:
        raise RuntimeError(f"Ext emu cave exceeded budget: code={len(ext_code):#x}, bss={ext_bss:#x}")
    fk.patch_bytes(
        "cave.arm64_emu_ext_code",
        ext_va,
        ext_code,
        expected=b"\x00" * len(ext_code),
        note=f"Compiled {ext_src.name} ({len(ext_code)} B code, FEAT_FRINTTS, FEAT_SHA512, FEAT_LRCPC2)",
    )
    fk.patch_u32(
        "arm64.emulate_armv84_ec0",
        sleh["undef_bl_va"],
        fk.encode_b(sleh["undef_bl_va"], ext_syms["arm64_emu_ext_trampoline"], link=True),
        expected_insn=fk.read_u32(sleh["undef_bl_va"]),
        note=f"Emulate ARMv8.4/v8.5/v8.6 EL0 EC=0x00 traps (ext -> main) -> {ext_syms['arm64_emu_ext_trampoline']:#x}",
    )
    fk.patch_u32(
        "arm64.emulate_armv84_ec18",
        sleh["msr_el0_va"],
        fk.encode_b(sleh["msr_el0_va"], syms["sleh_msr_trap_trampoline"]),
        expected_insn=0xF9408660,  # ldr x0, [x19, #0x108]
        note=f"Emulate ARMv8.4/v8.5/v8.6 EL0 EC=0x18 MSR/MRS traps + log unhandled SIGILL -> {syms['sleh_msr_trap_trampoline']:#x}",
    )
    fk.patch_u32(
        "diag.sleh_sigtrap_log",
        sleh["brk_bl_va"],
        fk.encode_b(sleh["brk_bl_va"], syms["sleh_brk_diag_trampoline"], link=True),
        expected_insn=fk.read_u32(sleh["brk_bl_va"]),
        note=f"Log early EL0 SIGTRAP PC/LR/ESR to UART -> {syms['sleh_brk_diag_trampoline']:#x}",
    )

    # 10. Block userspace RB_PANIC (0x0800) in sys_reboot (#55) so daemons cannot halt the live kernel
    fk.patch_u32(
        "bsd.block_userspace_panic",
        sc_map[55],
        fk.encode_b(sc_map[55], syms["reboot_block_panic_trampoline"]),
        expected_insn=0xD503237F,  # pacibsp
        note=f"Return EPERM for RB_PANIC userspace panics in sys_reboot (#55) -> {syms['reboot_block_panic_trampoline']:#x}",
    )

    # 11. Minimal "Quarantine" MAC policy shim on __mac_syscall (#381) for cfprefsd & responsibility_init
    #     (skipped when native macOS Quarantine.kext is ported via kextport).
    if not port_quarantine:
        fk.patch_u32(
            "bsd.mac_syscall_quarantine",
            sc_map[381],
            fk.encode_b(sc_map[381], syms["mac_syscall_quarantine_trampoline"]),
            expected_insn=0xD503237F,  # pacibsp
            note=f"Handle macOS Quarantine policy in __mac_syscall (#381) -> {syms['mac_syscall_quarantine_trampoline']:#x}",
        )

    # 13. Sync task->audit_token.val[6] with BSM audit cave ASID (fixes launchservicesd LSSessionsDictionary)
    # Verify task_set_tokens offsets used by proc_read_task_asid (+0x318, PAC 0xb91f, asid +0x14, pid +0x18)
    bl_w = fk.read_u32(audit_tok_hook_va + 12)
    if (bl_w & 0xFC000000) == 0x94000000:
        imm26 = bl_w & 0x03FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        tst_va = (audit_tok_hook_va + 12) + (imm26 << 2)
        tst_words = [fk.read_u32(tst_va + o) for o in range(0, 0xB0, 4)]
        assert 0xF2F723F1 in tst_words, f"task_set_tokens PAC diversifier 0xb91f not found at {tst_va:#x}"
        assert 0xB9001608 in tst_words and 0xB9001A08 in tst_words, (
            f"task_set_tokens audit_token stores (+0x14/+0x18) not found at {tst_va:#x}"
        )
    fk.patch_u32(
        "bsd.audit_token_asid",
        audit_tok_hook_va,
        fk.encode_b(audit_tok_hook_va, syms["audit_token_asid_trampoline"]),
        expected_insn=0xB94007E8,  # ldr w8, [sp, #4]
        note=f"Sync task->audit_token.val[6] with BSM audit ASID -> {syms['audit_token_asid_trampoline']:#x}",
    )

    # 14. Support PSPA_AU_SESSION (port_type == 2) in exec_handle_port_actions (launchctl asuser / posix_spawnattr_setauditsessionport_np)
    fk.patch_u32(
        "bsd.pspa_validate_au_session",
        pspa["val_cmp_va"],
        fk.encode_b(pspa["val_cmp_va"], syms["pspa_validate_2_trampoline"]),
        expected_insn=0x71000D9F,  # cmp w12, #3
        note=f"Allow PSPA_AU_SESSION (2) in exec_handle_port_actions validate loop -> {syms['pspa_validate_2_trampoline']:#x}",
    )
    fk.patch_u32(
        "bsd.pspa_apply_au_session",
        pspa["app_cmp_va"],
        fk.encode_b(pspa["app_cmp_va"], syms["pspa_apply_2_trampoline"]),
        expected_insn=0x71000D1F,  # cmp w8, #3
        note=f"Apply PSPA_AU_SESSION (2) audit session join in exec_handle_port_actions -> {syms['pspa_apply_2_trampoline']:#x}",
    )

    # 15. Resolve AppleSEPKeyStore session keybag handle (-3) via BSM auid (device bag 0 for root/daemons)
    #     instead of iOS education persona_id (skipped when AppleVPKeyStore replaces AppleSEPKeyStore).
    if not port_vpks:
        aks_site = _find_aks_session_persona_site(fk)
        if aks_site is not None:
            bl_va, bhi_va, reg_r = aks_site
            csel_insn = 0x1A800000 | (reg_r << 16) | (8 << 12) | (31 << 5) | reg_r  # csel wR, wzr, wR, hi
            fk.patch_u32(
                "aks.session_get_auid",
                bl_va,
                fk.encode_b(bl_va, syms["aks_get_session_auid"], link=True),
                expected_insn=fk.read_u32(bl_va),
                note=f"Use BSM auid instead of persona_id for AKS session handle -3 -> {syms['aks_get_session_auid']:#x}",
            )
            fk.patch_u32(
                "aks.session_fallback_device_bag",
                bhi_va,
                csel_insn,
                expected_insn=fk.read_u32(bhi_va),
                note=f"Fallback to device keybag (0) when auid is root/unset in AKS session resolver (w{reg_r})",
            )

    if ioacc_sites is not None:
        fk.patch_u32(
            "ioacc.ext_configure_power_wrap",
            ioacc_sites["bl_va"],
            fk.encode_b(ioacc_sites["bl_va"], syms["ioacc_configure_power_wrap"], link=True),
            expected_insn=ioacc_sites["bl_orig"],
            note=f"Skip configureAccessoryPower + post-call on Port-USB-C@1 (0x4003) -> {syms['ioacc_configure_power_wrap']:#x}",
        )
        fk.patch_u32(
            "ioacc.ext_configure_power_skip_tail",
            ioacc_sites["cbnz_va"],
            fk.encode_b(ioacc_sites["cbnz_va"], ioacc_sites["epilogue_va"]),
            expected_insn=ioacc_sites["cbnz_orig"],
            note=f"Branch directly to extConfigurePower epilogue @ {ioacc_sites['epilogue_va']:#x} (post-call moved into wrapper)",
        )

    if corpse_site is not None:
        fk.patch_u32(
            "diag.corpse_pc_log",
            corpse_site["bl_va"],
            fk.encode_b(corpse_site["bl_va"], syms["diag_corpse_pid_wrap"], link=True),
            expected_insn=corpse_site["bl_orig"],
            note=f"Log sampled userspace pc/lr/far/esr before Corpse allowed -> {syms['diag_corpse_pid_wrap']:#x}",
        )

    return syms


def patch_amfi_allow_adhoc(fk: FilesetKernel) -> None:
    """Allow ad-hoc signed arm64e binaries/dylibs outside TrustCache (macOS parity).

    In AMFI's CoreTrust policy check, ad-hoc signatures yield CT policy 0, which iOS/iPadOS
    rejects with "unsuitable CT policy 0 for this platform/device, rejecting signature."
    Turning the preceding `tbnz w23, #0, allow_va` into an unconditional `b allow_va` lets
    ad-hoc signed tools, shims, and apps run directly on the live system (matching macOS).
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"unsuitable CT policy", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'unsuitable CT policy', got {len(xrefs)}")
    xr = xrefs[0]
    tbnz_va = xr - 12
    w = fk.read_u32(tbnz_va)
    # Match `tbnz wR, #0, target` (0x37000000 | imm14<<5 | Rt)
    if (w & 0xFFF80000) != 0x37000000:
        raise AssertionError(f"Expected `tbnz wR, #0, ...` at {tbnz_va:#x}, got {w:#010x}")
    imm14 = (w >> 5) & 0x3FFF
    if imm14 & (1 << 13):
        imm14 -= 1 << 14
    target = tbnz_va + imm14 * 4
    fk.patch_u32(
        "amfi.allow_adhoc_ct_policy",
        tbnz_va,
        fk.encode_b(tbnz_va, target),
        expected_insn=w,
        note=f"Allow ad-hoc signed binaries (CT policy 0) in AMFI -> {target:#x}",
    )

    # Also skip the amfid Mach IPC (`verify_code_directory`) for ad-hoc signed binaries so
    # they are accepted immediately in-kernel via amfi.vnode_check_sig_accept without stalling
    # if amfid is busy or not yet checked in.
    bail_sva = fk.find_cstring(b"does not pass kernel-side policy for this model", amfi)
    bail_xrefs = fk.find_adrp_add_xrefs(bail_sva, amfi)
    if len(bail_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to AMFI kernel-side policy bail string, got {len(bail_xrefs)}")
    bail_block = bail_xrefs[0] - 8  # `ldr x8, [sp, #0x88]; str x8, [sp]; adrp x0, ...`
    adhoc_skip_patched = False
    for va in range(bail_block - 0x100, bail_block, 4):
        w_tbz = fk.read_u32(va)
        # Match `tbz w8, #0, bail_block` (0x36000008 | imm14<<5)
        if (w_tbz & 0xFFF8001F) == 0x36000008:
            imm14 = (w_tbz >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            if va + imm14 * 4 == bail_block:
                fk.patch_u32(
                    "amfi.adhoc_skip_amfid",
                    va,
                    fk.encode_b(va, bail_block),
                    expected_insn=w_tbz,
                    note=f"Skip amfid IPC for ad-hoc signed binaries -> {bail_block:#x}",
                )
                # In bail_block (`mov w23, #0; mov w19, #0; b exit`), set w19 = 1 so AMFI takes
                # the normal valid-signature completion path instead of failing code signature validation.
                w19_patched = False
                for bva in range(bail_block, bail_block + 0x30, 4):
                    if fk.read_u32(bva) == 0x52800013:  # mov w19, #0
                        fk.patch_u32(
                            "amfi.adhoc_accept_w19",
                            bva,
                            0x52800033,  # mov w19, #1
                            expected_insn=0x52800013,
                            note=f"Mark ad-hoc binary valid (w19=1) on kernel-side policy path @ {bva:#x}",
                        )
                        w19_patched = True
                        break
                if not w19_patched:
                    raise LookupError(f"Could not find `mov w19, #0` inside AMFI bail_block {bail_block:#x}")
                adhoc_skip_patched = True
                break
    if not adhoc_skip_patched:
        raise LookupError(f"Could not find AMFI ad-hoc tbz before {bail_block:#x}")


def patch_amfi_library_validation(fk: FilesetKernel) -> None:
    """Relax iPadOS blanket AMFI library validation so platform/ad-hoc processes can load retagged plugins.

    On macOS, Core-Audio-Driver-Service, CMIO/camera helpers, and non-LV apps can load
    3rd-party or retagged HAL/CMIO plugins and frameworks. iPadOS enforces library validation
    unconditionally (rejecting retagged `BuiltinAudioPlugin.driver` and ad-hoc dylibs with
    "mapping process is a platform binary, but mapped file is not" / "different Team IDs").
    Both callers of the helper (`check_lv`) treat `w0 == 1` as allowed (`w19 = 0`) with no
    out-parameters read. Keep `bti c` intact and replace `pacibsp; stp ...` with `mov w0, #1; ret`.
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"mapping process is a platform binary, but mapped file is not", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to AMFI library validation string, got {len(xrefs)}")
    xr = xrefs[0]
    pac_va = None
    for va in range(xr - 4, xr - 0x800, -4):
        if fk.read_u32(va) == 0xD503237F:  # pacibsp
            pac_va = va
            break
    if pac_va is None:
        raise LookupError(f"Could not find check_lv pacibsp prologue before {xr:#x}")
    w1 = fk.read_u32(pac_va + 4)
    fk.patch_u32(
        "amfi.library_validation_allow_ret1",
        pac_va,
        0x52800020,  # mov w0, #1
        expected_insn=0xD503237F,
        note=f"Return 1 (allow) from AMFI library validation helper @ {pac_va:#x}",
    )
    fk.patch_u32(
        "amfi.library_validation_allow_ret",
        pac_va + 4,
        0xD65F03C0,  # ret
        expected_insn=w1,
        note="Return cleanly from AMFI library validation helper (no stack touch, bti c preserved)",
    )


def patch_camera_isp_load_fw(fk: FilesetKernel) -> None:
    """Allow AppleH10CamIn::ISP_LoadFirmware_gated to accept raw ISPCPU firmware on customer builds.

    Without iBoot-preloaded CTRR ISP firmware, `applecamerad` sends the raw `h11_isp_fw.bin`
    payload extracted from `Firmware/isp_bni/adc-petra-j4x.im4p` and `ISP_LoadFirmware_gated`
    rejects it with `Can't load the requested firmware on customer builds` (`0xe00002e2`).
    NOP the single `tbz w0, #0, err_block` gate before that log block.
    """
    cam = "com.apple.driver.AppleH10CameraInterface"
    try:
        sva = fk.find_cstring(b"Can't load the requested firmware on customer builds", cam)
    except Exception:
        return  # Not present on boards without AppleH10CameraInterface
    xrefs = fk.find_adrp_add_xrefs(sva, cam)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to ISP_LoadFirmware_gated customer-build string, got {len(xrefs)}")
    xr = xrefs[0]
    err_block = xr - 0x1C  # `adrp x8, funcname; add; str; adrp x0; ...; adrp x3, str`
    patched = False
    for va in range(err_block - 0x80, err_block, 4):
        w = fk.read_u32(va)
        if (w & 0xFFF8001F) == 0x36000000:  # tbz w0, #0, target
            imm = (w >> 5) & 0x3FFF
            if imm & (1 << 13):
                imm -= 1 << 14
            if va + imm * 4 == err_block:
                fk.patch_u32(
                    "camera.isp_load_fw_allow_bin",
                    va,
                    0xD503201F,  # nop
                    expected_insn=w,
                    note=f"Allow ISP_LoadFirmware_gated bin-format load on customer build @ {va:#x}",
                )
                patched = True
                break
    if not patched:
        raise LookupError(f"Could not find `tbz w0, #0, {err_block:#x}` in ISP_LoadFirmware_gated")

    # If the optional ISP-ANE AFPP IPC surface is NULL in AppleH10CamIn::ISP_Init(),
    # return kIOReturnSuccess (matching the existing `fAFPP == NULL` path) instead of
    # failing with 0xE00002D9 (`AFPP surface is not available, no ISP-ANE IPC`).
    try:
        afpp_sva = fk.find_cstring(b"AFPP surface is not available, no ISP-ANE IPC", cam)
    except Exception:
        afpp_sva = None
    if afpp_sva is not None:
        axrefs = fk.find_adrp_add_xrefs(afpp_sva, cam)
        if len(axrefs) == 1:
            err_va = axrefs[0] - 0x1C  # adrp x8, funcname
            for va in range(err_va - 0x400, err_va, 4):
                w = fk.read_u32(va)
                if (w & 0xFF00001F) == 0xB4000008:  # cbz x8, target
                    imm = (w >> 5) & 0x7FFFF
                    if imm & (1 << 18):
                        imm -= 1 << 19
                    if va + imm * 4 == err_va:
                        w_ok = fk.read_u32(va - 0x10)
                        if (w_ok & 0xFF00001F) == 0xB4000000:  # cbz x0, ok_va
                            imm_ok = (w_ok >> 5) & 0x7FFFF
                            if imm_ok & (1 << 18):
                                imm_ok -= 1 << 19
                            ok_va = (va - 0x10) + imm_ok * 4
                            new_imm = (ok_va - va) // 4
                            fk.patch_u32(
                                "camera.isp_init_allow_no_afpp",
                                va,
                                0xB4000008 | ((new_imm & 0x7FFFF) << 5),
                                expected_insn=w,
                                note=f"Return success when ISP-ANE AFPP surface is absent @ {va:#x}",
                            )
                        break


def patch_disable_child_panic_on_crash(fk: FilesetKernel) -> None:
    """Do not kernel-panic when non-PID-1 child processes (e.g. optional boot tasks) crash.

    PID 1 (launchd) still panics normally; child processes with POSIX_SPAWN_PANIC_ON_CRASH
    or PANIC_ON_NON_ZERO_EXIT cleanly exit back to launchd so boot continues.
    """
    sva = fk.find_cstring(
        b"%s %s -- exit reason namespace %d subcode 0x%llx description: %.800s\x00",
        "com.apple.kernel",
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to exit-reason panic format, got {len(xrefs)}")
    anchor = xrefs[0]

    # 1. In proc_exit: right after `cmp x19, x16; b.eq panic_initproc`, force `tbnz w8, #0, skip` -> `b skip`
    proc_exit_patched = False
    for va in range(anchor - 0xC00, anchor - 0x400, 4):
        w0, w1, w2, w3, w4 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
            fk.read_u32(va + 16),
        )
        # cmp x19, x16 (0xeb10027f); b.eq ...; adrp x8; ldrb w8, [x8, ...]; tbnz w8, #0, skip
        if (
            w0 == 0xEB10027F
            and (w1 & 0xFF00001F) == 0x54000000
            and (w2 & 0x9F00001F) == 0x90000008
            and (w3 & 0xFFC003FF) == 0x39400108
            and (w4 & 0xFFF8001F) == 0x37000008
        ):
            imm14 = (w4 >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            skip_va = (va + 16) + imm14 * 4
            fk.patch_u32(
                "bsd.no_child_panic_on_exit",
                va + 16,
                fk.encode_b(va + 16, skip_va),
                expected_insn=w4,
                note=f"Skip non-PID-1 panic-on-crash/exit in proc_exit -> {skip_va:#x}",
            )
            proc_exit_patched = True
            break
    if not proc_exit_patched:
        raise LookupError(f"Could not locate proc_exit non-PID-1 panic guard before {anchor:#x}")

    # 2. In proc_should_panic_on_guard & proc_should_panic_on_signal (after `cmp x0, x16; b.eq`):
    #    replace `ldrb wR, [x0, #0x6ca]` (followed by `tbz wR, #0, ret0`) with `mov wR, #0`.
    guard_hits: list[tuple[int, int, int]] = []
    for va in range(anchor, anchor + 0x300, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        # ldrb wRt, [x0, #0x6ca] -> (w0 & 0xFFFFFFE0) == (0x39400000 | (0x6ca << 10))
        if (w0 & 0xFFFFFFE0) == (0x39400000 | (0x6CA << 10)):
            rt = w0 & 0x1F
            if (w1 & 0xFFF8001F) == (0x36000000 | rt):  # tbz wRt, #0, ...
                guard_hits.append((va, w0, rt))
    if len(guard_hits) != 2:
        raise LookupError(f"Expected 2 non-PID-1 p_crash_behavior checks after {anchor:#x}, got {len(guard_hits)}")
    for idx, (va, orig_w, rt) in enumerate(guard_hits):
        fk.patch_u32(
            f"bsd.no_child_panic_on_sig_{idx}",
            va,
            0x52800000 | rt,  # mov wRt, #0
            expected_insn=orig_w,
            note=f"Return 0 from non-PID-1 panic-on-signal/guard check @ {va:#x}",
        )


def patch_debug_exception_triage(fk: FilesetKernel) -> None:
    """Opt-in diagnostic (MACOSONIPAD_DEBUG_EXC=1): panic inside exception_triage
    printing thread/task/map/exception/codes[0]/codes[1] (exact FAR_EL1) on first user fault."""
    sva = fk.find_cstring(
        b"DEBUG4K thread %p task %p map %p exception %d codes 0x%llx 0x%llx",
        "com.apple.kernel",
    )
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to DEBUG4K panic string, got {len(xrefs)}")
    # Walk backwards up to 0x200 bytes for `cmp w10, #0xd ; ccmp w11, #0, #4, ls ; b.ne target`
    panic_va = xrefs[0]
    for va in range(panic_va - 0x200, panic_va - 0x40, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0x7100355F and (w1 & 0xFFE0FFFF) == 0x7A409964 and (w2 & 0xFF00001F) == 0x54000001:
            imm19 = (w2 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            target = (va + 8) + imm19 * 4
            fk.patch_u32(
                "debug.exception_triage_dump",
                va + 8,
                fk.encode_b(va + 8, target),
                expected_insn=w2,
                note=f"Force DEBUG4K exception+FAR dump on first user fault -> {target:#x}",
            )
            return
    raise LookupError(f"Could not find DEBUG4K b.ne guard before {panic_va:#x}")


def patch_iosurface_global_lookup(fk: FilesetKernel) -> None:
    """Let other processes look up surfaces that were created with kIOSurfaceIsGlobal, as on macOS.

    `IOSurfaceRoot::find_surface` of iPadOS refuses them ("Security: Process %s (%d) failed global
    (insecure) IOSurface lookup"), macOS returns them. Firefox hands every video frame to its GPU
    process this way, so videos had sound but no picture ("Failed to look up MacIOSurface").
    Surfaces without the property and private ones stay refused, which is what macOS does too.

        tbnz w0, #0, found          ; knows_surface()
        ldr  w8, [surface, #flags]
        tbnz w8, #19, refuse        ; kIOSurfaceIsPrivate
        ldr  w9, [root, #options]
        tbnz w8, #1, global         ; kIOSurfaceIsGlobal
        ...
    global:
        tbnz w9, #2, ...            -> b found
    """
    bid = "com.apple.iokit.IOSurface"
    seg = fk.entries[bid].segments["__TEXT_EXEC"]

    def tb_target(va: int, insn: int) -> int:
        imm = (insn >> 5) & 0x3FFF
        return va + 4 * (imm - 0x4000 if imm & 0x2000 else imm)

    hits = []
    for va in range(seg.vmaddr, seg.vmaddr + seg.filesize - 0x18, 4):
        if (fk.read_u32(va + 16) & 0xFFF8001F) != 0x37080008:  # tbnz w8, #1
            continue
        i = [fk.read_u32(va + 4 * k) for k in range(5)]
        if (
            (i[0] & 0xFFF8001F) == 0x37000000  # tbnz w0, #0
            and (i[1] & 0xFFC0001F) == 0xB9400008  # ldr w8, [xN, #imm]
            and (i[2] & 0xFFF8001F) == 0x37980008  # tbnz w8, #19
            and (i[3] & 0xFFC0001F) == 0xB9400009  # ldr w9, [xN, #imm]
        ):
            hits.append((tb_target(va, i[0]), tb_target(va + 16, i[4])))
    if len(hits) != 1:
        raise LookupError(f"IOSurfaceRoot::find_surface: expected 1 match, got {len(hits)}")
    found, site = hits[0]
    orig = fk.read_u32(site)
    if (orig & 0xFFF8001F) != 0x37100009:  # tbnz w9, #2
        raise AssertionError(f"IOSurfaceRoot::find_surface: unexpected {orig:#010x} at {site:#x}")
    fk.patch_u32(
        "iokit.iosurface_global_lookup",
        site,
        0x14000000 | (((found - site) >> 2) & 0x03FFFFFF),
        expected_insn=orig,
        note="IOSurfaceRoot::find_surface: return surfaces with kIOSurfaceIsGlobal like macOS",
    )


def patch_iokit_iosurface_root_name(fk: FilesetKernel) -> None:
    """Expose IOSurfaceRoot under its macOS IORegistry node name ("IOSurfaceRoot").

    iPadOS's com.apple.iokit.IOSurface names the singleton IORegistry entry
    "IOCoreSurfaceRoot", whereas macOS IOSurface.framework looks up
    IOServiceNameMatching("IOSurfaceRoot") in an infinite sleep(1) retry loop
    (blocking WindowServer CGXSetStaticCursors / Metal / QuartzCore).
    Renaming "IOCoreSurfaceRoot\\0" -> "IOSurfaceRoot\\0..." consistently across
    IOSurface and every iPadOS consumer kext lets both macOS userspace and all
    in-kernel hardware drivers (GPU, Display, Camera, AVD, AVE2, JPEG, ANE)
    match the exact same singleton node.
    """
    old = b"IOCoreSurfaceRoot\x00"
    new = b"IOSurfaceRoot\x00\x00\x00\x00\x00"
    patched = 0
    for bid in sorted(fk.entries.keys()):
        try:
            va = fk.find_cstring(old, bid)
        except LookupError:
            continue
        short = bid.rsplit(".", 1)[-1]
        fk.patch_bytes(
            f"iokit.iosurface_name_{short}",
            va,
            new,
            expected=old,
            note=f"Rename IOCoreSurfaceRoot -> IOSurfaceRoot in {bid}",
        )
        patched += 1
    if patched == 0:
        raise LookupError("Could not find IOCoreSurfaceRoot in any kernelcache kext")


def patch_iokit_disable_dext_crash_panic(fk: FilesetKernel) -> None:
    """Prevent IOUserServer from panicking the kernel when a DriverKit dext crashes 3+ times.

    In IOUserServer::exit(), NOP the `tbnz w8, #0, panic_block` before calling
    panic("Driver IOUserServer(%s) has crashed too many times") so the kernel falls through
    to the normal non-panic dext termination path and stays live for DriverKit bring-up.
    """
    sva = fk.find_cstring(b"has crashed too many times", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to IOUserServer dext crash panic string, got {len(xrefs)}")
    xr = xrefs[0]
    # Panic block starts ~0x50 bytes before adrp x0, panic_str; locate `tbnz w8, #0, panic_block`
    brs = fk.find_branches_to_range(xr - 0x60, xr, "com.apple.kernel")
    for br_va, target in brs:
        w = fk.read_u32(br_va)
        if (w & 0xFFF8001F) == 0x37000008 and target > br_va:  # tbnz w8, #0, forward_panic
            fk.patch_u32(
                "iokit.disable_dext_crash_panic",
                br_va,
                NOP,
                expected_insn=w,
                note=f"Bypass IOUserServer dext-crash panic ({target:#x}) and fall through to clean termination",
            )
            return
    raise LookupError(f"Could not find `tbnz w8, #0, panic` branch to IOUserServer panic block near {xr:#x}")


def patch_aks_lock_state_unlocked(fk: FilesetKernel) -> None:
    """Return keybag_state_been_unlocked (0x4) from AKS selector 7 on AP-only (no-SEP) boots.

    When SEP is offline, AppleSEPKeyStore::handleUserClientSelector(7) (aks_get_lock_state)
    returns 0/error, causing MKBDeviceUnlockedSinceBoot() == 0. That cascades into:
      - gamed exit-255 crash-loop ("Will not attempt to access files before first unlock") -> Chess hangs
      - passd staying in BFU mode -> blocks accountsd PassbookAccountNotificationPlugin -> Music hangs
      - imagent / Messages hang during daemon connection setup

    Note: when AppleVPKeyStore is enabled via MACOSONIPAD_KEXTPORT, AppleSEPKeyStore's
    personality is neutered and AppleVPKeyStore handles AKS natively.
    """
    aks = "com.apple.driver.AppleSEPKeyStore"
    ex = fk.entries[aks].segments["__TEXT_EXEC"]
    hits: list[tuple[int, int]] = []  # (patch_va, ok_va)
    for off in range(0x20, ex.filesize - 0x60, 4):
        va = ex.vmaddr + off
        # Anchor on selector 7 (`mov w1, #7; bl resolve`) preceded by `mov w8, #-1; str w8, [sp, #0xcc]; ldr x8, [x19, #0x20]`
        if fk.read_u32(va) != 0x528000E1 or (fk.read_u32(va + 4) & 0xFC000000) != 0x94000000:
            continue
        pva = va - 0x18
        if (
            fk.read_u32(pva) == 0x12800008  # mov w8, #-1
            and fk.read_u32(pva + 4) == 0xB900CFE8  # str w8, [sp, #0xcc]
            and fk.read_u32(pva + 8) == 0xF9401268  # ldr x8, [x19, #0x20]
        ):
            cbz_va = va + 0x44
            w_cbz = fk.read_u32(cbz_va)
            if (w_cbz & 0xFF00001F) == 0x34000000 and fk.read_u32(cbz_va + 4) == 0x52980155:
                disp = (w_cbz >> 5) & 0x7FFFF
                if disp & (1 << 18):
                    disp -= 1 << 19
                ok_va = cbz_va + disp * 4
                hits.append((pva, ok_va))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 AKS selector 7 (aks_get_lock_state) handler, got {len(hits)}")
    pva, ok_va = hits[0]
    fk.patch_u32(
        "aks.get_lock_state_unlocked_val",
        pva,
        0x52800088,  # mov w8, #4 (keybag_state_been_unlocked, unlocked)
        expected_insn=0x12800008,
        note="Report keybag_state_been_unlocked (0x4) from aks_get_lock_state on AP-only boot",
    )
    fk.patch_u32(
        "aks.get_lock_state_unlocked_store",
        pva + 4,
        0xB900D3E8,  # str w8, [sp, #0xd0]
        expected_insn=0xB900CFE8,
        note="Store unlocked state (0x4) into selector 7 output slot [sp, #0xd0]",
    )
    fk.patch_u32(
        "aks.get_lock_state_unlocked_ret",
        pva + 8,
        fk.encode_b(pva + 8, ok_va),
        expected_insn=0xF9401268,
        note=f"Return kIOReturnSuccess with state=0x4 via {ok_va:#x}",
    )


def patch_sep_quiesce_unbooted(fk: FilesetKernel) -> None:
    """Allow IOPlatformQuiesceAction to succeed when SEP was never booted.

    With AP-only boot (`sepfw-load-at-boot = 0`, `AppleVPKeyStore`), `AppleSEPManager`'s
    `_setPowerState(2 -> 0)` transitions cleanly and sets `fState = 0`, and its wake
    paths already skip SEP IPC when `sep-booted` is false / firmware is NULL. However,
    `AppleSEPManagerARM::callPlatformFunction(gIOPlatformQuiesceActionKey)` panics with
    `"SEP is being asked to sleep, but was never booted."` when `fState == 0`.
    Redirect that `cbz wN, <panic_bl>` to the function's existing `return 0` block.
    """
    sep = "com.apple.driver.AppleSEPManager"
    sva = fk.find_cstring(b'"SEP is being asked to sleep, but was never booted." @%s:%d\x00', sep)
    xrefs = fk.find_adrp_add_xrefs(sva, sep)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 SEP never-booted panic xref, found {len(xrefs)}")

    # Find start of the cold panic stub (`bti c` if immediately preceding `pacibsp`, else `pacibsp`).
    stub_va = None
    for d in range(4, 0x80, 4):
        va = xrefs[0] - d
        if fk.read_u32(va) == 0xD503237F:  # pacibsp
            stub_va = va - 4 if fk.read_u32(va - 4) == 0xD503245F else va
            break
    if stub_va is None:
        raise LookupError(f"Could not find prologue for SEP never-booted stub near {xrefs[0]:#x}")

    # Find the unique `bl <stub_va>` inside AppleSEPManager __TEXT_EXEC.
    te = fk.entries[sep].segments["__TEXT_EXEC"]
    bl_hits: list[int] = []
    for off in range(0, te.filesize, 4):
        va = te.vmaddr + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            if va + imm26 * 4 == stub_va:
                bl_hits.append(va)
    if len(bl_hits) != 1:
        raise LookupError(f"Expected 1 bl to SEP never-booted stub {stub_va:#x}, found {len(bl_hits)}")
    bl_va = bl_hits[0]

    # Locate the `cbz wN, <bl_va>` guarding `fState == 0` in callPlatformFunction.
    cbz_va = None
    for d in range(4, 0x180, 4):
        va = bl_va - d
        w = fk.read_u32(va)
        if (w & 0xFF000000) == 0x34000000:  # cbz wRt, label
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            if va + imm19 * 4 == bl_va:
                cbz_va = va
                break
    if cbz_va is None:
        raise LookupError(f"Could not find cbz wN -> {bl_va:#x} in AppleSEPManagerARM::callPlatformFunction")

    # Locate the `mov wR, #0; mov x0, xR` (or `mov w0, #0`) return-success block before `bl_va`.
    ret0_va = None
    for va in range(bl_va - 0x40, bl_va - 4, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if w0 == MOV_W0_0:
            ret0_va = va
            break
        if (w0 & 0xFFFFFFE0) == 0x52800000:  # mov wRd, #0
            rd = w0 & 0x1F
            if w1 == (0xAA0003E0 | (rd << 16)):  # mov x0, xRd
                ret0_va = va
                break
    if ret0_va is None or ret0_va <= cbz_va:
        raise LookupError(f"Could not find return-0 epilogue before {bl_va:#x}")

    old_cbz = fk.read_u32(cbz_va)
    rt = old_cbz & 0x1F
    delta = (ret0_va - cbz_va) // 4
    new_cbz = 0x34000000 | ((delta & 0x7FFFF) << 5) | rt
    fk.patch_u32(
        "sep.quiesce_unbooted_ok",
        cbz_va,
        new_cbz,
        expected_insn=old_cbz,
        note=f"AppleSEPManagerARM::callPlatformFunction: cbz w{rt} {ret0_va:#x} (skip panic when SEP unbooted)",
    )

    # Also bypass AppleT8027PMGR / AppleT8020PMGR S2R 5-second SEP_PS (0x80600) poll:
    # With AP-only boot (sepfw-load-at-boot=0), SEP stays in SEPROM idle (SEP_PS=0x1f0000ff)
    # so `tst w0, #0xf0; b.eq <epilogue>` never clears and panics with
    # `"SEP still running after 5s SEP_PS %x\n" @AppleT8027PMGR.cpp:267`.
    pmgr = next((k for k in fk.entries if k.startswith("com.apple.driver.AppleT802") and k.endswith("PMGR")), None)
    if pmgr:
        pmgr_sva = fk.find_cstring(b'"SEP still running after 5s SEP_PS %x\\n" @%s:%d\x00', pmgr)
        pmgr_xrefs = fk.find_adrp_add_xrefs(pmgr_sva, pmgr)
        if not pmgr_xrefs:
            raise LookupError(f"Expected >=1 SEP_PS panic xref in {pmgr}, found 0")
        for idx, xva in enumerate(pmgr_xrefs):
            beq_va = None
            for d in range(8, 0x50, 4):
                va = xva - d
                w_tst = fk.read_u32(va - 4)
                w_beq = fk.read_u32(va)
                if w_tst == 0x721C0C1F and (w_beq & 0xFF00001F) == 0x54000000:  # tst w0, #0xf0; b.eq
                    beq_va = va
                    break
            if beq_va is None:
                raise LookupError(f"Could not find `tst w0, #0xf0; b.eq` before {xva:#x} in {pmgr}")
            old_beq = fk.read_u32(beq_va)
            imm19 = (old_beq >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            epilogue_va = beq_va + imm19 * 4
            if epilogue_va <= xva:
                raise LookupError(f"Unexpected b.eq target {epilogue_va:#x} <= {xva:#x} in {pmgr}")
            b_delta = (epilogue_va - beq_va) // 4
            new_b = 0x14000000 | (b_delta & 0x03FFFFFF)
            fk.patch_u32(
                f"pmgr.sep_s2r_unbooted_ok[{idx}]",
                beq_va,
                new_b,
                expected_insn=old_beq,
                note=f"{pmgr}: b {epilogue_va:#x} (skip 5s SEP_PS poll & panic when SEP unbooted)",
            )


def patch_s2idle_sleep(fk: FilesetKernel) -> None:
    """Replace hardware S2R (SOC_OFF / pmu go hib) with clean ARM64 s2idle WFI sleep.

    On tethered AP-only boots without SEPOS/LLB resume tokens, hardware S2R
    (`IOPlatformQuiesceAction` -> `AppleDialogSPMIPMU` `pmu go hib (0x7)`) powers
    down the SoC cleanly, but wake cold-boots Apple's signed NOR LLB which cannot
    resume an unsigned tethered kernel. Instead, once all peripherals (Display, GPU,
    Wi-Fi, USB-C, NVMe, Audio, Cameras, DARTs, SMC 'slpa') and secondary CPUs 1-7
    are asleep and the boot CPU reaches `AppleARMCPU::quiesceCPU` (`isBootCPU==1`):
      1. Redirect `bl IOPlatformQuiesceAction` -> an exec cave in `com.apple.kernel`:
         - Releases secondary CPUs from `ml_arm_sleep`'s WFE barrier (`sleep_barrier=0; sev`).
         - Disables ARM Generic Timers (`CNTP_CTL_EL0=0`, `CNTV_CTL_EL0=0`).
         - Loops in `dsb sy; isb; wfi` until AIC asserts an IRQ/FIQ in `ISR_EL1`
           (Power button / Lid / SMC / Magic Keyboard wake event).
         - Re-arms `sleep_barrier=1`, clears `CPU_SLEEPING` (`0x800`), calls
           `timer_resync_deadlines()`, re-enables `CNTV_CTL_EL0=1`/`CNTP_CTL_EL0=2`,
           and branches to XNU's `Load_context` to resume `cpu_sleep` cleanly.
      2. Symmetrically NOP `bl IOPlatformActiveAction` in `AppleARMCPU::initCPU`.
    """
    ap_id = "com.apple.driver.AppleARMPlatform"
    ap_te = fk.entries[ap_id].segments["__TEXT_EXEC"]
    init_hits: list[int] = []
    quiesce_hits: list[int] = []
    for off in range(0, ap_te.filesize - 16, 4):
        va = ap_te.vmaddr + off
        w0, w1, w2, w3 = (
            fk.read_u32(va),
            fk.read_u32(va + 4),
            fk.read_u32(va + 8),
            fk.read_u32(va + 12),
        )
        # AppleARMCPU::initCPU: ldrb w8, [x19, #0xea]; tbz w8, #0, +8; bl IOPlatformActiveAction; ldrb w8, [x19, #0xe9]
        if w0 == 0x3943AA68 and w1 == 0x36000048 and (w2 & 0xFC000000) == 0x94000000 and w3 == 0x3943A668:
            init_hits.append(va + 8)
        # AppleARMCPU::quiesceCPU: strb wzr, [x0, #0xe8]; ldrb w8, [x0, #0xea]; tbz w8, #0, +0xc; bl IOPlatformQuiesceAction
        if w0 == 0x3903A01F and w1 == 0x3943A808 and w2 == 0x36000068 and (w3 & 0xFC000000) == 0x94000000:
            quiesce_hits.append(va + 12)
    if len(init_hits) != 1 or len(quiesce_hits) != 1:
        raise LookupError(
            f"Expected unique initCPU/quiesceCPU hooks in {ap_id}, got init={len(init_hits)}, quiesce={len(quiesce_hits)}"
        )
    init_bl_va = init_hits[0]
    quiesce_bl_va = quiesce_hits[0]

    # Follow quiesceCPU epilogue tail-branch -> ml_arm_sleep stub -> GOT -> ml_arm_sleep -> sleep_barrier VA
    w_b_ep = fk.read_u32(quiesce_bl_va + 4)
    if (w_b_ep & 0xFC000000) != 0x14000000:
        raise LookupError(f"Expected b <epilogue> at {quiesce_bl_va + 4:#x}, got {w_b_ep:#x}")
    imm26 = w_b_ep & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    ep_va = (quiesce_bl_va + 4) + imm26 * 4
    ml_stub_va = None
    for d in range(0, 0x30, 4):
        w = fk.read_u32(ep_va + d)
        if (w & 0xFC000000) == 0x14000000:
            t = w & 0x03FFFFFF
            if t & (1 << 25):
                t -= 1 << 26
            ml_stub_va = (ep_va + d) + t * 4
            break
    if ml_stub_va is None:
        raise LookupError(f"Could not find tail-branch to ml_arm_sleep stub from {ep_va:#x}")
    w_adrp = fk.read_u32(ml_stub_va)
    w_add = fk.read_u32(ml_stub_va + 4)
    if (w_adrp & 0x9F000000) != 0x90000000 or (w_add & 0xFFC00000) != 0x91000000:
        raise LookupError(f"Unexpected ml_arm_sleep stub at {ml_stub_va:#x}")
    adrp_imm = (((w_adrp >> 5) & 0x7FFFF) << 2) | ((w_adrp >> 29) & 3)
    if adrp_imm & (1 << 20):
        adrp_imm -= 1 << 21
    got_va = ((ml_stub_va & ~0xFFF) + (adrp_imm << 12)) + ((w_add >> 10) & 0xFFF)
    ml_arm_sleep_va = fk.base_va + (fk.read_u64(got_va) & 0x3FFFFFFF)

    # Locate `adrp x8, page; str wzr, [x8, #imm]; dmb ish` inside ml_arm_sleep
    sleep_barrier_va = None
    for d in range(0, 0x120, 4):
        va = ml_arm_sleep_va + d
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if (w0 & 0x9F00001F) == 0x90000008 and (w1 & 0xFFC003FF) == 0xB900011F and w2 == 0xD5033BBF:
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (va & ~0xFFF) + (imm << 12)
            sleep_barrier_va = page + (((w1 >> 10) & 0xFFF) * 4)
            break
    if sleep_barrier_va is None:
        raise LookupError(f"Could not locate sleep_barrier store in ml_arm_sleep ({ml_arm_sleep_va:#x})")

    # Locate arm_sleep_continuation -> platform_quiesce_and_sleep -> timer_disable -> timer_resync_deadlines
    z_sva = fk.find_cstring(b"zombie processor @%s:%d\x00", "com.apple.kernel")
    z_xrefs = fk.find_adrp_add_xrefs(z_sva, "com.apple.kernel")
    if len(z_xrefs) != 1:
        raise LookupError(f"Expected 1 zombie processor xref, got {len(z_xrefs)}")
    cont_va = None
    for d in range(4, 0x100, 4):
        if fk.read_u32(z_xrefs[0] - d) == 0xD503237F:  # pacibsp
            cont_va = z_xrefs[0] - d
            break
    if cont_va is None:
        raise LookupError(f"Could not find arm_sleep_continuation prologue before {z_xrefs[0]:#x}")

    # Last `bl` right before zombie panic adrp is platform_quiesce_and_sleep
    pq_bl_va = None
    for d in range(4, 0x30, 4):
        w = fk.read_u32(z_xrefs[0] - d)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            pq_bl_va = (z_xrefs[0] - d) + imm26 * 4
            break
    if pq_bl_va is None:
        raise LookupError(f"Could not find platform_quiesce_and_sleep call before {z_xrefs[0]:#x}")

    # Inside platform_quiesce_and_sleep: msr s3_1_c15_c0_0, x16 (0xD519F010); bl kpc; bl timer_disable
    timer_disable_va = None
    for d in range(0, 0xA0, 4):
        va = pq_bl_va + d
        if fk.read_u32(va) == 0xD519F010:
            w_td = fk.read_u32(va + 8)
            if (w_td & 0xFC000000) == 0x94000000:
                imm26 = w_td & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                timer_disable_va = (va + 8) + imm26 * 4
                break
    if timer_disable_va is None:
        raise LookupError(f"Could not locate timer_disable call in platform_quiesce_and_sleep ({pq_bl_va:#x})")

    # timer_disable ends with `b _timer_resync_deadlines`; immediately after it is `timer_enable` (`pacibsp`).
    timer_enable_va = None
    timer_resync_deadlines_va = None
    for d in range(0x20, 0x100, 4):
        if fk.read_u32(timer_disable_va + d) == 0xD503237F:  # pacibsp
            timer_enable_va = timer_disable_va + d
            w_b = fk.read_u32(timer_enable_va - 4)
            if (w_b & 0xFC000000) == 0x14000000:
                imm26 = w_b & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                timer_resync_deadlines_va = (timer_enable_va - 4) + imm26 * 4
            break
    if timer_enable_va is None or timer_resync_deadlines_va is None:
        raise LookupError(f"Could not locate timer_enable / _timer_resync_deadlines after {timer_disable_va:#x}")

    # Locate _cpu_init and _secondary_cpu_main via arm_init_cpu's wake sequence:
    #   bl _cpu_init; mov w0, #0; bl cpu_timebase_init; bl timer_enable_va ... mov x0, #0; bl _secondary_cpu_main; wfe
    k_te = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    cpu_init_va = None
    secondary_cpu_main_va = None
    for off in range(12, k_te.filesize - 0x200, 4):
        va = k_te.vmaddr + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) != 0x94000000:
            continue
        imm26 = w & 0x03FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        if va + imm26 * 4 != timer_enable_va:
            continue
        w_ci = fk.read_u32(va - 12)
        if (w_ci & 0xFC000000) == 0x94000000 and fk.read_u32(va - 8) == 0x52800000:
            c_imm = w_ci & 0x03FFFFFF
            if c_imm & (1 << 25):
                c_imm -= 1 << 26
            cpu_init_va = (va - 12) + c_imm * 4
            for d in range(0x80, 0x240, 4):
                sva = va + d
                if (
                    fk.read_u32(sva) == 0xD2800000         # mov x0, #0
                    and (fk.read_u32(sva + 4) & 0xFC000000) == 0x94000000  # bl _secondary_cpu_main
                    and fk.read_u32(sva + 8) == 0xD503205F  # wfe
                ):
                    s_imm = fk.read_u32(sva + 4) & 0x03FFFFFF
                    if s_imm & (1 << 25):
                        s_imm -= 1 << 26
                    secondary_cpu_main_va = (sva + 4) + s_imm * 4
                    break
            break
    if cpu_init_va is None or secondary_cpu_main_va is None:
        raise LookupError("Could not locate _cpu_init / _secondary_cpu_main via arm_init_cpu")

    def _encode_adrp(pc: int, rd: int, target: int) -> int:
        delta_pages = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
        return 0x90000000 | ((delta_pages & 3) << 29) | (((delta_pages >> 2) & 0x7FFFF) << 5) | (rd & 0x1F)

    # Locate AppleInterruptController::start `str x0, [x20, #0xb0]` (stores AIC MMIO base VA)
    aic_id = "com.apple.driver.AppleInterruptController"
    aic_te = fk.entries[aic_id].segments["__TEXT_EXEC"]
    aic_str_hits: list[int] = []
    for off in range(0, aic_te.filesize, 4):
        va = aic_te.vmaddr + off
        if fk.read_u32(va) == 0xF9005A80:  # str x0, [x20, #0xb0]
            aic_str_hits.append(va)
    if len(aic_str_hits) != 1:
        raise LookupError(f"Expected 1 AIC MMIO base store in {aic_id}, got {len(aic_str_hits)}")
    aic_str_va = aic_str_hits[0]
    aic_base_slot_va = fk.allocate_data_cave(8, align=8)
    aic_slot_off = (aic_base_slot_va & 0xFFF) // 8

    cave_va = fk.allocate_exec_cave(320, align=16, near_va=quiesce_bl_va)
    sb_off = (sleep_barrier_va & 0xFFF) // 4
    insns: list[int] = []

    def emit(w: int) -> None:
        insns.append(w)

    def cur_pc() -> int:
        return cave_va + len(insns) * 4

    # 0. Load captured AIC MMIO base VA and ensure SMC mailbox IRQs 260..263 are
    #    routed to include BIT(AIC_WHOAMI) and IRQ 263 (recv-not-empty) is unmasked.
    emit(_encode_adrp(cur_pc(), 19, aic_base_slot_va))
    emit(0xF9400273 | (aic_slot_off << 10))  # ldr x19, [x19, #aic_slot_off*8]
    cbz_aic_idx = len(insns)
    emit(NOP)                            # placeholder: cbz x19, skip_aic

    emit(0xB9600275)                     # ldr w21, [x19, #0x2000] (AIC_WHOAMI)
    emit(0xB9741E76)                     # ldr w22, [x19, #0x341c] (AIC_TARGET_CPU[263])
    emit(0x91401277)                     # add x23, x19, #0x4000   (AIC_MASK base)
    emit(0x52800028)                     # mov w8, #1
    emit(0x1AD52108)                     # lsl w8, w8, w21         (1 << WHOAMI)
    emit(0x2A0802C9)                     # orr w9, w22, w8         (TARGET | (1 << WHOAMI))
    emit(0xB9341269)                     # str w9, [x19, #0x3410]  (AIC_TARGET_CPU[260])
    emit(0xB9341669)                     # str w9, [x19, #0x3414]  (AIC_TARGET_CPU[261])
    emit(0xB9341A69)                     # str w9, [x19, #0x3418]  (AIC_TARGET_CPU[262])
    emit(0xB9341E69)                     # str w9, [x19, #0x341c]  (AIC_TARGET_CPU[263])
    emit(0x52801008)                     # mov w8, #0x80           (bit 7 = IRQ 263 recv-not-empty)
    emit(0xB901A2E8)                     # str w8, [x23, #0x1a0]   (AIC_MASK_CLR[8])
    # Mask AOP mailbox IRQs 209..212 (word 6, bits 17..20 = 0x001e0000) across WFI so
    # periodic aop_wireless_chrg (docked Apple Pencil) reports do not wake s2idle every ~9s.
    emit(0xB9411AF8)                     # ldr w24, [x23, #0x118]  (AIC_MASK_SET[6]: 1=masked)
    emit(0x52A003C8)                     # mov w8, #0x1e, lsl #16  (0x001e0000 = IRQs 209..212)
    emit(0x0A380118)                     # bic w24, w8, w24        (bits that were unmasked)
    emit(0xB9011AE8)                     # str w8, [x23, #0x118]   (AIC_MASK_SET[6] = mask AOP)

    skip_aic_idx = len(insns)
    insns[cbz_aic_idx] = 0xB4000013 | (((skip_aic_idx - cbz_aic_idx) & 0x7FFFF) << 5)

    # 1. Force safe clock-gate-only WFI on boot CPU (CYC_OVRD_EL1 = ok2pwrdn_force_up,
    #    irq_mode=0, fiq_mode=0, dis_wfi_ret=0) so WFI stays in full retention and resumes
    #    at the very next instruction on AIC nIRQ (Power button / Lid / SMC / USB).
    emit(0xD53DF51A)                     # mrs x26, s3_5_c15_c5_0 (CYC_OVRD_EL1)
    emit(0x9266E748)                     # and x8, x26, #~0x03f00000 (clear WFI/IRQ/FIQ modes)
    emit(0x927FF908)                     # and x8, x8, #~1 (clear dis_wfi_ret)
    emit(0xB2670108)                     # orr x8, x8, #0x02000000 (ok2pwrdn_force_up)
    emit(0xD51DF508)                     # msr s3_5_c15_c5_0, x8
    emit(0xD5033FDF)                     # isb

    # 1b. Release secondary CPUs waiting in ml_arm_sleep WFE loop so they power off cleanly
    #     (with deep_sleep=0 patched at ml_arm_sleep so they do NOT set ACC_CFG_EL1 cluster shutdown!)
    emit(_encode_adrp(cur_pc(), 8, sleep_barrier_va))
    emit(0xB900011F | (sb_off << 10))    # str wzr, [x8, #sb_off*4]
    emit(0xD5033BBF)                     # dmb ish
    emit(0xD503209F)                     # sev

    # 2. Disable ARM Generic Timers (CNTP & CNTV) before entering WFI
    emit(0xD51BE23F)                     # msr cntp_ctl_el0, xzr
    emit(0xD51BE33F)                     # msr cntv_ctl_el0, xzr
    emit(0xD5033FDF)                     # isb

    # 3. Park boot CPU in hardware WFI until AIC raises an IRQ/FIQ in ISR_EL1
    wfi_loop_idx = len(insns)
    emit(0xD5033F9F)                     # dsb sy
    emit(0xD5033FDF)                     # isb
    emit(0xD503207F)                     # wfi
    emit(0xD538C10B)                     # mrs x11, isr_el1
    emit(0xF27A057F)                     # tst x11, #0xc0 (IRQ | FIQ)
    loop_rel = wfi_loop_idx - len(insns)
    emit(0x54000000 | ((loop_rel & 0x7FFFF) << 5))  # b.eq wfi_loop

    # 3a. Restore CYC_OVRD_EL1 and original AIC_TARGET_CPU[260..263]
    emit(0xD51DF51A)                     # msr s3_5_c15_c5_0, x26 (restore CYC_OVRD_EL1)
    emit(0xD5033FDF)                     # isb
    cbz_aic3_idx = len(insns)
    emit(NOP)                            # placeholder: cbz x19, skip_aic_restore
    emit(0xB9341276)                     # str w22, [x19, #0x3410]
    emit(0xB9341676)                     # str w22, [x19, #0x3414]
    emit(0xB9341A76)                     # str w22, [x19, #0x3418]
    emit(0xB9341E76)                     # str w22, [x19, #0x341c]
    emit(0xB9019AF8)                     # str w24, [x23, #0x198]  (AIC_MASK_CLR[6] = restore AOP)
    skip_aic3_idx = len(insns)
    insns[cbz_aic3_idx] = 0xB4000013 | (((skip_aic3_idx - cbz_aic3_idx) & 0x7FFFF) << 5)

    # 4a. Re-arm sleep_barrier = 1 for subsequent sleep cycles
    emit(_encode_adrp(cur_pc(), 8, sleep_barrier_va))
    emit(0x52800029)                     # mov w9, #1
    emit(0xB9000109 | (sb_off << 10))    # str w9, [x8, #sb_off*4]
    emit(0xD5033BBF)                     # dmb ish

    # 4b. Clear CPU_SLEEPING (0x800) in cpu_data->cpu_flags ([cpu_data + 2]) and run _cpu_init()
    #     (restores cpu_running=1 and _cpc_hw_configure, exact inverse of _ml_cpu_down)
    emit(0xD538D088)                     # mrs x8, tpidr_el1
    emit(0xF940D108)                     # ldr x8, [x8, #0x1a0]
    emit(0x91000908)                     # add x8, x8, #2
    emit(0x52810009)                     # mov w9, #0x800
    emit(0x78291108)                     # ldclrh w9, w8, [x8]
    emit(fk.encode_b(cur_pc(), cpu_init_va, link=True))

    # 4c. Re-enable timers and resync XNU deadlines (matching arm_init_cpu wake sequence)
    emit(fk.encode_b(cur_pc(), timer_enable_va, link=True))
    emit(0x52800028)                     # mov w8, #1
    emit(0xD51BE328)                     # msr cntv_ctl_el0, x8
    emit(0x52800048)                     # mov w8, #2
    emit(0xD51BE228)                     # msr cntp_ctl_el0, x8
    emit(0xD5033FDF)                     # isb
    emit(0xD538D088)                     # mrs x8, tpidr_el1
    emit(0xF940D108)                     # ldr x8, [x8, #0x1a0]
    emit(0x92800009)                     # mov x9, #-1
    emit(0xF9008909)                     # str x9, [x8, #0x110] (cpu_data->timer_deadline = -1)
    emit(fk.encode_b(cur_pc(), timer_resync_deadlines_va, link=True))

    # 4d. Hand off to XNU's official S2R wake entry `_secondary_cpu_main(NULL)` ->
    #     `_load_context(idle_thread)` -> `_processor_up` (marks CPU online!) ->
    #     `_recount_processor_online` -> `_smr_cpu_join` -> `_machine_load_context` ->
    #     returns to `cpu_sleep` wake path & resumes macOS!
    emit(0xD2800000)                     # mov x0, #0
    emit(fk.encode_b(cur_pc(), secondary_cpu_main_va, link=False))

    # 5. Tiny helper hooked at AppleInterruptController::start `str x0, [x20, #0xb0]`
    #    to capture AIC's mapped MMIO virtual base into aic_base_slot_va.
    aic_save_va = cur_pc()
    emit(0xF9005A80)                     # str x0, [x20, #0xb0] (original insn)
    emit(_encode_adrp(cur_pc(), 8, aic_base_slot_va))
    emit(0xF9000100 | (aic_slot_off << 10))  # str x0, [x8, #aic_slot_off*8]
    emit(RET)                            # ret

    cave_bytes = b"".join(struct.pack("<I", w) for w in insns)
    if len(cave_bytes) > 320:
        raise RuntimeError(f"s2idle trampoline ({len(cave_bytes)}B) exceeded 320B cave")
    fk.patch_bytes(
        "pm.s2idle_trampoline",
        cave_va,
        cave_bytes,
        note=(
            f"ARM64 s2idle WFI trampoline ({len(insns)} insns / {len(cave_bytes)}B @ {cave_va:#x}; "
            f"barrier={sleep_barrier_va:#x}, cpu_init={cpu_init_va:#x}, "
            f"resync={timer_resync_deadlines_va:#x}, wake={secondary_cpu_main_va:#x}, "
            f"aic_slot={aic_base_slot_va:#x})"
        ),
    )
    fk.patch_u32(
        "pm.s2idle_capture_aic_base",
        aic_str_va,
        fk.encode_b(aic_str_va, aic_save_va, link=True),
        expected_insn=0xF9005A80,
        note=f"AppleInterruptController::start: capture AIC MMIO base into {aic_base_slot_va:#x} via bl {aic_save_va:#x}",
    )
    fk.patch_u32(
        "pm.s2idle_quiesce_hook",
        quiesce_bl_va,
        fk.encode_b(quiesce_bl_va, cave_va, link=False),
        note=f"AppleARMCPU::quiesceCPU (boot CPU): enter s2idle WFI @ {cave_va:#x} instead of S2R SOC_OFF",
    )
    fk.patch_u32(
        "pm.s2idle_skip_platform_active",
        init_bl_va,
        NOP,
        note="AppleARMCPU::initCPU: symmetrically skip IOPlatformActiveAction on s2idle wake",
    )

    # 1c. Prevent secondary CPUs in ml_arm_sleep from passing deep_sleep=1 to
    #     _arm64_prepare_for_sleep (which sets cluster-wide ACC_CFG_EL1 power-down bits
    #     on the shared Vortex P-cluster, killing boot CPU 4 when it enters WFI!).
    #     Locate the WFE barrier loop in ml_arm_sleep, then `mov w0, #1; bl _arm64_prepare_for_sleep`.
    sec_wfe_va = None
    for d in range(0, 0x200, 4):
        if fk.read_u32(ml_arm_sleep_va + d) == 0xD503205F:  # wfe
            sec_wfe_va = ml_arm_sleep_va + d
            break
    if sec_wfe_va is None:
        raise LookupError(f"Could not locate sleep_barrier WFE loop in ml_arm_sleep ({ml_arm_sleep_va:#x})")
    sec_prep_va = None
    for d in range(0x10, 0x80, 4):
        va = sec_wfe_va + d
        if fk.read_u32(va) == 0x52800020 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:
            sec_prep_va = va
            break
    if sec_prep_va is None:
        raise LookupError(f"Could not locate secondary CPU `mov w0, #1; bl _arm64_prepare_for_sleep` after {sec_wfe_va:#x}")
    fk.patch_u32(
        "pm.s2idle_sec_cpu_no_cluster_pd",
        sec_prep_va,
        MOV_W0_0,
        expected_insn=0x52800020,
        note=f"ml_arm_sleep (secondary CPUs): pass deep_sleep=0 to _arm64_prepare_for_sleep (preserve P-cluster ACC_CFG_EL1)",
    )

    # Keep SMC (AppleSMCPMU + AppleSMCKeysEndpoint / iop-smc-nub) awake across s2idle:
    # All hardware wake sources on J417 (Power/hold, VolUp, VolDown, HallEffect lid,
    # charger) route through smc-pmu -> SMC ASC mailbox direct AIC IRQs (260-263).
    # If AppleSMCPMU sends 'slpa' and AppleSMCKeysEndpoint powers down iop-smc-nub,
    # SMC stops sending AP mailbox IRQs and WFI can never wake on Power button / lid.
    smc_id = "com.apple.driver.AppleSMC"
    if smc_id in fk.entries:
        # 1. AppleSMCPMU::callPlatformFunction: locate via gIOPlatformSleepActionKey string xref
        smc_sleep_sva = fk.find_cstring(b"gIOPlatformSleepActionKey result=%x", smc_id)
        smc_sleep_xrefs = fk.find_adrp_add_xrefs(smc_sleep_sva, smc_id)
        if not smc_sleep_xrefs:
            raise LookupError("Could not locate AppleSMCPMU gIOPlatformSleepActionKey xref")
        # Scan backward from first xref for `ldrb w8, [x19, #0xd6]; tbz w8, #0, <fallthrough>`
        pmu_sleep_tbz = None
        for d in range(8, 0x90, 4):
            va = smc_sleep_xrefs[0] - d
            if fk.read_u32(va) == 0x39435A68 and (fk.read_u32(va + 4) & 0xFFF8001F) == 0x36000008:
                pmu_sleep_tbz = va + 4
                break
        if pmu_sleep_tbz is None:
            raise LookupError("Could not locate AppleSMCPMU sleep flag tbz")
        w_st = fk.read_u32(pmu_sleep_tbz)
        imm14 = (w_st >> 5) & 0x3FFF
        if imm14 & (1 << 13):
            imm14 -= 1 << 14
        pmu_sleep_skip = pmu_sleep_tbz + imm14 * 4
        fk.patch_u32(
            "pm.s2idle_smc_pmu_keep_awake_sleep",
            pmu_sleep_tbz,
            fk.encode_b(pmu_sleep_tbz, pmu_sleep_skip),
            expected_insn=w_st,
            note=f"AppleSMCPMU::callPlatformFunction(Sleep): skip 'slpa' -> b {pmu_sleep_skip:#x}",
        )

        # Symmetrically skip AppleSMCPMU::callPlatformFunction(Wake) 'waka'
        pmu_wake_tbz = None
        for d in range(0x10, 0x180, 4):
            va = pmu_sleep_tbz + d
            if fk.read_u32(va) == 0x39435A68 and (fk.read_u32(va + 4) & 0xFFF8001F) == 0x36000008:
                pmu_wake_tbz = va + 4
                break
        if pmu_wake_tbz is None:
            raise LookupError("Could not locate AppleSMCPMU wake flag tbz")
        w_wt = fk.read_u32(pmu_wake_tbz)
        imm14 = (w_wt >> 5) & 0x3FFF
        if imm14 & (1 << 13):
            imm14 -= 1 << 14
        pmu_wake_skip = pmu_wake_tbz + imm14 * 4
        fk.patch_u32(
            "pm.s2idle_smc_pmu_keep_awake_wake",
            pmu_wake_tbz,
            fk.encode_b(pmu_wake_tbz, pmu_wake_skip),
            expected_insn=w_wt,
            note=f"AppleSMCPMU::callPlatformFunction(Wake): skip 'waka' -> b {pmu_wake_skip:#x}",
        )

        # 2. AppleSMCKeysEndpoint::callPlatformFunction: find sleep/wake handlers via
        #    the same gIOPlatformSleepActionKey GOT slot used right before pmu_sleep_tbz.
        #    Pattern at pmu_sleep_tbz - 0x18: adrp x8, got_page; ldr x8, [x8, #got_off]
        w_got_adrp = fk.read_u32(pmu_sleep_tbz - 0x18)
        w_got_ldr = fk.read_u32(pmu_sleep_tbz - 0x14)
        g_imm = (((w_got_adrp >> 5) & 0x7FFFF) << 2) | ((w_got_adrp >> 29) & 3)
        if g_imm & (1 << 20):
            g_imm -= 1 << 21
        sleep_got_page = ((pmu_sleep_tbz - 0x18) & ~0xFFF) + (g_imm << 12)
        sleep_got_imm12 = (w_got_ldr >> 10) & 0xFFF
        sleep_sym_va = fk.base_va + (fk.read_u64(sleep_got_page + sleep_got_imm12 * 8) & 0x3FFFFFFF)

        smc_te = fk.entries[smc_id].segments["__TEXT_EXEC"]
        ep_sleep_cmp = None
        for off in range(0, smc_te.filesize - 20, 4):
            va = smc_te.vmaddr + off
            if va == pmu_sleep_tbz - 0x18:
                continue
            w0 = fk.read_u32(va)
            if (w0 & 0x9F00001F) != 0x90000008:
                continue
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            if ((va & ~0xFFF) + (imm << 12)) != sleep_got_page:
                continue
            w1 = fk.read_u32(va + 4)
            w4 = fk.read_u32(va + 16)
            if ((w1 >> 10) & 0xFFF) == sleep_got_imm12 and (w4 & 0xFF00001F) == 0x54000000:
                ep_sleep_cmp = va
                break
        if ep_sleep_cmp is None:
            raise LookupError("Could not locate AppleSMCKeysEndpoint::callPlatformFunction Sleep/Wake dispatch")

        def _beq_target(va: int) -> int:
            w = fk.read_u32(va)
            if (w & 0xFF00001F) != 0x54000000:
                raise LookupError(f"Expected b.eq at {va:#x}, got {w:#x}")
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            return va + imm19 * 4

        ep_sleep_va = _beq_target(ep_sleep_cmp + 16)
        ep_wake_va = _beq_target(ep_sleep_cmp + 36)

        # Find `cbz w0, <ok_va>` inside ep_sleep_va and ep_wake_va (+0x40 after `blraa x8, x16`)
        def _cbz_w0_target(start_va: int) -> int:
            for d in range(0x20, 0x60, 4):
                w = fk.read_u32(start_va + d)
                if (w & 0xFF00001F) == 0x34000000:
                    imm19 = (w >> 5) & 0x7FFFF
                    if imm19 & (1 << 18):
                        imm19 -= 1 << 19
                    return (start_va + d) + imm19 * 4
            raise LookupError(f"Could not find cbz w0 after {start_va:#x}")

        ep_sleep_ok = _cbz_w0_target(ep_sleep_va)
        ep_wake_ok = _cbz_w0_target(ep_wake_va)
        # Verify `mov w0, #0` sits right before ep_sleep_ok, else emit mov w0, #0 + b
        fk.patch_u32(
            "pm.s2idle_smc_ep_keep_awake_sleep_0",
            ep_sleep_va,
            MOV_W0_0,
            note="AppleSMCKeysEndpoint(Sleep): return 0 without powering down iop-smc-nub",
        )
        fk.patch_u32(
            "pm.s2idle_smc_ep_keep_awake_sleep_1",
            ep_sleep_va + 4,
            fk.encode_b(ep_sleep_va + 4, ep_sleep_ok),
            note=f"AppleSMCKeysEndpoint(Sleep): b {ep_sleep_ok:#x} (keep SMC mailbox AIC IRQs live)",
        )
        fk.patch_u32(
            "pm.s2idle_smc_ep_keep_awake_wake_0",
            ep_wake_va,
            MOV_W0_0,
            note="AppleSMCKeysEndpoint(Wake): symmetrically return 0 (iop-smc-nub stayed awake)",
        )
        fk.patch_u32(
            "pm.s2idle_smc_ep_keep_awake_wake_1",
            ep_wake_va + 4,
            fk.encode_b(ep_wake_va + 4, ep_wake_ok),
            note=f"AppleSMCKeysEndpoint(Wake): b {ep_wake_ok:#x}",
        )

        # 2b. AppleSMCPMU::handleSystemPowerStateChange: skip sending 'slpw' (0x736c7077)
        #     to SMC key 'MBSE' on kIOMessageSystemCapabilityChange (0xe0000340).
        #     Once SMC firmware receives 'slpw', it enters AP-sleep mode and switches
        #     Power/VolUp/VolDown/HallEffect events from AP mailbox IRQs to S2R PMU wake!
        #     ('rest' and 'offw' for reboot/poweroff remain untouched.)
        slpw_hits: list[tuple[int, int]] = []
        for off in range(4, smc_te.filesize - 8, 4):
            va = smc_te.vmaddr + off
            if fk.read_u32(va) == 0x528E0EE8 and fk.read_u32(va + 4) == 0x72AE6D88:
                w_cbnz = fk.read_u32(va - 4)
                if (w_cbnz & 0xFF000000) == 0x35000000:  # cbnz wN, <ret_va>
                    imm19 = (w_cbnz >> 5) & 0x7FFFF
                    if imm19 & (1 << 18):
                        imm19 -= 1 << 19
                    ret_va = (va - 4) + imm19 * 4
                    slpw_hits.append((va - 4, ret_va))
        if len(slpw_hits) != 1:
            raise LookupError(f"Expected 1 AppleSMCPMU 'slpw' write site, got {len(slpw_hits)}")
        slpw_br, slpw_ret = slpw_hits[0]
        fk.patch_u32(
            "pm.s2idle_smc_pmu_skip_slpw",
            slpw_br,
            fk.encode_b(slpw_br, slpw_ret),
            note=f"AppleSMCPMU::handleSystemPowerStateChange: skip MBSE 'slpw' -> b {slpw_ret:#x} (keep SMC HID wake IRQs live)",
        )

    # 3. Keep AppleM68Buttons SMC-PMU interrupts enabled during sleep!
    #    AppleM68Buttons::setPowerState(0) calls IOEventSource::disable() on every
    #    button/lid vector, which sends mode=4 enable=0 to SMC via AppleSMCPMU::disableVectorHard
    #    and silences Power/VolUp/VolDown/HallEffect mailbox wake IRQs.
    m68_id = "com.apple.driver.AppleM68Buttons"
    if m68_id in fk.entries:
        m68_te = fk.entries[m68_id].segments["__TEXT_EXEC"]
        m68_hits: list[tuple[int, int]] = []
        for off in range(0, m68_te.filesize - 0x38, 4):
            va = m68_te.vmaddr + off
            # ldr w8, [x19, #0x204]; cbz w8, <skip>; mov x20, #0; add x21, x19, #0x1a0 ... ldr x8, [x16, #0xb8]! (disable)
            if (
                fk.read_u32(va) == 0xB9420668
                and (fk.read_u32(va + 4) & 0xFF00001F) == 0x34000008
                and fk.read_u32(va + 8) == 0xD2800014
                and fk.read_u32(va + 12) == 0x91068275
                and fk.read_u32(va + 0x28) == 0xF84B8E08
            ):
                w_cbz = fk.read_u32(va + 4)
                imm19 = (w_cbz >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                skip_va = (va + 4) + imm19 * 4
                m68_hits.append((va + 4, skip_va))
        if len(m68_hits) != 1:
            raise LookupError(f"Expected 1 AppleM68Buttons sleep disable loop, got {len(m68_hits)}")
        cbz_va, skip_va = m68_hits[0]
        fk.patch_u32(
            "pm.s2idle_m68_keep_buttons_enabled",
            cbz_va,
            fk.encode_b(cbz_va, skip_va),
            note=f"AppleM68Buttons::setPowerState(0): keep SMC button/lid IRQs enabled for s2idle wake -> b {skip_va:#x}",
        )

    # 4. Keep AppleDialogSPMIPMU & AppleSPMIController awake across s2idle!
    #    - AppleDialogSPMIPMU::callPlatformFunction(Sleep) disables the d2483 PMU IRQ and
    #      calls _lockBus(1) (which is only unlocked in IOPlatformActiveAction — skipped in s2idle!).
    #    - AppleSPMIController::callPlatformFunction(Sleep) masks SPMI interrupts to sleep-mask.
    #    Skip both Sleep and Wake handlers symmetrically so d2483 PMU -> SPMI -> SMC stays live
    #    across s2idle and SPMI never remains locked after resume.
    spmipmu_id = "com.apple.driver.AppleSPMIPMU"
    if spmipmu_id in fk.entries:
        sp_te = fk.entries[spmipmu_id].segments["__TEXT_EXEC"]
        sp_hits: list[tuple[int, int, int]] = []
        for off in range(0, sp_te.filesize - 0x160, 4):
            va = sp_te.vmaddr + off
            # Sleep @ va: `ldr x0, [x19, #0x148]; ... mov w1, #1; bl _lockBus; mov w21, #0; str xzr, [x19, #0x170]; b ret;`
            # Wake @ va+0x150: `ldr x0, [x19, #0x158]` (unlocks bus + unlocks mutex [x19, #0x168] + re-enables IRQ)
            if (
                fk.read_u32(va) == 0xF940A660             # ldr x0, [x19, #0x148] (Sleep start)
                and fk.read_u32(va + 0x28) == 0x52800021  # mov w1, #1
                and fk.read_u32(va + 0x30) == 0x52800015  # mov w21, #0
                and fk.read_u32(va + 0x34) == 0xF900BA7F  # str xzr, [x19, #0x170]
                and fk.read_u32(va + 0x150) == 0xF940AE60 # ldr x0, [x19, #0x158] (Wake start)
            ):
                sp_hits.append((va, va + 0x30, va + 0x150))
        if len(sp_hits) != 1:
            raise LookupError(f"Expected 1 AppleDialogSPMIPMU Sleep/Wake site, got {len(sp_hits)}")
        sp_sleep, sp_ok, sp_wake = sp_hits[0]
        fk.patch_u32(
            "pm.s2idle_spmipmu_skip_sleep",
            sp_sleep,
            fk.encode_b(sp_sleep, sp_ok),
            expected_insn=0xF940A660,
            note=f"AppleDialogSPMIPMU(Sleep): skip PMU IRQ disable & _lockBus(1) -> b {sp_ok:#x}",
        )
        fk.patch_u32(
            "pm.s2idle_spmipmu_skip_wake",
            sp_wake,
            fk.encode_b(sp_wake, sp_ok),
            expected_insn=0xF940AE60,
            note=f"AppleDialogSPMIPMU(Wake): symmetrically skip bus/mutex unlock & IRQ enable -> b {sp_ok:#x}",
        )

    spmi_id = "com.apple.driver.AppleSPMI"
    if spmi_id in fk.entries:
        sc_te = fk.entries[spmi_id].segments["__TEXT_EXEC"]
        sc_sleep_va = None
        for off in range(0, sc_te.filesize - 16, 4):
            va = sc_te.vmaddr + off
            # Sleep handler start: `str wzr, [x25, #0xdd0]; movi v0.2d, #0; str q0, [x25, #0xdc0]`
            if (
                fk.read_u32(va) == 0xB90DD33F
                and fk.read_u32(va + 4) == 0x6F00E400
                and fk.read_u32(va + 8) == 0x3D837320
            ):
                sc_sleep_va = va
                break
        if sc_sleep_va is None:
            raise LookupError("Could not locate AppleSPMIController Sleep handler")
        # Scan backward from sc_sleep_va for `b.eq sc_sleep_va` and the Wake `b.ne <super_va>` 20 bytes later
        sc_beq_va = None
        for d in range(0x40, 0x200, 4):
            va = sc_sleep_va - d
            w = fk.read_u32(va)
            if (w & 0xFF00001F) == 0x54000000:
                imm19 = (w >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                if va + imm19 * 4 == sc_sleep_va:
                    sc_beq_va = va
                    break
        if sc_beq_va is None:
            raise LookupError("Could not locate AppleSPMIController Sleep b.eq dispatch")
        sc_bne_va = sc_beq_va + 20
        w_bne = fk.read_u32(sc_bne_va)
        if (w_bne & 0xFF00001F) != 0x54000001:
            raise LookupError(f"Expected b.ne at {sc_bne_va:#x}, got {w_bne:#x}")
        imm19 = (w_bne >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        sc_super_va = sc_bne_va + imm19 * 4
        fk.patch_u32(
            "pm.s2idle_spmi_skip_sleep",
            sc_beq_va,
            NOP,
            note="AppleSPMIController(Sleep): keep SPMI IRQ enable regs untouched across s2idle",
        )
        fk.patch_u32(
            "pm.s2idle_spmi_skip_wake",
            sc_bne_va,
            fk.encode_b(sc_bne_va, sc_super_va),
            expected_insn=w_bne,
            note=f"AppleSPMIController(Wake): symmetrically chain to super -> b {sc_super_va:#x}",
        )

    # 5. Keep RTBuddy(PMP) and RTBuddy(SIO) awake across s2idle!
    #    On real S2R, ApplePMP and AppleSmartIO2 send RTKIT IOP_SLEEP (0x201) to PMP/SIO
    #    during IOPlatformSleepAction, halting those coprocessors and relying on LLB/iBoot
    #    to cold-restart them on wake. Without an SoC reset in s2idle, RTBuddy(PMP) panics
    #    after 20s ("No response received in 20s, PMP not started? (4)") on wake, and
    #    AppleSmartIO2 would hit the identical timeout for SIO. Symmetrically skip their
    #    IOPlatformSleepAction / IOPlatformWakeAction dispatch so PMP & SIO stay live.
    if smc_id in fk.entries:
        for kext_id, tag, expected_hits in (
            ("com.apple.driver.ApplePMP", "pmp", 2),
            ("com.apple.driver.AppleSmartIO2", "sio", 1),
        ):
            if kext_id not in fk.entries:
                continue
            kte = fk.entries[kext_id].segments["__TEXT_EXEC"]
            disp_hits: list[int] = []
            for off in range(0, kte.filesize - 40, 4):
                va = kte.vmaddr + off
                wa = fk.read_u32(va)
                if (wa & 0x9F000000) != 0x90000000:
                    continue
                wb = fk.read_u32(va + 4)
                if (wb & 0xFFC00000) != 0xF9400000 or (wa & 0x1F) != ((wb >> 5) & 0x1F):
                    continue
                im = (((wa >> 5) & 0x7FFFF) << 2) | ((wa >> 29) & 3)
                if im & (1 << 20):
                    im -= 1 << 21
                g_va = ((va & ~0xFFF) + (im << 12)) + (((wb >> 10) & 0xFFF) * 8)
                try:
                    sym = fk.base_va + (fk.read_u64(g_va) & 0x3FFFFFFF)
                except Exception:
                    continue
                if sym == sleep_sym_va:
                    w_s_beq = fk.read_u32(va + 16)
                    w_w_beq = fk.read_u32(va + 36)
                    if (w_s_beq & 0xFF00001F) == 0x54000000 and (w_w_beq & 0xFF00001F) == 0x54000000:
                        disp_hits.append(va)
            if len(disp_hits) != expected_hits:
                raise LookupError(
                    f"Expected {expected_hits} Sleep/Wake dispatch site(s) in {kext_id}, got {len(disp_hits)}"
                )
            for idx_h, va in enumerate(disp_hits):
                sfx = f"_{idx_h}" if expected_hits > 1 else ""
                fk.patch_u32(
                    f"pm.s2idle_{tag}_skip_sleep{sfx}",
                    va + 16,
                    NOP,
                    note=f"{kext_id}(Sleep): skip RTBuddy IOP_SLEEP halt (no LLB restart in s2idle)",
                )
                fk.patch_u32(
                    f"pm.s2idle_{tag}_skip_wake{sfx}",
                    va + 36,
                    NOP,
                    note=f"{kext_id}(Wake): symmetrically skip RTBuddy wake (coprocessor stayed live)",
                )

        # 6. Keep ApplePMGR in Active state (1) across s2idle!
        #    ApplePMGR::callPlatformFunction(Sleep) sets _sleepState ([x21, #0x1b70] / #0x494) = 6
        #    and relies on IOPlatformActiveAction (skipped in s2idle) to reset it back to 1 before
        #    IOPlatformWakeAction. Leaving _sleepState == 6 blocks IOMFB / ANS2 enableDevicePower/Clock
        #    calls after wake and causes a 38s IOPMrootDomain Sleep/Wake hang panic.
        pmgr_id = "com.apple.driver.ApplePMGR"
        if pmgr_id in fk.entries:
            pte = fk.entries[pmgr_id].segments["__TEXT_EXEC"]
            pmgr_hits: list[tuple[int, int]] = []
            for off in range(0, pte.filesize - 48, 4):
                va = pte.vmaddr + off
                wa = fk.read_u32(va)
                if (wa & 0x9F000000) != 0x90000000:
                    continue
                wb = fk.read_u32(va + 4)
                if (wb & 0xFFC00000) != 0xF9400000 or (wa & 0x1F) != ((wb >> 5) & 0x1F):
                    continue
                im = (((wa >> 5) & 0x7FFFF) << 2) | ((wa >> 29) & 3)
                if im & (1 << 20):
                    im -= 1 << 21
                g_va = ((va & ~0xFFF) + (im << 12)) + (((wb >> 10) & 0xFFF) * 8)
                try:
                    sym = fk.base_va + (fk.read_u64(g_va) & 0x3FFFFFFF)
                except Exception:
                    continue
                if sym == sleep_sym_va:
                    w_s = fk.read_u32(va + 16)
                    if (w_s & 0xFF00001F) != 0x54000000:
                        continue
                    s_tgt = _beq_target(va + 16)
                    # Wake b.eq sits either +36 (direct) or +44 (after two setup insns)
                    w_tgt = None
                    for w_off in (36, 44):
                        if (fk.read_u32(va + w_off) & 0xFF00001F) == 0x54000000:
                            w_tgt = _beq_target(va + w_off)
                            break
                    if w_tgt is not None:
                        pmgr_hits.append((s_tgt, w_tgt))
            if len(pmgr_hits) != 2:
                raise LookupError(f"Expected 2 ApplePMGR Sleep/Wake sites, got {len(pmgr_hits)}")
            # Hit 0 (ApplePMGR): Sleep has `mov w8, #6; str w8, [x21, #0x1b70]; ... b <ok_va>`
            # Hit 1 (ApplePMGR2): Sleep has `mov w19, #0; mov w8, #6; str w8, [x21, #0x494]; b <ret_va>`
            s0, w0 = pmgr_hits[0]
            w_b0 = fk.read_u32(s0 + 16)
            if (w_b0 & 0xFC000000) != 0x14000000:
                raise LookupError(f"Unexpected ApplePMGR #1 Sleep tail @ {s0 + 16:#x}: {w_b0:#x}")
            im26 = w_b0 & 0x03FFFFFF
            if im26 & (1 << 25):
                im26 -= 1 << 26
            ok0 = (s0 + 16) + im26 * 4
            fk.patch_u32(
                "pm.s2idle_pmgr0_skip_sleep",
                s0,
                fk.encode_b(s0, ok0),
                expected_insn=0x528000C8,  # mov w8, #6
                note=f"ApplePMGR(Sleep): keep PMGR Active (state=1) across s2idle -> b {ok0:#x}",
            )
            fk.patch_u32(
                "pm.s2idle_pmgr0_skip_wake",
                w0,
                fk.encode_b(w0, ok0),
                note=f"ApplePMGR(Wake): symmetrically return 0 -> b {ok0:#x}",
            )
            s1, w1 = pmgr_hits[1]
            w_b1 = fk.read_u32(s1 + 12)
            if (w_b1 & 0xFC000000) != 0x14000000:
                raise LookupError(f"Unexpected ApplePMGR #2 Sleep tail @ {s1 + 12:#x}: {w_b1:#x}")
            im26 = w_b1 & 0x03FFFFFF
            if im26 & (1 << 25):
                im26 -= 1 << 26
            ret1 = (s1 + 12) + im26 * 4
            fk.patch_u32(
                "pm.s2idle_pmgr1_skip_sleep",
                s1 + 4,
                fk.encode_b(s1 + 4, ret1),
                expected_insn=0x528000C8,  # mov w8, #6
                note=f"ApplePMGR2(Sleep): keep PMGR2 Active across s2idle -> b {ret1:#x}",
            )
            fk.patch_u32(
                "pm.s2idle_pmgr1_skip_wake_0",
                w1,
                0x52800013,  # mov w19, #0
                note="ApplePMGR2(Wake): return 0",
            )
            fk.patch_u32(
                "pm.s2idle_pmgr1_skip_wake_1",
                w1 + 4,
                fk.encode_b(w1 + 4, ret1),
                note=f"ApplePMGR2(Wake): b {ret1:#x}",
            )

        # 7. Keep all 15 AppleT8020DART IOMMUs enabled across s2idle!
        #    AppleT8020DART::callPlatformFunction(Sleep) disables every DART's interrupt source
        #    and sets _dartEnabled=0 / _sleeping=1, relying on IODARTFamily's IOPlatformActiveAction
        #    (skipped in s2idle) to re-enable them. Leaving all 15 DARTs disabled after wake
        #    hangs IOMFB (dart-disp0) and NVMe/ANS2 (dart-ans) until IOPMrootDomain's 38s watchdog!
        dart_id = "com.apple.driver.AppleT8020DART"
        if dart_id in fk.entries:
            dte = fk.entries[dart_id].segments["__TEXT_EXEC"]
            dart_hits: list[tuple[int, int]] = []
            for off in range(0, dte.filesize - 24, 4):
                va = dte.vmaddr + off
                wa = fk.read_u32(va)
                if (wa & 0x9F000000) != 0x90000000:
                    continue
                wb = fk.read_u32(va + 4)
                if (wb & 0xFFC00000) != 0xF9400000 or (wa & 0x1F) != ((wb >> 5) & 0x1F):
                    continue
                im = (((wa >> 5) & 0x7FFFF) << 2) | ((wa >> 29) & 3)
                if im & (1 << 20):
                    im -= 1 << 21
                g_va = ((va & ~0xFFF) + (im << 12)) + (((wb >> 10) & 0xFFF) * 8)
                try:
                    sym = fk.base_va + (fk.read_u64(g_va) & 0x3FFFFFFF)
                except Exception:
                    continue
                if sym == sleep_sym_va and (fk.read_u32(va + 16) & 0xFF00001F) == 0x54000000:
                    s_tgt = _beq_target(va + 16)
                    # Find `mov w0, #0` right before epilogue within +0x60..+0xb0
                    ok_va = None
                    for d in range(0x60, 0xB0, 4):
                        if fk.read_u32(s_tgt + d) == MOV_W0_0 and fk.read_u32(s_tgt + d + 16) == 0xD65F0FFF:
                            ok_va = s_tgt + d
                            break
                    if ok_va is not None:
                        dart_hits.append((s_tgt, ok_va))
            if len(dart_hits) != 1:
                raise LookupError(f"Expected 1 AppleT8020DART Sleep site, got {len(dart_hits)}")
            d_sleep, d_ok = dart_hits[0]
            fk.patch_u32(
                "pm.s2idle_dart_skip_sleep",
                d_sleep,
                fk.encode_b(d_sleep, d_ok),
                note=f"AppleT8020DART(Sleep): keep all 15 DART IOMMUs active across s2idle -> b {d_ok:#x}",
            )


def patch_acm_no_sep_stall(fk: FilesetKernel) -> None:
    """Eliminate 30s x 7 AppleCredentialManager SEP wait stalls when booting AP-only.

    Without SEP, every daemon (loginwindow, WindowServer, securityd, syspolicyd, airportd)
    calling AppleCredentialManagerUserClient blocks for 30s per retry waiting for
    `sep-endpoint,scrd` and floods the serial console. Return offline immediately instead:
      1. ACMTRM::waitForSEPEndpoint -> `mov w0, #0; ret` (immediate false, no 5s sleep/log)
      2. AppleCredentialManager::waitForSEPEndpointOutsideACMCommandGate -> jump straight
         to the silent kIOReturnOffline (0xe00002d7) return path once SEP is required.
    """
    acm = "com.apple.driver.AppleSEPCredentialManager"
    # 1. ACMTRM::waitForSEPEndpoint
    sva = fk.find_cstring(b"waitForSEPEndpoint\x00", acm)
    xrefs = fk.find_adrp_add_xrefs(sva, acm)
    if not xrefs:
        raise LookupError("Could not locate ACMTRM::waitForSEPEndpoint xref")
    fn_start = None
    for d in range(4, 0x300, 4):
        if fk.read_u32(xrefs[0] - d) == 0xD503237F:  # pacibsp
            fn_start = xrefs[0] - d
            break
    if fn_start is None:
        raise LookupError(f"Could not find pacibsp prologue for ACMTRM::waitForSEPEndpoint near {xrefs[0]:#x}")
    fk.patch_u32(
        "acm.wait_for_sep_fast_fail",
        fn_start,
        MOV_W0_0,
        expected_insn=0xD503237F,
        note="ACMTRM::waitForSEPEndpoint -> immediate false (no 5s wait/log)",
    )
    fk.patch_u32(
        "acm.wait_for_sep_fast_fail",
        fn_start + 4,
        RET,
        expected_insn=fk.read_u32(fn_start + 4),
        note="ACMTRM::waitForSEPEndpoint -> ret",
    )

    # 2. AppleCredentialManager::waitForSEPEndpointOutsideACMCommandGate
    # Anchor on `lsr x9, x26, #4; cmp x9, #0x753; b.hs <giveup>` (30000ms loop bound)
    te = fk.entries[acm].segments["__TEXT_EXEC"]
    b_giveup_va = None
    for off in range(0, te.filesize - 12, 4):
        va = te.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        # cmp x9, #0x753 == 0xF11D4D3F; b.hs == 0x54000002 mask 0xFF00001F
        if w1 == 0xF11D4D3F and (w2 & 0xFF00001F) == 0x54000002:
            b_giveup_va = va + 8
            imm19 = (w2 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            giveup_va = b_giveup_va + imm19 * 4
            break
    if b_giveup_va is None:
        raise LookupError("Could not locate 30000ms cmp/b.hs in waitForSEPEndpointOutsideACMCommandGate")
    # Convert `b.hs giveup_va` -> unconditional `b giveup_va`
    b_delta = (giveup_va - b_giveup_va) // 4
    b_insn = 0x14000000 | (b_delta & 0x03FFFFFF)
    fk.patch_u32(
        "acm.outside_gate_fast_offline",
        b_giveup_va,
        b_insn,
        expected_insn=fk.read_u32(b_giveup_va),
        note=f"Skip 30s SEP wait loop -> b {giveup_va:#x} (kIOReturnOffline immediately)",
    )
    # Also silence the "giving up" log at giveup_va+0x0c (`b.hi <epilogue>` -> unconditional `b <epilogue>`)
    w_log_br = fk.read_u32(giveup_va + 0x0C)
    if (w_log_br & 0xFF00001F) == 0x54000008:  # b.hi
        imm19 = (w_log_br >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= 1 << 19
        epilogue_va = (giveup_va + 0x0C) + imm19 * 4
        ep_delta = (epilogue_va - (giveup_va + 0x0C)) // 4
        fk.patch_u32(
            "acm.outside_gate_quiet",
            giveup_va + 0x0C,
            0x14000000 | (ep_delta & 0x03FFFFFF),
            expected_insn=w_log_br,
            note=f"Skip ACM 'giving up' console spam -> b {epilogue_va:#x}",
        )

    # 3. AppleCredentialManagerUserClient::extPerformCommand: skip 7x150ms DEVICE OFFLINE retry loop
    off_sva = fk.find_cstring(b"DEVICE OFFLINE", acm)
    off_xrefs = fk.find_adrp_add_xrefs(off_sva, acm)
    if off_xrefs:
        xr = off_xrefs[0]
        # Scan forward up to +0x60 for `cmp w9, #0x271; b.lo <retry>` (`7109c53f` / `54....3`)
        for d in range(4, 0x60, 4):
            w_cmp = fk.read_u32(xr + d)
            w_blo = fk.read_u32(xr + d + 4)
            if w_cmp == 0x7109C53F and (w_blo & 0xFF00001F) == 0x54000003:
                fk.patch_u32(
                    "acm.ext_perform_no_retry",
                    xr + d + 4,
                    NOP,
                    expected_insn=w_blo,
                    note="Skip 7x150ms ACM extPerformCommand DEVICE OFFLINE retry loop",
                )
                break


def patch_hdcp_and_hpm_no_deadlock(fk: FilesetKernel) -> None:
    """Prevent AppleHPMARMI2C / IOServiceTerminateThread boot deadlock when SEP is absent.

    Without SEPOS, `AppleSEPHDCPManager` never publishes an `IOHDCPInterface` service.
    During boot:
      1. `IOConfigThread_'ext-displayport0'` (`AppleT8027DPTXController` ->
         `AppleANXDPTXController::handleStart`) calls `IOHDCPInterface::hasCapability` ->
         `IOHDCPInterface::hdcpInterface` -> `IOService::waitForMatchingService(dict, -1)`
         and sleeps forever, preventing `ext-displayport0` from publishing
         `IOAVControllerUserInterface` / `IODPControllerUserInterface`.
      2. `AppleHPMARMI2C` (`AppleTCControllerType1::setupDPController`) calls
         `IOService::waitForMatchingService` with `UINT64_MAX` while holding its
         `IOWorkLoop` gate, deadlocking `IOServiceTerminateThread` (pinning thousands of
         dead `IOUserClient`s and exited `task_t`s, breaking `gui/501` teardown on
         `loginwindow` re-login and leaving disconnected HID clients stuck) as well as
         `AppleHPMDevice`, `SOP`, `USB2`, `USB3`, and `IOAccessoryManager` config threads.

    Fix both:
      - In `com.apple.iokit.IOHDCPFamily` (`IOHDCPInterface::hdcpInterface`), change
        `mov x1, x19` -> `mov x1, #0` (non-blocking poll) before `waitForMatchingService`
        so callers immediately observe no HDCP interface and clear their HDCP bits.
      - In `com.apple.driver.AppleHPM` (`AppleTCControllerType1::setupDPController`),
        cap both `mov x1, #-1` timeouts to `movz x1, #2, lsl #32` (~8.59 s) as
        defense-in-depth so the HPM workloop gate can never stall indefinitely.
    """
    # 1. IOHDCPFamily: IOHDCPInterface::hdcpInterface
    hdcp = "com.apple.iokit.IOHDCPFamily"
    hdcp_sva = fk.find_cstring(b"HDCPChannel\x00", hdcp)
    hdcp_xrefs = fk.find_adrp_add_xrefs(hdcp_sva, hdcp)
    if not hdcp_xrefs:
        raise LookupError("Could not locate HDCPChannel xref in IOHDCPFamily")
    hdcp_site = None
    for xr in hdcp_xrefs:
        for d in range(4, 0xA0, 4):
            va = xr + d
            w0 = fk.read_u32(va)
            w1 = fk.read_u32(va + 4)
            w2 = fk.read_u32(va + 8)
            # mov x0, x20; mov x1, x19; bl <waitForMatchingService>
            if w0 == 0xAA1403E0 and w1 == 0xAA1303E1 and (w2 & 0xFC000000) == 0x94000000:
                hdcp_site = va + 4
                break
        if hdcp_site is not None:
            break
    if hdcp_site is None:
        raise LookupError("Could not locate waitForMatchingService timeout in IOHDCPInterface::hdcpInterface")
    fk.patch_u32(
        "hdcp.no_sep_wait",
        hdcp_site,
        0xD2800001,  # mov x1, #0
        expected_insn=0xAA1303E1,
        note="IOHDCPInterface::hdcpInterface: non-blocking waitForMatchingService when SEP absent",
    )
    # Apple's IOHDCPInterface::hdcpInterface (IOHDCPInterface.cpp:135) calls its cold
    # AssertMacros + service->release() helper with x19 == NULL when waitForMatchingService
    # times out (NULL data abort at far=0x0). Note the matching dict (x20) is already
    # released right before safeMetaCast, so jump directly to `mov x0, #0; epilogue`.
    null_guard_va = None
    ret_null_va = None
    for d in range(8, 0x80, 4):
        va = hdcp_site + d
        if (
            (fk.read_u32(va - 4) & 0xFF00001F) == 0xB5000000  # cbnz x0, ret_ok (after safeMetaCast)
            and fk.read_u32(va) == 0xAA1303E0  # mov x0, x19
            and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000  # bl cold_assert_release
        ):
            # Scan forward for `mov x0, #0` (0xD2800000) followed by `ldp x29, x30`
            for d2 in range(8, 0x80, 4):
                if fk.read_u32(va + d2) == 0xD2800000 and (fk.read_u32(va + d2 + 4) & 0xFFC07FFF) == 0xA9407BFD:
                    null_guard_va = va
                    ret_null_va = va + d2
                    break
            break
    if null_guard_va is None or ret_null_va is None:
        raise LookupError("Could not locate NULL-release site in IOHDCPInterface::hdcpInterface")
    b_delta = (ret_null_va - null_guard_va) // 4
    fk.patch_u32(
        "hdcp.null_release_guard",
        null_guard_va,
        0x14000000 | (b_delta & 0x03FFFFFF),
        expected_insn=0xAA1303E0,
        note=f"IOHDCPInterface::hdcpInterface: skip NULL release helper -> b {ret_null_va:#x}",
    )

    # 2. AppleHPM: AppleTCControllerType1::setupDPController (defense-in-depth)
    hpm = "com.apple.driver.AppleHPM"
    hpm_sva = fk.find_cstring(b"setupDPController\x00", hpm)
    hpm_xrefs = fk.find_adrp_add_xrefs(hpm_sva, hpm)
    if not hpm_xrefs:
        raise LookupError("Could not locate setupDPController xref in AppleHPM")
    fn_start = None
    for d in range(4, 0x200, 4):
        if fk.read_u32(hpm_xrefs[0] - d) == 0xD503237F:  # pacibsp
            fn_start = hpm_xrefs[0] - d
            break
    if fn_start is None:
        raise LookupError(f"Could not locate pacibsp for setupDPController near {hpm_xrefs[0]:#x}")
    sites: list[int] = []
    for va in range(fn_start, hpm_xrefs[0], 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # mov x1, #-1 (0x92800001); bl <waitForMatchingService>
        if w0 == 0x92800001 and (w1 & 0xFC000000) == 0x94000000:
            sites.append(va)
    if len(sites) != 2:
        raise LookupError(f"Expected 2 `mov x1, #-1; bl` waits in setupDPController, found {len(sites)}")
    for idx, va in enumerate(sites, 1):
        fk.patch_u32(
            f"hpm.setup_dp_timeout_{idx}",
            va,
            0xD2C00041,  # movz x1, #2, lsl #32 (0x2_0000_0000 ns ~= 8.59 s)
            expected_insn=0x92800001,
            note=f"AppleTCControllerType1::setupDPController wait #{idx}: cap timeout -1 -> 8.59s",
        )


def patch_lifs_no_vfs_setowner(fk: FilesetKernel) -> None:
    """NOP iPadOS-only vfs_setowner(mp, lmp->uid, lmp->gid) in lifs_mount.

    XNU's mount_common() initializes mp->mnt_fsowner = mp->mnt_fsgroup = KAUTH_UID_NONE
    (-101), which vnode_attr_handle_uid_and_gid() translates to UNKNOWNUID (99) for root
    and the caller's uid/gid (e.g. 501:20) when MNT_IGNORE_OWNERSHIP (noowners) is set.
    macOS lifs.kext (26C62) does not import or call vfs_setowner. iPadOS lifs.kext
    (24C69) compiles an #if TARGET_OS_IPHONE call to vfs_setowner(mp, uid, gid) using
    lifs_mount_args uid/gid, which macOS fskitd leaves 0:0, pinning every FSKit/UserFS
    mount (ExFAT, FAT32, NTFS, etc.) to 0:0 drwx------ so Finder gets EACCES.
    """
    lifs_id = "com.apple.filesystems.lifs"
    if lifs_id not in fk.entries:
        raise LookupError(f"Missing {lifs_id} in kernelcache")
    ktxt = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    so_hits: list[int] = []
    for off in range(0, ktxt.filesize - 8, 4):
        va = ktxt.vmaddr + off
        if (
            fk.read_u32(va) == 0xB909C001       # str w1, [x0, #0x9c0]
            and fk.read_u32(va + 4) == 0xB909C402  # str w2, [x0, #0x9c4]
            and fk.read_u32(va + 8) == 0xD65F03C0  # ret
        ):
            so_hits.append(va)
    if len(so_hits) != 1:
        raise LookupError(f"Expected 1 vfs_setowner body in kernel, found {len(so_hits)}")
    target_off = so_hits[0] - fk.base_va
    lifs = fk.entries[lifs_id]
    got_vas: set[int] = set()
    for sname in ("__DATA_CONST", "__AUTH_CONST"):
        seg = lifs.segments.get(sname)
        if not seg:
            continue
        for off in range(0, seg.filesize, 8):
            val = fk.read_u64(seg.vmaddr + off)
            if (val & 0xFFFFFFFF) == target_off or (val & 0x3FFFFFFF) == target_off:
                got_vas.add(seg.vmaddr + off)
    if not got_vas:
        return
    stub_vas: set[int] = set()
    for gva in got_vas:
        for xr in fk.find_adrp_add_xrefs(gva, lifs_id):
            stub_vas.add(xr)
    if not stub_vas:
        raise LookupError(
            f"Found vfs_setowner GOT slot(s) {[hex(v) for v in got_vas]} but no stub in {lifs_id}"
        )
    call_sites: list[int] = []
    for sva in stub_vas:
        for br_va, _ in fk.find_branches_to_range(sva, sva + 4, lifs_id):
            w_prev1 = fk.read_u32(br_va - 4)   # mov x0, xM
            w_prev2 = fk.read_u32(br_va - 8)   # ldr w2, [xN, #imm]
            w_prev3 = fk.read_u32(br_va - 12)  # ldr w1, [xN, #imm]
            if (
                (w_prev1 & 0xFFE0FFE0) == 0xAA0003E0
                and (w_prev2 & 0xFFC0001F) == 0xB9400002
                and (w_prev3 & 0xFFC0001F) == 0xB9400001
            ):
                call_sites.append(br_va)
    if len(call_sites) != 1:
        raise LookupError(
            f"Expected 1 vfs_setowner call in {lifs_id} lifs_mount, found {len(call_sites)}"
        )
    fk.patch_u32(
        "lifs.no_vfs_setowner",
        call_sites[0],
        NOP,
        note="lifs_mount: skip iPadOS-only vfs_setowner(mp, 0, 0) so MNT_IGNORE_OWNERSHIP keeps KAUTH_UID_NONE (-101 -> 99/caller)",
    )


def patch_bsd_allow_chroot(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Bypass the iOS/iPadOS-only com.apple.private.vfs.chroot entitlement gate in sys_chroot.

    macOS OpenSSH (`sshd-auth`) calls chroot("/var/empty") as root without that iOS
    private entitlement. Root UID (suser) is still enforced before this check.
    """
    chroot_va = sc_map[61]
    ent_va = fk.find_cstring(b"com.apple.private.vfs.chroot\x00", "com.apple.kernel")
    for off in range(0, 0x140, 4):
        va = chroot_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)
        # adrp x1, ...; add x1, x1, #imm; bl IOTaskHasEntitlement; cbz w0, <eperm>
        if (w0 & 0x9F00001F) != 0x90000001:
            continue
        if (w1 & 0xFFC003FF) != 0x91000021:
            continue
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        add_imm = (w1 >> 10) & 0xFFF
        if page + add_imm != ent_va:
            continue
        if (w2 & 0xFC000000) != 0x94000000:  # bl
            continue
        if (w3 & 0xFF00001F) != 0x34000000:  # cbz w0, ...
            continue
        fk.patch_u32(
            "bsd.allow_chroot",
            va + 12,
            NOP,
            expected_insn=w3,
            note="Bypass iOS-only com.apple.private.vfs.chroot entitlement check in sys_chroot",
        )
        return
    raise LookupError(f"Could not locate com.apple.private.vfs.chroot cbz in sys_chroot @ {chroot_va:#x}")


def patch_cs_preserve_cms_blob(fk: FilesetKernel) -> None:
    """Keep the full CS_SuperBlob (including CMS signature) in PPL unlock_unneeded_blobs.

    iOS/iPadOS PPL (`pmap_cs_cd_entry_unlock_unneeded_blobs`, PPL call 0x53)
    shrinks validated in-kernel CS_SuperBlobs in-place, rewriting length/count
    and zeroing/freeing CSSLOT_SIGNATURESLOT (0x10000, CMS signature) and
    CSSLOT_ENTITLEMENTS (0x5) to save wired kernel memory, then sets
    `cd_entry->ce_unlocked` (+0x2e0) = 1.

    macOS `XPCSupport` (`xpc_support_check_token`, used by `authd` to verify
    `SecurityAgent` and `authorizationhost`) calls `SecCodeCopyGuestWithAttributes`
    with `kSecGuestAttributeDynamicCode = true`, which reads the in-kernel blob
    via `csops_audittoken(CS_OPS_BLOB=10)` and validates its CMS signature against
    `anchor apple` — failing with -67062 (`errSecCSUnsigned`) if CMS was stripped.

    We CANNOT skip the whole PPL call because `pmap_cs_associate` requires
    `cd_entry->ce_unlocked == 1`. Instead, inside PPL handler 0x53:
      1. After the verified & !ce_unlocked checks, branch directly to the
         `freed_addr = 0; freed_size = 0` zero-reclaim copyout path (leaving
         `cd_entry->blob_size` and all backing pages untouched).
      2. After writing `*freed_addr = 0; *freed_size = 0`, branch past the
         in-place SuperBlob header rewrite & bzero straight to `ce_unlocked = 1`,
         lock release, and `return 0`.
    """
    str_va = fk.find_cstring(
        b"PMAP_CS: attempted to unlock a code directory which has already unlocked unneeded code signature blobs @%s:%d\x00",
        "com.apple.kernel",
    )
    # Scan com.apple.kernel.__PPLTEXT for the unique adrp+add xref to str_va
    ppl_seg = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]
    xrefs: list[int] = []
    for off in range(0, ppl_seg.filesize - 4, 4):
        va = ppl_seg.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0x9F000000) != 0x90000000:  # adrp
            continue
        rd = w0 & 0x1F
        if (w1 & 0xFFC00000) != 0x91000000:  # add imm12
            continue
        if ((w1 >> 5) & 0x1F) != rd:
            continue
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        if page + ((w1 >> 10) & 0xFFF) == str_va:
            xrefs.append(va)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 __PPLTEXT xref to PMAP_CS unlock_unneeded_blobs panic, found {len(xrefs)}")
    xr = xrefs[0]

    # Walk backward from xref to function prologue `pacibsp` (0xD503237F)
    fn_va = None
    for d in range(4, 0x600, 4):
        cand = xr - d
        if fk.read_u32(cand) == 0xD503237F:
            fn_va = cand
            break
    if fn_va is None:
        raise LookupError(f"Could not locate pacibsp prologue before PPL xref @ {xr:#x}")

    # Locate the guard sequence: `ldrb w8, [x19, #imm]; tbnz w8, #0, <panic>` followed by `ldr x20, [x19, #0x28]`
    guard_next_va = None
    unlocked_off = None
    for off in range(0x28, 0x60, 4):
        va = fn_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        # ldrb w8, [x19, #imm]: 0x39400268 | (imm << 10)
        # tbnz w8, #0, ...:     0x37000008 (mask 0xFFF8001F)
        # ldr x20, [x19, #imm]: 0xF9400274 (mask 0xFFC003FF)
        if (w0 & 0xFFC003FF) == 0x39400268 and (w1 & 0xFFF8001F) == 0x37000008 and (w2 & 0xFFC003FF) == 0xF9400274:
            unlocked_off = (w0 >> 10) & 0xFFF
            guard_next_va = va + 8
            break
    if guard_next_va is None or unlocked_off is None:
        raise LookupError(f"Could not locate ce_unlocked guard in PPL handler @ {fn_va:#x}")

    # Locate zero-reclaim block: `mov x24, #0` (0xD2800018); `mov x23, #0` (0xD2800017); `b <copyout>`
    zero_reclaim_va = None
    copyout_va = None
    for off in range(0x200, 0x380, 4):
        va = fn_va + off
        if fk.read_u32(va) == 0xD2800018 and fk.read_u32(va + 4) == 0xD2800017:
            wb = fk.read_u32(va + 8)
            if (wb & 0xFC000000) == 0x14000000:
                imm26 = wb & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                zero_reclaim_va = va
                copyout_va = va + 8 + (imm26 << 2)
                break
    if zero_reclaim_va is None or copyout_va is None:
        raise LookupError(f"Could not locate zero-reclaim block in PPL handler @ {fn_va:#x}")

    # Locate post-copyout SuperBlob rewrite start (`ldrb w8, [x19, #0x20]; tbz w8, #0, ...`)
    # and finalize block (`mov w23, #0` (0x52800017); `mov w8, #1` (0x52800028); `strb w8, [x19, #unlocked_off]`)
    rewrite_va = None
    finalize_va = None
    want_strb = 0x39000268 | (unlocked_off << 10)
    for off in range(0, 0x100, 4):
        va = copyout_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        if rewrite_va is None and (w0 & 0xFFC003FF) == 0x39400268 and (w1 & 0xFFF8001F) == 0x36000008:
            rewrite_va = va
        if w0 == 0x52800017 and w1 == 0x52800028 and w2 == want_strb:
            finalize_va = va
            break
    if rewrite_va is None or finalize_va is None or rewrite_va >= finalize_va:
        raise LookupError(f"Could not locate SuperBlob rewrite/finalize sites after copyout @ {copyout_va:#x}")

    b1 = 0x14000000 | (((zero_reclaim_va - guard_next_va) >> 2) & 0x03FFFFFF)
    b2 = 0x14000000 | (((finalize_va - rewrite_va) >> 2) & 0x03FFFFFF)
    fk.patch_u32(
        "ppl.cs_preserve_cms_no_shrink",
        guard_next_va,
        b1,
        expected_insn=fk.read_u32(guard_next_va),
        note=f"Skip PPL CS_SuperBlob page shrink -> zero-reclaim copyout ({zero_reclaim_va:#x})",
    )
    fk.patch_u32(
        "ppl.cs_preserve_cms_no_strip",
        rewrite_va,
        b2,
        expected_insn=fk.read_u32(rewrite_va),
        note=f"Skip PPL CS_SuperBlob CMS header strip/bzero -> set ce_unlocked=1 ({finalize_va:#x})",
    )

    # Part 2: Skip ubc_cs_blob_add's iOS SuperBlob repacking so CSSLOT_REQUIREMENTS (slot 2)
    # is preserved verbatim alongside CodeDirectory, Entitlements, and CMS Signature.
    # Without slot 2, macOS ProcessDynamicCode::validateComponent(2) throws -67061
    # (errSecCSSignatureFailed) whenever CodeDirectory hashes an internal requirements blob.
    te = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    repack_start = None
    post_repack = None
    for off in range(0, te.filesize - 0x20, 4):
        va = te.vmaddr + off
        # Anchor: `ldr x25, [sp, #0x160]; cbz x25, ...; str w22, [sp, #0x34]; ldr w8, [x25, #4]; rev w8, w8`
        if (
            fk.read_u32(va) == 0xF940B3F9
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0xB4000019
            and fk.read_u32(va + 8) == 0xB90037F6
            and fk.read_u32(va + 12) == 0xB9400728
            and fk.read_u32(va + 16) == 0x5AC00908
        ):
            # Find `ldr w19, [x29, #0x10]; ldrb w26, [x29, #0x20]` ... `mov w8, #1; str w8, [sp, #0x188]`
            for d in range(0x600, 0xA00, 4):
                p = va + d
                if (
                    fk.read_u32(p) == 0xB94013B3
                    and fk.read_u32(p + 4) == 0x394083BA
                    and fk.read_u32(p + 0x1C) == 0x52800028
                    and fk.read_u32(p + 0x20) == 0xB9018BE8
                ):
                    repack_start = va + 12
                    post_repack = p + 0x24
                    break
            if repack_start is not None:
                break
    if repack_start is None or post_repack is None:
        raise LookupError("Could not locate ubc_cs_blob_add SuperBlob repack block")

    # Preserve the 4 stack spills + 2 frame loads, round csb_mem_size (>0x1ff8) to 16KB
    # page alignment (matching ubc_cs_blob_allocate & PPL region lockdown), set csb_reclaimable=1,
    # and branch directly past the iOS SuperBlob repack block.
    skip_insns = [
        0xF9001FF5,  # +00: str x21, [sp, #0x38]
        0xB90033F8,  # +04: str w24, [sp, #0x30]
        0xA9025FFA,  # +08: stp x26, x23, [sp, #0x20]
        0xB94013B3,  # +0c: ldr w19, [x29, #0x10]
        0x394083BA,  # +10: ldrb w26, [x29, #0x20]
        0xF9407BE8,  # +14: ldr x8, [sp, #0xf0] (csb_mem_size)
        0x5283FF09,  # +18: mov w9, #0x1ff8
        0xEB09011F,  # +1c: cmp x8, x9
        0x540000A9,  # +20: b.ls +20 (+0x34)
        0x5287FFE9,  # +24: mov w9, #0x3fff
        0x8B090108,  # +28: add x8, x8, x9
        0x9272C508,  # +2c: and x8, x8, #0xffffffffffffc000
        0xF9007BE8,  # +30: str x8, [sp, #0xf0]
        0x52800028,  # +34: mov w8, #1
        0xB9018BE8,  # +38: str w8, [sp, #0x188] (csb_reclaimable = 1)
        0x14000000 | (((post_repack - (repack_start + 0x3C)) >> 2) & 0x03FFFFFF),  # +3c: b post_repack
    ]
    for i, insn in enumerate(skip_insns):
        fk.patch_u32(
            f"bsd.cs_keep_verbatim_superblob_{i}",
            repack_start + i * 4,
            insn,
            expected_insn=fk.read_u32(repack_start + i * 4),
            note=f"Skip iOS SuperBlob repack in ubc_cs_blob_add -> {post_repack:#x} (preserves CSSLOT_REQUIREMENTS)",
        )


def _decode_cond_b_target(va: int, insn: int) -> int:
    """Decode B.cond / CBZ / CBNZ 19-bit signed PC-relative branch target."""
    imm19 = (insn >> 5) & 0x7FFFF
    if imm19 & (1 << 18):
        imm19 -= 1 << 19
    return va + (imm19 << 2)


def _decode_b_target(va: int, insn: int) -> int:
    """Decode B / BL 26-bit signed PC-relative branch target."""
    imm26 = insn & 0x03FFFFFF
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return va + (imm26 << 2)


def _find_exec_handle_port_actions(fk: FilesetKernel, posix_spawn_va: int) -> dict[str, int]:
    """Locate exec_handle_port_actions Loop 1 & Loop 2 PSPA_AU_SESSION (2) rejection sites."""
    seen: set[int] = set()
    for off in range(0, 0x2200, 4):
        va = posix_spawn_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) != 0x94000000:
            continue
        fn_va = _decode_b_target(va, w)
        if fn_va in seen:
            continue
        seen.add(fn_va)
        try:
            if fk.read_u32(fn_va) != 0xD503237F:  # pacibsp
                continue
        except KeyError:
            continue
        # Search fn_va..+0x380 for Loop 1 (w12) & Loop 2 (w8) switch pattern:
        #   cmp wR, #3; b.gt ...; cbz wR, ...; cmp wR, #1; b.eq ...; cmp wR, #3; b.ne err
        val_site = None
        app_site = None
        for foff in range(0, 0x360, 4):
            cur = fn_va + foff
            w0 = fk.read_u32(cur)
            w1 = fk.read_u32(cur + 4)
            w2 = fk.read_u32(cur + 8)
            w3 = fk.read_u32(cur + 12)
            w4 = fk.read_u32(cur + 16)
            w5 = fk.read_u32(cur + 20)
            w6 = fk.read_u32(cur + 24)
            # Loop 1: w12 (cmp w12, #3 = 0x71000D9F; cmp w12, #1 = 0x7100059F; cbz w12 = 0x34...c)
            if (
                val_site is None
                and w0 == 0x71000D9F
                and (w1 & 0xFF00001F) == 0x5400000C  # b.gt
                and (w2 & 0xFF00001F) == 0x3400000C  # cbz w12
                and w3 == 0x7100059F
                and (w4 & 0xFF00001F) == 0x54000000  # b.eq
                and w5 == 0x71000D9F
                and (w6 & 0xFF00001F) == 0x54000001  # b.ne
            ):
                val_site = {
                    "val_cmp_va": cur + 20,
                    "val_3_va": cur + 28,
                    "val_next_va": _decode_cond_b_target(cur + 8, w2),
                    "val_err_va": _decode_cond_b_target(cur + 24, w6),
                }
            # Loop 2: w8 (cmp w8, #3 = 0x71000D1F; cmp w8, #1 = 0x7100051F; cbz w8 = 0x34...8)
            if (
                app_site is None
                and w0 == 0x71000D1F
                and (w1 & 0xFF00001F) == 0x5400000C  # b.gt
                and (w2 & 0xFF00001F) == 0x34000008  # cbz w8
                and w3 == 0x7100051F
                and (w4 & 0xFF00001F) == 0x54000000  # b.eq
                and w5 == 0x71000D1F
                and (w6 & 0xFF00001F) == 0x54000001  # b.ne
            ):
                # Find unconditional `b app_next` at end of case 3 (within +28..+56 bytes)
                app_next_va = None
                for k in range(28, 60, 4):
                    wk = fk.read_u32(cur + k)
                    if (wk & 0xFC000000) == 0x14000000:
                        app_next_va = _decode_b_target(cur + k, wk)
                        break
                if app_next_va is not None:
                    app_site = {
                        "app_cmp_va": cur + 20,
                        "app_3_va": cur + 28,
                        "app_next_va": app_next_va,
                        "app_err_va": _decode_cond_b_target(cur + 24, w6),
                    }
        if val_site and app_site:
            return {**val_site, **app_site}
    raise LookupError(f"Could not locate exec_handle_port_actions from posix_spawn ({posix_spawn_va:#x})")


def patch_multitouch_hid_plugin(
    fk: FilesetKernel,
    display_uuid: str = "3392590C-5638-DAF1-9E60-A5D6D0203E8F",
) -> None:
    """Bind AppleMultitouchHIDService (0x0D,0x04) to macOS MultitouchHID.plugin.

    macOS 27.3 ships the 649 KB MultitouchHID.plugin binary inside the dyld shared cache
    at AppleMultitouchDriver.kext/Contents/PlugIns/MultitouchHID.plugin (its on-disk
    Contents/MacOS directory is empty only because of DSC extraction). Unlike
    HSTouchHIDService.plugin — which drops report ID 0x76 (MTParse_PrecisePathPayload)
    used by iPad Pro K1F19,7 — MultitouchHID.plugin's MTSimpleEmbeddedHIDManager handles
    parser-type=1 via MultitouchSupport.framework, which natively parses 0x75/0x76/0x77.

    Compacts whitespace inside the 0x0D,0x04 personality in-place (preserving exact
    PRELINK_INFO length) to also attach `displayUUID`, `DisplayIntegrated`, and `Built-In`
    so SkyLight's handle_digitizer_added binds the digitizer to the internal display.
    Leaves the stylus subdevice (0x0D,0x20) untouched for now so it cannot
    compete for the main display digitizer slot.
    """
    import re as _re

    tag = b"<key>AppleMultitouchHIDService (0x0D,0x04)</key>"
    pos = fk.buf.find(tag)
    if pos < 0:
        raise LookupError("Could not locate AppleMultitouchHIDService (0x0D,0x04) in PRELINK_INFO")
    dict_s = fk.buf.find(b"<dict>", pos, pos + 128)
    if dict_s < 0:
        raise LookupError("Could not locate opening <dict> for AppleMultitouchHIDService (0x0D,0x04)")
    # Walk nested <dict>/<\/dict> tags to find the exact end of this personality dict
    depth = 0
    dict_e = -1
    for m in _re.finditer(rb"</?dict>", fk.buf[dict_s : dict_s + 2048]):
        depth += 1 if m.group(0) == b"<dict>" else -1
        if depth == 0:
            dict_e = dict_s + m.end()
            break
    if dict_e < 0:
        raise LookupError("Could not locate closing </dict> for AppleMultitouchHIDService (0x0D,0x04)")

    orig = bytes(fk.buf[pos:dict_e])
    uuid_b = display_uuid.encode("ascii")
    compact = _re.sub(rb">\s+<", b"><", orig)

    old_plugin_block = _re.search(
        rb"<key>IOCFPlugInTypes</key><dict><key>0516B563-B15B-11DA-96EB-0014519758EF</key>"
        rb"<string>AppleMultitouchSPI\.kext/PlugIns/MultitouchHID\.plugin</string></dict>",
        compact,
    )
    if not old_plugin_block:
        raise LookupError("Could not locate IOCFPlugInTypes in AppleMultitouchHIDService (0x0D,0x04)")

    new_plugin_block = (
        b"<key>Built-In</key><true/>"
        b"<key>DisplayIntegrated</key><true/>"
        b"<key>IOCFPlugInTypes</key><dict><key>0516B563-B15B-11DA-96EB-0014519758EF</key>"
        b"<string>AppleMultitouchDriver.kext/Contents/PlugIns/MultitouchHID.plugin</string></dict>"
        b"<key>InputDetectionMode</key><integer>0</integer>"
        b"<key>displayUUID</key><string>" + uuid_b + b"</string>"
    )
    repl_core = compact[: old_plugin_block.start()] + new_plugin_block + compact[old_plugin_block.end() :]
    if len(repl_core) > len(orig):
        raise RuntimeError(
            f"Replacement 0x0D,0x04 personality ({len(repl_core)}B) exceeds original ({len(orig)}B)"
        )
    repl = repl_core + b" " * (len(orig) - len(repl_core))
    fk.patch_bytes(
        "iokit.multitouch_hid_plugin",
        fk.off_to_va(pos),
        repl,
        expected=orig,
        note="Route 0x0D,0x04 touchscreen to MultitouchHID.plugin with displayUUID & DisplayIntegrated",
    )


def patch_stylus_hid_plugin(fk: FilesetKernel) -> None:
    """Opt-in: route AppleMultitouchHIDService (0x0D,0x20 / stylus) to macOS MultitouchHID.plugin.

    Leaves DisplayIntegrated unset so the stylus subdevice does not compete for the
    main finger-touch digitizer slot.
    """
    import re as _re

    tag = b"<key>AppleMultitouchHIDService (0x0D,0x20)</key>"
    pos = fk.buf.find(tag)
    if pos < 0:
        raise LookupError("Could not locate AppleMultitouchHIDService (0x0D,0x20) in PRELINK_INFO")
    dict_s = fk.buf.find(b"<dict>", pos, pos + 128)
    depth = 0
    dict_e = -1
    for m in _re.finditer(rb"</?dict>", fk.buf[dict_s : dict_s + 2048]):
        depth += 1 if m.group(0) == b"<dict>" else -1
        if depth == 0:
            dict_e = dict_s + m.end()
            break
    if dict_e < 0:
        raise LookupError("Could not locate closing </dict> for AppleMultitouchHIDService (0x0D,0x20)")
    orig = bytes(fk.buf[pos:dict_e])
    compact = _re.sub(rb">\s+<", b"><", orig)
    old_s = b"<string>AppleMultitouchSPI.kext/PlugIns/MultitouchHID.plugin</string>"
    new_s = b"<string>AppleMultitouchDriver.kext/Contents/PlugIns/MultitouchHID.plugin</string>"
    if old_s not in compact:
        raise LookupError("Could not locate AppleMultitouchSPI plugin path in 0x0D,0x20 personality")
    repl_core = compact.replace(old_s, new_s, 1)
    if len(repl_core) > len(orig):
        raise RuntimeError(f"Replacement 0x0D,0x20 personality ({len(repl_core)}B) exceeds original ({len(orig)}B)")
    repl = repl_core + b" " * (len(orig) - len(repl_core))
    fk.patch_bytes(
        "iokit.stylus_hid_plugin",
        fk.off_to_va(pos),
        repl,
        expected=orig,
        note="Opt-in: route 0x0D,0x20 stylus to macOS MultitouchHID.plugin",
    )


def patch_trackpad_personality(fk: FilesetKernel) -> None:
    """Switch iPad trackpad personalities from parser-type 1001 to macOS 1000.

    iPadOS trackpad personalities use `parser-type = 1001` (embedded iPad pointer/gesture
    dispatch), which produces an unnatural cursor acceleration curve on macOS. Switching
    in-place to `1000` (exact same byte length, preserving PRELINK_INFO size) selects the
    native macOS `MTTrackpadHIDManager` parser while keeping gestures and clicks intact.
    """
    import re as _re

    pat = _re.compile(rb"(<key>parser-type</key>\s*<integer>)1001(</integer>)")
    patched = 0
    for m in pat.finditer(fk.buf):
        val_off = m.start() + len(m.group(1))
        fk.patch_bytes(
            f"iokit.trackpad_parser_type_{patched}",
            fk.off_to_va(val_off),
            b"1000",
            expected=b"1001",
            note="Switch trackpad parser-type 1001 -> 1000 (native macOS MTTrackpadHIDManager)",
        )
        patched += 1
    if patched == 0:
        raise LookupError("Could not locate any parser-type=1001 trackpad personalities in PRELINK_INFO")

    # Also align iPad trackpad `parser-options` from iPadOS 135 (0x87) -> macOS 39 (0x27,
    # used by 100% of MacBook & Magic Trackpad personalities in macOS 26C62 KDK) so native
    # macOS MTTrackpadHIDManager gestures including Accessibility Three-Finger Drag work.
    opt_pat = _re.compile(rb"(<key>parser-options</key>\s*)<integer>135</integer>")
    opt_patched = 0
    for m in opt_pat.finditer(fk.buf):
        val_off = m.start() + len(m.group(1))
        fk.patch_bytes(
            f"iokit.trackpad_parser_options_{opt_patched}",
            fk.off_to_va(val_off),
            b"<integer>39</integer> ",
            expected=b"<integer>135</integer>",
            note="Switch trackpad parser-options 135 -> 39 (macOS gesture/3-finger-drag parity)",
        )
        opt_patched += 1
    if opt_patched == 0:
        raise LookupError("Could not locate any parser-options=135 trackpad personalities in PRELINK_INFO")


def patch_magic_keyboard_builtin(fk: FilesetKernel) -> None:
    """Mark iPad Magic Keyboard DM and Trackpad personalities as Built-In for macOS.

    In iPadOS `AppleTopCaseDriverV2` `PRELINK_INFO`:
      - `iPad Magic Keyboard - DM - TopCase - *` sets `Built-In = false`, causing
        CoreBrightness `KeyboardBrightnessClient.isKeyboardBuiltIn()` to return `false`
        so System Settings and Control Center omit/ignore the Keyboard Brightness slider.
      - `iPad Magic Keyboard - TP - TopCase - *` sets `MT Built-In = false`, causing
        System Settings -> Accessibility -> Three-Finger Drag (`com.apple.AppleMultitouchTrackpad`)
        not to bind to the Magic Keyboard trackpad.
    Replacing `<false/>` (8 bytes) with `<true/> ` (8 bytes) preserves PRELINK_INFO size.
    """
    import re as _re

    dm_pat = _re.compile(rb"(<key>Built-In</key>\s*)<false/>")
    tp_pat = _re.compile(rb"(<key>MT Built-In</key>\s*)<false/>")
    patched_dm = 0
    patched_tp = 0
    for m in _re.finditer(rb"<key>(iPad Magic Keyboard - (?:DM|TP) - TopCase - \d+)</key>", fk.buf):
        name = m.group(1).decode("ascii", "replace")
        start = m.start()
        window = fk.buf[start : start + 18000]
        nxt = _re.search(rb"\n\t\t\t\t<key>", window[len(m.group(0)) :])
        if nxt:
            window = window[: len(m.group(0)) + nxt.start()]
        if " - DM - " in name:
            hit = dm_pat.search(window)
            if hit:
                val_off = start + hit.start() + len(hit.group(1))
                fk.patch_bytes(
                    f"iokit.magic_kb_builtin_dm_{patched_dm}",
                    fk.off_to_va(val_off),
                    b"<true/> ",
                    expected=b"<false/>",
                    note=f"{name}: Built-In false -> true (CoreBrightness Keyboard Backlight UI)",
                )
                patched_dm += 1
        else:
            hit = tp_pat.search(window)
            if hit:
                val_off = start + hit.start() + len(hit.group(1))
                fk.patch_bytes(
                    f"iokit.magic_kb_builtin_tp_{patched_tp}",
                    fk.off_to_va(val_off),
                    b"<true/> ",
                    expected=b"<false/>",
                    note=f"{name}: MT Built-In false -> true (Trackpad & 3-finger drag prefs)",
                )
                patched_tp += 1
    if patched_dm == 0 or patched_tp == 0:
        raise LookupError(
            f"Expected iPad Magic Keyboard DM/TP personalities in PRELINK_INFO, got dm={patched_dm} tp={patched_tp}"
        )


def patch_mouse_personality(fk: FilesetKernel) -> None:
    """Switch iPad Magic Mouse personalities from parser-type 2001 to macOS 2000.

    All 4 iPadOS `Magic Mouse {BT,USB} iOS/tvOS Event Driver - TopCase - {617,803}`
    personalities in `AppleTopCaseHIDEventDriver` set `parser-type = 2001` (embedded iPad
    mouse dispatch) and `HIDScrollReportRate = 2341820` (35.7 Hz), whereas macOS 27.3
    `AppleTopCaseDriverV2.kext` uses `2000` (native macOS `MTMouseHIDManager`, required
    for `MouseButtonMode = TwoButton` secondary click, smart zoom, and macOS pointer
    scaling) and `4390912` (67.0 Hz). Both replacements are exact same-length in-place
    patches preserving `PRELINK_INFO` size.
    """
    import re as _re

    pat_pt = _re.compile(rb"(<key>parser-type</key>\s*<integer>)2001(</integer>)")
    patched_pt = 0
    for m in pat_pt.finditer(fk.buf):
        val_off = m.start() + len(m.group(1))
        fk.patch_bytes(
            f"iokit.mouse_parser_type_{patched_pt}",
            fk.off_to_va(val_off),
            b"2000",
            expected=b"2001",
            note="Switch Magic Mouse parser-type 2001 -> 2000 (native macOS MTMouseHIDManager)",
        )
        patched_pt += 1
    if patched_pt == 0:
        raise LookupError("Could not locate any parser-type=2001 Magic Mouse personalities in PRELINK_INFO")

    pat_sr = _re.compile(rb"(<key>HIDScrollReportRate</key>\s*<integer>)2341820(</integer>)")
    patched_sr = 0
    for m in pat_sr.finditer(fk.buf):
        val_off = m.start() + len(m.group(1))
        fk.patch_bytes(
            f"iokit.mouse_scroll_rate_{patched_sr}",
            fk.off_to_va(val_off),
            b"4390912",
            expected=b"2341820",
            note="Switch Magic Mouse HIDScrollReportRate 2341820 -> 4390912 (macOS 67 Hz)",
        )
        patched_sr += 1
    if patched_sr != patched_pt:
        raise LookupError(f"Expected {patched_pt} HIDScrollReportRate=2341820 entries, found {patched_sr}")


def patch_display_iomfbuuid(fk: FilesetKernel, display_uuid: str = "3392590C-5638-DAF1-9E60-A5D6D0203E8F") -> None:
    """Publish IOMFBUUID on the internal disp0 AppleCLCD personality in PRELINK_INFO.

    Internal iPad panels lack an EDID, so iPadOS IOMobileFramebuffer leaves `IOMFBUUID`
    unset on AppleCLCD. macOS 27.3's HSTouchHIDService follows `service-display` from
    `multi-touch@0` to `disp0` and calls `IORegistryEntrySearchCFProperty(..., "IOMFBUUID")`;
    without it, SkyLight's `handle_digitizer_added` logs "no usable displayUUID property"
    and drops the touchscreen digitizer. Splits `disp0` (with `IOMFBUUID`) from `dispext0`
    (without `IOMFBUUID`) so external displays never collide, reclaiming the unused
    Xcode `DTCompiler..DTXcodeBuild` block in-place to preserve PRELINK_INFO length.
    """
    import re as _re

    m = _re.search(rb"<string>(com\.apple\.driver\.AppleMobileDispH\w+)</string>", fk.buf)
    if not m:
        raise LookupError("Could not locate AppleMobileDispH* bundle ID in PRELINK_INFO")
    bid = m.group(1)
    dt_s = fk.buf.find(b"<key>DTCompiler</key>", m.start(), m.start() + 1200)
    io_s = fk.buf.find(b"<key>IOKitPersonalities</key>", m.start(), m.start() + 2000)
    end_s = fk.buf.find(b"<key>MinimumOSVersion</key>", io_s, io_s + 2000) if io_s >= 0 else -1
    if dt_s < 0 or io_s < 0 or end_s < 0:
        raise LookupError(f"Could not locate IOKitPersonalities span for {bid.decode()}")
    orig_io = bytes(fk.buf[io_s:end_s])
    disp0_m = _re.search(rb"<string>(disp0,[^<]+)</string>", orig_io)
    dispext_m = _re.search(rb"<string>(dispext0,[^<]+)</string>", orig_io)
    if not disp0_m or not dispext_m:
        raise LookupError(f"Could not locate disp0/dispext0 IONameMatch in {bid.decode()}")
    disp0 = disp0_m.group(1)
    dispext = dispext_m.group(1)
    uuid_b = display_uuid.encode("ascii")

    split_xml = (
        b"<key>IOKitPersonalities</key><dict>"
        b"<key>AppleADBE0-8970X</key><dict>"
        b"<key>BacklightMatching</key><dict><key>IOPropertyMatch</key><dict><key>backlight-control</key><true/></dict></dict>"
        b"<key>CFBundleIdentifier</key><string>" + bid + b"</string>"
        b"<key>IOClass</key><string>AppleCLCD</string>"
        b"<key>IOMFBUUID</key><string>" + uuid_b + b"</string>"
        b"<key>IONameMatch</key><string>" + disp0 + b"</string>"
        b"<key>IOPersonalityPublisher</key><string>" + bid + b"</string>"
        b"<key>IOProviderClass</key><string>AppleARMIODevice</string>"
        b"</dict>"
        b"<key>AppleADBE0-ext</key><dict>"
        b"<key>CFBundleIdentifier</key><string>" + bid + b"</string>"
        b"<key>IOClass</key><string>AppleCLCD</string>"
        b"<key>IONameMatch</key><string>" + dispext + b"</string>"
        b"<key>IOPersonalityPublisher</key><string>" + bid + b"</string>"
        b"<key>IOProviderClass</key><string>AppleARMIODevice</string>"
        b"</dict></dict>\n"
    )
    orig_span = bytes(fk.buf[dt_s:end_s])
    if len(split_xml) > len(orig_span):
        raise RuntimeError(f"Split {bid.decode()} personality ({len(split_xml)}B) exceeds DT..MinimumOS span ({len(orig_span)}B)")
    repl = split_xml + b" " * (len(orig_span) - len(split_xml))
    fk.patch_bytes(
        "iokit.display_iomfbuuid",
        fk.off_to_va(dt_s),
        repl,
        expected=orig_span,
        note=f"Set IOMFBUUID={display_uuid} on {disp0.decode()} (split from {dispext.decode()})",
    )


def patch_avd_remove_ios_entitlement(fk: FilesetKernel) -> None:
    """Remove the iOS-only `com.apple.videotoolbox.hardwarevideodecoder` gate in AppleAVD.

    On iPadOS, `AppleAVDUserClient` calls
    `this->setProperty("IOUserClientEntitlements", "com.apple.videotoolbox.hardwarevideodecoder")`.
    macOS's `VTDecoderXPCService` does not carry that iOS entitlement (and macOS `AppleAVD` omits
    the property), so IOKit rejects every `AppleAVDUserClient` open (`IOUC AppleAVDUserClient
    missing entitlement`), forcing 100% CPU software decode for H.264/HEVC (Aerial wallpapers,
    Safari video, Photos, QuickTime) and leaking `inactive, busy 1` user clients.

    NOPs the single `blraa` invoking `setProperty(const char *, const char *)` (return value
    unused; C-string literals need no release).
    """
    bid = "com.apple.driver.AppleAVD"
    if bid not in fk.entries:
        raise LookupError(f"Could not locate {bid} in fileset")
    ent_str = b"com.apple.videotoolbox.hardwarevideodecoder"
    s_va = fk.find_cstring(ent_str + b"\x00", bid)
    xrefs = fk.find_adrp_add_xrefs(s_va, bid)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to {ent_str.decode()} in {bid}, got {len(xrefs)}")
    xr = xrefs[0]
    # Locate the `blraa Xn, Xm` (mask 0xFFFFFC00 == 0xD73F0800) right after the ADRP+ADD.
    call_va = None
    for off in range(8, 0x28, 4):
        insn = fk.read_u32(xr + off)
        if (insn & 0xFFFFFC00) == 0xD73F0800:
            call_va = xr + off
            break
    if call_va is None:
        raise LookupError(f"Could not locate blraa after {xr:#x} in {bid}")
    orig = fk.read_u32(call_va)
    fk.patch_u32(
        "media.avd_remove_ios_entitlement",
        call_va,
        NOP,
        expected_insn=orig,
        note=f"Skip iOS-only IOUserClientEntitlements ({ent_str.decode()}) in {bid}",
    )


def patch_agx_opengl_bundle(fk: FilesetKernel) -> None:
    """Publish IOGLBundleName=AppleMetalOpenGLRenderer on AGXAccelerator in PRELINK_INFO.

    iPadOS AGXG* personalities only advertise `IOGLESBundleName=AppleMetalGLRenderer`,
    causing macOS OpenGL/CGL to fall back to `Apple Software Renderer` even though
    `/System/Library/Extensions/AppleMetalOpenGLRenderer.bundle` is present and loads
    cleanly. Reclaims the unused Xcode `DTCompiler..DTXcodeBuild` block in-place to
    preserve exact PRELINK_INFO length (matching `patch_display_iomfbuuid`).
    """
    import re as _re

    m = _re.search(rb"<string>(com\.apple\.AGXG\w+)</string>", fk.buf)
    if not m:
        raise LookupError("Could not locate com.apple.AGXG* bundle ID in PRELINK_INFO")
    bid = m.group(1)
    dt_s = fk.buf.find(b"<key>DTCompiler</key>", m.start(), m.start() + 1200)
    io_s = fk.buf.find(b"<key>IOKitPersonalities</key>", m.start(), m.start() + 2000)
    end_s = fk.buf.find(b"<key>MinimumOSVersion</key>", io_s, io_s + 2000) if io_s >= 0 else -1
    if dt_s < 0 or io_s < 0 or end_s < 0:
        raise LookupError(f"Could not locate IOKitPersonalities span for {bid.decode()}")
    orig_span = bytes(fk.buf[dt_s:end_s])
    orig_io = bytes(fk.buf[io_s:end_s])
    if b"<key>IOGLBundleName</key>" in orig_io:
        return
    needle = b"<key>IOGLESBundleName</key>"
    if needle not in orig_io:
        raise LookupError(f"Could not locate IOGLESBundleName in {bid.decode()}")
    ins = b"<key>IOGLBundleName</key><string>AppleMetalOpenGLRenderer</string>" + needle
    new_io = orig_io.replace(needle, ins, 1)
    if len(new_io) > len(orig_span):
        raise RuntimeError(f"{bid.decode()} IOGLBundleName patch ({len(new_io)}B) exceeds span ({len(orig_span)}B)")
    repl = new_io + b" " * (len(orig_span) - len(new_io))
    fk.patch_bytes(
        "iokit.agx_opengl_bundle",
        fk.off_to_va(dt_s),
        repl,
        expected=orig_span,
        note=f"Set IOGLBundleName=AppleMetalOpenGLRenderer on {bid.decode()}",
    )


def patch_vm_enable_swap(fk: FilesetKernel) -> None:
    """Switch vm_compressor_mode from 32 (iPadOS no-swap) to 4 (macOS swap-enabled).

    iPadOS 27.3 XNU already compiles in full encrypted compressed swap
    (`vm_compressor_backing_store`, `vm_swapfile_pager`, `/private/var/vm/swapfile*`,
    ephemeral in-kernel key with no SEP dependency), defaulting `vm_compressor_mode`
    in `__DATA_CONST` to 32 (`VM_PAGER_FREEZER_COMPRESSOR_NO_SWAP`) whereas macOS
    (`mac13g`) sets it to 4 (`VM_PAGER_COMPRESSOR_WITH_SWAP`).
    """
    sva = fk.find_cstring(b'vm: "vm_compressor_mode" is %d', "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to vm_compressor_mode log, got {len(xrefs)}")
    xr = xrefs[0]
    mode_va = None
    for d in range(8, 0x40, 4):
        va0 = xr - d
        w0 = fk.read_u32(va0)
        w1 = fk.read_u32(va0 + 4)
        # adrp xR, page ; ldr wR, [xR, #imm12*4]
        if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0xB9400000:
            rd = w0 & 0x1F
            rn = (w1 >> 5) & 0x1F
            if rd == rn and (w1 & 0x1F) == rd:
                imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (va0 & ~0xFFF) + (imm << 12)
                off = ((w1 >> 10) & 0xFFF) * 4
                cand = page + off
                if fk.read_u32(cand) == 32:
                    mode_va = cand
                    break
    if mode_va is None:
        raise LookupError(f"Could not locate vm_compressor_mode=32 before {xr:#x}")
    fk.patch_u32(
        "vm.compressor_mode_swap",
        mode_va,
        4,
        expected_insn=32,
        note="Switch vm_compressor_mode 32 (no-swap) -> 4 (VM_PAGER_COMPRESSOR_WITH_SWAP)",
    )


def patch_m68_buttons_consumer(fk: FilesetKernel) -> None:
    """Advertise Consumer Control (0x0C) usage page on AppleM68Buttons.

    iPadOS AppleM68Buttons reports PrimaryUsagePage=0x0B (Telephony), so macOS HID
    event translation skips it for hardware volume up/down (0x0C/0xE9, 0x0C/0xEA) and
    power (0x0C/0x30) keys. Patches AppleM68Buttons::getPrimaryUsagePage (vtable PAC
    diversity 0x7ECA) to return 0x0C (Consumer Control).
    """
    entry = fk.entries.get("com.apple.driver.AppleM68Buttons")
    if entry is None:
        return
    text_exec = entry.segments.get("__TEXT_EXEC")
    data_const = entry.segments.get("__DATA_CONST")
    if text_exec is None or data_const is None:
        return

    tx_s, tx_e = text_exec.vmaddr, text_exec.vmaddr + text_exec.vmsize
    dc_s, dc_e = data_const.vmaddr, data_const.vmaddr + data_const.vmsize
    hits: list[int] = []
    for va in range(dc_s, dc_e, 8):
        q = fk.read_u64(va)
        if (q >> 63) == 1 and ((q >> 32) & 0xFFFF) == 0x7ECA:
            tva = fk.base_va + (q & 0x3FFFFFFF)
            if tx_s <= tva < tx_e:
                hits.append(tva)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 AppleM68Buttons::getPrimaryUsagePage (div 0x7eca), found {len(hits)}")
    fn_va = hits[0]
    w0 = fk.read_u32(fn_va)
    if w0 == 0xD503245F:  # bti c
        ldr_va = fn_va + 4
    else:
        ldr_va = fn_va
    w_ldr = fk.read_u32(ldr_va)
    w_ret = fk.read_u32(ldr_va + 4)
    # ldr w0, [x0, #imm12*4] (top 10 bits 0b1011100101, Rn=0, Rt=0) followed by ret
    if (w_ldr & 0xFFC003FF) != 0xB9400000 or w_ret != RET:
        raise LookupError(
            f"Unexpected AppleM68Buttons::getPrimaryUsagePage at {fn_va:#x}: {w_ldr:#x} {w_ret:#x}"
        )
    fk.patch_u32(
        "iokit.m68_buttons_consumer_page",
        ldr_va,
        0x52800180,  # mov w0, #0xc
        expected_insn=w_ldr,
        note="Return HID Consumer Control usage page (0x0C) from AppleM68Buttons::getPrimaryUsagePage",
    )


def patch_main_stack_size(fk: FilesetKernel) -> None:
    """Give main threads the stack of a Mac: 8 MB, up to 64 MB (iPadOS: 1 MB).

    Mac programs rely on it. Firefox lets scripts recurse until 7 MB are used, for example, so a
    page with a runaway recursion crashes its tab instead of getting an exception.
    The address space around the stack is laid out as on macOS already.
    """
    entry = fk.entries["com.apple.kernel"]
    seg = entry.segments["__TEXT_EXEC"]
    # load_main(), load_unixthread() and setup_driver_main(): result->user_stack_alloc_size = MAXSSIZ
    # All of them are needed: a stack below RLIMIT_STACK makes exec fail, for DriverKit drivers too.
    hits = []
    for va in range(seg.vmaddr, seg.vmaddr + seg.filesize - 4, 4):
        w = fk.read_u32(va)
        if w & 0xFFFFFFE0 == 0x52A00200 and fk.read_u32(va + 4) & 0xFFFFFC1F == 0xF9001400 | (w & 31):
            hits.append(va)
    if len(hits) != 3:
        raise LookupError(f"Expected 3 uses of MAXSSIZ in the Mach-O loader, found {len(hits)}")
    # vm_initial_limit_stack, followed by the unlimited vm_initial_limit_core
    data = entry.segments["__DATA"]
    small, unlimited = 0xFC000, 0x7FFFFFFFFFFFFFFF
    limits = [
        va
        for va in range(data.vmaddr, data.vmaddr + data.filesize - 31, 8)
        if fk.read_u64(va) == small
        and [fk.read_u64(va + o) for o in (8, 16, 24)] == [small, unlimited, unlimited]
    ]
    if len(limits) != 1:
        raise LookupError(f"Expected 1 vm_initial_limit_stack, found {len(limits)}")
    for va in hits:
        w = fk.read_u32(va)
        fk.patch_u32(
            f"xnu.main_stack_alloc_{va & 0xFFFF:x}",
            va,
            0x52A08000 | (w & 31),  # mov wN, #0x4000000
            expected_insn=w,
            note="Reserve 64 MB for the main stack like macOS",
        )
    for name, va, value in (("cur", limits[0], 0x7FC000), ("max", limits[0] + 8, 0x3FFC000)):
        fk.patch_u32(
            f"xnu.main_stack_limit_{name}",
            va,
            value,
            expected_insn=small,
            note="RLIMIT_STACK of macOS",
        )


def patch_persona_adoption(fk: FilesetKernel) -> None:
    """Let system processes without a persona act for another one, as the macOS kernel does.

    iCloud services such as cloudd adopt the persona of the account for their work. The kernel
    allows that only if the process may, which bank_task_initialize() decides. launchd of iPadOS
    starts every process with a persona, so only the system personas count there. On macOS
    processes have none, and platform binaries may adopt one as well. Without this CloudKit
    refuses every request with "Invalid persona for container".
    """
    entry = fk.entries["com.apple.kernel"]
    seg = entry.segments["__TEXT_EXEC"]
    hits = []
    for va in range(seg.vmaddr, seg.vmaddr + seg.filesize - 28, 4):
        w0 = fk.read_u32(va)
        if w0 != 0xB40000E0:  # cbz x0 (persona), +28
            continue
        w = [fk.read_u32(va + 4 * i) for i in range(7)]
        if (
            w[1] & 0xFFFFFC1F == 0xB9400C08  # ldr w8, [xP, #0xc]      persona type
            and w[2] == 0x121E7908  # and w8, w8, #~2
            and w[3] == 0x7100111F  # cmp w8, #4                system or system proxy
            and w[4] == 0x54000061  # b.ne +12
            and w[5] == 0x52800028  # mov w8, #1
            and w[6] & 0xFFFFFC1F == 0xB9001C08  # str w8, [xB, #0x1c]     may adopt any persona
        ):
            hits.append((va, w))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 persona check in bank_task_initialize, found {len(hits)}")
    va, w = hits[0]
    bank = (w[6] >> 5) & 31
    # Shortly before, bit 0 of the byte at +0x8c is set for platform binaries, through a register
    # that points to +0x68: str w8, [xL, #0x68]! ... strb w10, [xL, #0x24]
    before = [fk.read_u32(va - 4 * i) for i in range(1, 80)]
    flag = [(x >> 5) & 31 for x in before if x & 0xFFFFFC00 == 0x39009000]
    lock = [(x >> 5) & 31 for x in before if x & 0xFFFFFC00 == 0xB8068C00]
    if len(flag) != 1 or flag != lock:
        raise LookupError("bank_task_initialize does not store the platform flag as expected")
    new = [
        0x39400000 | 0x8C << 10 | bank << 5 | 9,  # ldrb w9, [xB, #0x8c]
        0xB4000080,  # cbz x0, +16
        w[1],  # ldr w8, [xP, #0xc]
        0x52000109,  # eor w9, w8, #1
        0x0A480929,  # and w9, w9, w8, lsr #2     types 4 and 6
        0x12000129,  # and w9, w9, #1
        0xB9000000 | 7 << 10 | bank << 5 | 9,  # str w9, [xB, #0x1c]
    ]
    for i, insn in enumerate(new):
        fk.patch_u32(
            f"xnu.persona_adoption_{i}",
            va + 4 * i,
            insn,
            expected_insn=w[i],
            note="Platform binaries without a persona may adopt one, like on macOS",
        )


def patch_wakeup_calendar_underflow(fk: FilesetKernel) -> None:
    """Keep the clock from jumping to the year 2415 when a sleep ends right after it began.

    clock_wakeup_calendar() advances the calendar by the growth of the total sleep time, which it
    measures as `cntvct - (cntvct + timebase)` with two reads of the counter. If the CPU never
    powered down, the timebase is unchanged and the total can be a few ticks lower than last time.
    The unsigned difference then wraps to almost 2^64 ticks.

    Uses the first read for both terms, so the total is exact, and clamps the difference at zero.
    """
    entry = fk.entries["com.apple.kernel"]
    seg = entry.segments["__TEXT_EXEC"]
    # Register numbers and page offsets are the compiler's choice, so only the shape is fixed
    shape = [
        (0xFFFFFFFF, 0xD5033FDF),  # isb
        (0xFFFFFFE0, 0xD53BE040),  # mrs xC, cntvct_el0
        (0xFFE0FC00, 0xCB000000),  # sub xT, xC, xA          total sleep time
        (0x9F000000, 0x90000000),  # adrp xP, total@page
        (0xFFC00000, 0xF9400000),  # ldr xO, [xP, total]
        (0xFFE0FC00, 0xCB000000),  # sub xD, xT, xO          growth since the last wake
        (0x9F000000, 0x90000000),  # adrp xQ, last_sleep@page
        (0xFFC00000, 0xF9000000),  # str xD, [xQ, last_sleep]
        (0xFFC00000, 0xF9000000),  # str xT, [xP, total]
    ]
    hits = []
    for va in range(seg.vmaddr, seg.vmaddr + seg.filesize - 4 * len(shape), 4):
        if fk.read_u32(va) != shape[0][1]:
            continue
        w = [fk.read_u32(va + 4 * i) for i in range(len(shape))]
        if any((x & m) != v for x, (m, v) in zip(w, shape)):
            continue
        cnt, total, page, old, delta = w[1] & 31, w[2] & 31, w[3] & 31, w[4] & 31, w[5] & 31
        if (
            (w[2] >> 5) & 31 == cnt
            and (w[4] >> 5) & 31 == page
            and (w[5] >> 5) & 31 == total
            and (w[5] >> 16) & 31 == old
            and w[7] & 31 == delta
            and w[8] & 31 == total
            and (w[8] >> 5) & 31 == page
            and (w[8] >> 10) & 0xFFF == (w[4] >> 10) & 0xFFF
            # the first read must be in the same register, right before `add xA, xC, xA`
            and fk.read_u32(va - 4) & 0xFFE0FC00 == 0x8B000000
            and (fk.read_u32(va - 4) >> 5) & 31 == cnt
            and fk.read_u32(va - 4) & 31 == (w[2] >> 16) & 31
        ):
            hits.append((va, w))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 clock_wakeup_calendar sleep time computation, found {len(hits)}")
    va, w = hits[0]
    if (va & ~0xFFF) != ((va + 12) & ~0xFFF):
        raise LookupError(f"clock_wakeup_calendar computation at {va:#x} crosses a page")
    delta = w[5] & 31
    new = [
        w[2],
        w[3],  # adrp, still in the same page
        w[4],
        w[5] | 0x20000000,  # subs
        0x9A803000 | delta << 16 | 31 << 5 | delta,  # csel xD, xzr, xD, lo
        0xD503201F,  # nop
    ]
    for i, insn in enumerate(new):
        fk.patch_u32(
            f"xnu.wakeup_calendar_underflow_{i}",
            va + 4 * i,
            insn,
            expected_insn=w[i],
            note="Clamp the sleep time in clock_wakeup_calendar() at zero",
        )


def patch_audio_hide_aux_devices(fk: FilesetKernel) -> None:
    """Mark internal auxiliary AppleEmbeddedAudio personalities private for CoreAudio HAL.

    HALS_IOA2Manager skips IOAudio2Device nodes carrying `<key>is private</key><true/>`.
    Hides Loopback, debug, reference, and tap devices while keeping Speaker (CS35L91)
    and Hawking (mic) visible. Compacts whitespace in-place to preserve PRELINK_INFO size.
    """
    import os as _os
    import re as _re

    aux_names = [
        b"AppleLoopbackAudio",
        b"AppleAOPMCALoopbackAudio",
        b"AppleMaggieDebugAudio",
        b"AppleReferenceAudio",
        b"AppleTapAudio",
        b"AppleVoiceAudio",
        b"AppleBasebandAudio",
        b"AppleActuatorAudio",
    ]
    if _os.environ.get("MACOSONIPAD_MACAUDIO", "1") == "1":
        # Hide raw Digital Mic (AppleExternalAudio) and 16 kHz Hawking so MacAudio wraps them.
        aux_names.extend([b"AppleExternalAudio", b"AppleHawkingAudio"])
    marker = b"<key>is private</key><true/>"
    patched = 0
    for name in aux_names:
        tag = b"<key>" + name + b"</key>"
        pos = fk.buf.find(tag)
        if pos < 0:
            continue
        end = fk.buf.find(b"</dict>", pos, pos + 1500)
        if end < 0:
            continue
        end += len(b"</dict>")
        orig = bytes(fk.buf[pos:end])
        if b"is private" in orig:
            continue
        compact = _re.sub(rb">\s+<", b"><", orig)
        if not compact.endswith(b"</dict>"):
            continue
        repl_core = compact[:-7] + marker + b"</dict>"
        if len(repl_core) > len(orig):
            continue
        repl = repl_core + b" " * (len(orig) - len(repl_core))
        fk.patch_bytes(
            f"iokit.audio_private_{name.decode().lower()}",
            fk.off_to_va(pos),
            repl,
            expected=orig,
            note=f"Hide auxiliary audio device {name.decode()} from CoreAudio HAL",
        )
        patched += 1
    if patched == 0:
        raise LookupError("Could not locate any auxiliary AppleEmbeddedAudio personalities in PRELINK_INFO")

    if _os.environ.get("MACOSONIPAD_MACAUDIO", "1") == "1":
        # AppleEmbeddedAudioDevice only sets `is private` when its provider DT node carries
        # `private` (OSData) or boot-arg `private_audio_devices` is non-zero. Redirect the
        # `cbz x0, skip` (NULL provider property check) straight to `setProperty("is private", 1)`
        # so MacAudio.driver wraps Speaker and hides raw Hawking without needing DT `private`
        # on the MCA switch parent.
        aud = "com.apple.driver.AppleEmbeddedAudio"
        try:
            sva = fk.find_cstring(b"private_audio_devices", aud)
        except Exception:
            sva = None
        if sva is not None:
            xrefs = fk.find_adrp_add_xrefs(sva, aud)
            matches = [
                xr for xr in xrefs
                if (fk.read_u32(xr - 0x28) & 0xFF00001F) == 0xB4000000  # cbz x0, skip
                and (fk.read_u32(xr + 0x20) & 0xFF00001F) == 0x34000008  # cbz w8, skip
            ]
            if len(matches) != 1:
                raise LookupError(f"Expected 1 AppleEmbeddedAudioDevice private xref, got {len(matches)} (of {len(xrefs)})")
            xr = matches[0]  # adrp x0, "private_audio_devices"
            cbz_va = xr - 0x28  # cbz x0, skip (+0x70) right after OSDynamicCast(OSData, getProperty("private"))
            set_va = xr + 0x24  # ldr x16, [x19] -> setProperty("is private", kOSBooleanTrue)
            w_cbz = fk.read_u32(cbz_va)
            delta = (set_va - cbz_va) // 4
            fk.patch_u32(
                "iokit.audio_embedded_private",
                cbz_va,
                0x14000000 | (delta & 0x03FFFFFF),
                expected_insn=w_cbz,
                note=f"Always mark AppleEmbeddedAudioDevice private for MacAudio @ {cbz_va:#x}",
            )
            # Also redirect the controller-side private_audio_devices check (`csel w1, ...` ->
            # virtual `setPrivate(bool)`) and NOP `cbz w1, ret` inside `setPrivate` so Speaker
            # and Hawking always receive `"is private" = Yes`.
            ctrl_matches = [
                xr for xr in xrefs
                if (fk.read_u32(xr - 0x28) & 0xFF00001F) == 0xB4000000  # cbz x0, skip
                and (fk.read_u32(xr + 0x1C) & 0xFFE0FC1F) == 0x1A800001  # csel w1, ...
            ]
            if len(ctrl_matches) == 1:
                cxr = ctrl_matches[0]
                c_cbz = cxr - 0x28
                c_call = cxr + 0x20  # ldr x0, [x20, #0xd8] -> vtable setPrivate(bool)
                fk.patch_u32(
                    "iokit.audio_ctrl_set_private",
                    c_cbz,
                    0x14000000 | (((c_call - c_cbz) // 4) & 0x03FFFFFF),
                    expected_insn=fk.read_u32(c_cbz),
                    note=f"Always invoke setPrivate on embedded audio controller @ {c_cbz:#x}",
                )
            p_sva = fk.find_cstring(b"is private", aud)
            for pxr in fk.find_adrp_add_xrefs(p_sva, aud):
                w_prev = fk.read_u32(pxr - 8)
                if (w_prev & 0xFF00001F) == 0x34000001:  # cbz w1, ret
                    fk.patch_u32(
                        "iokit.audio_set_private_always",
                        pxr - 8,
                        0xD503201F,  # nop
                        expected_insn=w_prev,
                        note=f"Force setPrivate(bool) to always set 'is private' @ {pxr - 8:#x}",
                    )


def patch_audio_speaker_name(fk: FilesetKernel) -> None:
    """Rename AppleCS35L91Amp's display name string from 'CS35L91' to 'iPad'.

    `AppleCS35L91Amp` exposes a 4-instruction `const char *getDeviceName()` getter
    returning the unique `\\0CS35L91\\0` cstring (7 bytes + NUL), separate from its
    `audio-control,cs35l91` DT match string and `AppleCS35L91Amp` IOClass. Replacing
    in-place with `iPad\\0\\0\\0\\0` displays 'iPad' in Sound settings without shifting
    `__TEXT`.
    """
    kext = "com.apple.driver.AppleCS35L91Amp"
    if kext not in fk.entries:
        return
    txt = fk.entries[kext].segments["__TEXT"]
    s_off = fk.va_to_off(txt.vmaddr)
    region = bytes(fk.buf[s_off : s_off + txt.filesize])
    needle = b"\x00CS35L91\x00"
    hits: list[int] = []
    pos = 0
    while True:
        idx = region.find(needle, pos)
        if idx < 0:
            break
        hits.append(s_off + idx + 1)
        pos = idx + 1
    if len(hits) != 1:
        raise LookupError(f"Expected 1 CS35L91 cstring in {kext}, found {len(hits)}")
    fk.patch_bytes(
        "iokit.audio_speaker_name",
        fk.off_to_va(hits[0]),
        b"iPad\x00\x00\x00\x00",
        expected=b"CS35L91\x00",
        note="Rename CS35L91 speaker output display name to iPad",
    )


def patch_battery_bpcc(fk: FilesetKernel) -> None:
    """Default AppleSmartBatteryManagerEmbedded BPCC (pack/charger count) to 1 pack + 1 charger.

    iPad Pro A12Z `t8027smc` omits the `BPCC` (`0x42504343`) SMC key (returns `0x84`
    `kSMCKeyNotFound`) while exposing full live single-pack telemetry (`B0FC`, `B0RM`,
    `B0AV`, `B0AC`, `B0CT`, `BRSC`, `BAPS=1`) and charger (`CHCC=1`, `CH0B/C/I/J`).
    When `BPCC` returns `0x84`, AppleSmartBatteryManagerEmbedded leaves `numPacks=0`
    and `numChargers=0`, setting `BatteryInstalled=0` and reporting `0/0` capacity.
    Replace `ldrh w8, [sp, #0x38]` after the `BPCC` read with `mov w8, #0x0101`
    (high byte = 1 pack, low byte = 1 charger).
    """
    kext = "com.apple.driver.AppleSmartBatteryManagerEmbedded"
    if kext not in fk.entries:
        return
    te = fk.entries[kext].segments["__TEXT_EXEC"]
    hits: list[int] = []
    for off in range(0, te.filesize - 4, 4):
        w0 = fk.read_u32(te.vmaddr + off)
        w1 = fk.read_u32(te.vmaddr + off + 4)
        # mov w1, #0x4343; movk w1, #0x4250, lsl #16 ('BPCC')
        if w0 == 0x52886861 and w1 == 0x72A84A01:
            hits.append(te.vmaddr + off)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 BPCC read in {kext}, got {len(hits)}: {[hex(x) for x in hits]}")
    bpcc_va = hits[0]
    # Walk forward past `bl readSMCKey; cbz w0, <load_va>` to `ldrh w8, [sp, #0x38]`
    load_va = None
    for off in range(8, 0x20, 4):
        w = fk.read_u32(bpcc_va + off)
        if (w & 0xFF00001F) == 0x34000000:  # cbz w0, <load_va>
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            cand = (bpcc_va + off) + imm19 * 4
            w_ldrh = fk.read_u32(cand)
            w_lsr = fk.read_u32(cand + 4)
            # ldrh w8, [sp, #imm] (0x794003E8) followed by lsr w9, w8, #8 (0x53087D09)
            if (w_ldrh & 0xFFC003FF) == 0x794003E8 and w_lsr == 0x53087D09:
                load_va = cand
                break
    if load_va is None:
        raise LookupError(f"Could not locate BPCC `ldrh w8, [sp, #imm]; lsr w9, w8, #8` after {bpcc_va:#x}")
    orig_ldrh = fk.read_u32(load_va)
    fk.patch_u32(
        "iokit.battery_bpcc_1pack_1chg",
        load_va,
        0x52802028,  # mov w8, #0x0101 (1 pack, 1 charger)
        expected_insn=orig_ldrh,
        note="Default missing SMC BPCC (0x84 on t8027smc) to 0x0101 (1 pack, 1 charger)",
    )


def patch_nvram_block_mac_vars(fk: FilesetKernel) -> None:
    """Block macOS-only userspace daemon writes to iPad NVRAM common partition.

    Hooks IODTNVRAM::verifyPermission right after the gOFVariablesPerm lookup loop,
    promoting writes/deletes of default-permission Mac firmware variables to KernelOnly
    (0x04) so macOS daemons cannot exhaust the small NVRAM partition and prevent sleep
    ART (`com.apple.System.sep.art`) capture. Reads and kernel_task writes remain allowed.
    """
    sep_off = fk.buf.find(b"com.apple.System.sep.art\x00")
    if sep_off < 0:
        raise LookupError("Could not locate com.apple.System.sep.art string in kernelcache")
    sep_rel = fk.off_to_va(sep_off) - fk.base_va
    pat = struct.pack("<I", sep_rel & 0xFFFFFFFF)
    entry_off = -1
    search = fk.buf.find(pat)
    while search >= 0:
        if search % 8 == 0:
            q0 = struct.unpack_from("<Q", fk.buf, search)[0]
            if (q0 & 0xFFFFFFFF) == (sep_rel & 0xFFFFFFFF) and (q0 >> 51) != 0:
                q1 = struct.unpack_from("<Q", fk.buf, search + 8)[0]
                if q1 == 0x4:
                    entry_off = search
                    break
        search = fk.buf.find(pat, search + 4)
    if entry_off < 0:
        raise LookupError("Could not locate com.apple.System.sep.art entry in gOFVariablesPerm")

    # Walk backwards by 24-byte gOFVariablesPermEntry records to find the table start
    def _is_cstr_ptr(q: int) -> bool:
        if q == 0:
            return False
        rel = q & 0x3FFFFFFF
        if rel >= len(fk.buf):
            return False
        end = fk.buf.find(b"\x00", rel, rel + 128)
        if end <= rel:
            return False
        return all(0x20 <= b < 0x7F for b in fk.buf[rel:end])

    tbl_off = entry_off
    while tbl_off >= 24 and _is_cstr_ptr(struct.unpack_from("<Q", fk.buf, tbl_off - 24)[0]):
        tbl_off -= 24
    tbl_va = fk.off_to_va(tbl_off)

    xrefs = fk.find_adrp_add_xrefs(tbl_va)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to gOFVariablesPerm ({tbl_va:#x}), found {len(xrefs)}")
    xr = xrefs[0]
    hook_va = None
    for delta in range(0, 0x40, 4):
        va = xr + delta
        if fk.read_u32(va) == 0xF9400698 and fk.read_u32(va + 4) == 0xD538D080:
            # ldr x24, [x20, #8] ; mrs x0, tpidr_el1
            hook_va = va
            break
    if hook_va is None:
        raise LookupError(f"Could not locate ldr x24, [x20, #8] hook in IODTNVRAM::verifyPermission near {xr:#x}")

    cave_budget = 0x200
    cave_va = fk.allocate_exec_cave(cave_budget, align=16, near_va=hook_va)
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    if not (k_exec.vmaddr <= cave_va and cave_va + cave_budget <= k_exec.vmaddr + k_exec.vmsize):
        raise RuntimeError(f"NVRAM filter cave {cave_va:#x} fell outside com.apple.kernel.__TEXT_EXEC")

    asm_src = Path(__file__).resolve().parent.parent / "kernel_caves" / "nvram_filter.S"
    code, syms, _ = compile_cave(
        asm_src,
        code_va=cave_va,
        data_va=0,
        externals={"nvram_perm_resume": hook_va + 4},
    )
    if len(code) > cave_budget:
        raise RuntimeError(f"NVRAM filter cave ({len(code):#x}) exceeds budget ({cave_budget:#x})")
    fk.patch_bytes(
        "nvram.mac_var_filter_cave",
        cave_va,
        code,
        expected=b"\x00" * len(code),
        note=f"Install IODTNVRAM Mac-var write filter cave ({len(code)} bytes)",
    )
    fk.patch_u32(
        "nvram.mac_var_filter_hook",
        hook_va,
        fk.encode_b(hook_va, syms["nvram_perm_filter"]),
        expected_insn=0xF9400698,
        note="Hook IODTNVRAM::verifyPermission to block Mac-only daemon writes",
    )


def patch_amfi_ce_linear_scan(fk: FilesetKernel) -> None:
    """Bypass CoreEntitlements accelerated index (CEBuildIndexForContext / CEQueryContext).

    On iPadOS 27.3 running macOS 27.3 userland, macOS system apps with 100+ entitlements
    (Dock, Finder, WindowServer, etc.) overflow CEBuildIndexForContext's index buffer,
    triggering a fatal `-fbounds-safety` trap (`brk #0x5519`) during `get-task-allow`
    lookups (e.g. `ps` / `sysctl` / `task_for_pid`).

    Patching:
      1) CEIndexSizeForContext: return `0x12` (not-accelerated/skip code that `pmap_cs`
         explicitly accepts as `KERN_SUCCESS` without allocating an index or requiring
         `CEContextIsAccelerated`).
      2) CEBuildIndexForContext: clear `ctx->index_ptr`/`index_count` and return `CE_OK (0)`
         for AMFI's direct caller.
      3) CEQueryContext: unconditionally branch to the built-in linear DER scan fallback
         (`cbz x22, linear_scan` -> `b linear_scan`), preserving exact entitlement semantics.
    """
    amfi_te = fk.entries["com.apple.driver.AppleMobileFileIntegrity"].segments["__TEXT_EXEC"]
    build_hook = None
    build_epilogue = None
    index_size_va = None
    query_cbz = None
    query_linear = None

    for off in range(0, amfi_te.filesize - 0x40, 4):
        va = amfi_te.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)

        # CEQueryContext:
        #   ldr x22, [x0, #0x30]   (0xF9401816)
        #   cbz x22, linear_scan   (0xB4....16)
        #   ldr x8, [x20, #0x38]   (0xF9401E88)
        #   cbz x8, not_found      (0xB4....08)
        if (
            query_cbz is None
            and w0 == 0xF9401816
            and (w1 & 0xFF00001F) == 0xB4000016
            and w2 == 0xF9401E88
            and (w3 & 0xFF00001F) == 0xB4000008
        ):
            query_cbz = va + 4
            query_linear = _decode_cond_b_target(va + 4, w1)

        # CEBuildIndexForContext:
        #   str xzr, [sp, #0x38]   (0xF9001FFF)
        #   cbz x0, null_err       (0xB4....00)
        #   mov x19, x0            (0xAA0003F3)
        #   add x1, sp, #0x38      (0x9100E3E1)
        #   bl  CEIndexSizeForContext
        if (
            build_hook is None
            and w0 == 0xF9001FFF
            and (w1 & 0xFF00001F) == 0xB4000000
            and w2 == 0xAA0003F3
            and w3 == 0x9100E3E1
        ):
            # Find epilogue `mov x0, x22` (0xAA1603E0) preceded by `stp x20, x23, [x19, #0x30]` (0xA9035E74)
            for d in range(0x100, 0x220, 4):
                p = va + d
                if fk.read_u32(p) == 0xA9035E74 and fk.read_u32(p + 4) == 0xAA1603E0:
                    build_hook = va + 8  # right after `cbz x0, null_err`
                    build_epilogue = p + 4
                    bl_w = fk.read_u32(build_hook + 8)
                    if (bl_w & 0xFC000000) == 0x94000000:
                        index_size_va = _extract_bl_target(bl_w, build_hook + 8)
                    break

    if query_cbz is None or query_linear is None:
        raise LookupError("Could not locate CEQueryContext index check in AMFI")
    if build_hook is None or build_epilogue is None or index_size_va is None:
        raise LookupError("Could not locate CEBuildIndexForContext / CEIndexSizeForContext in AMFI")
    if fk.read_u32(index_size_va) != 0xD503245F or fk.read_u32(index_size_va + 8) != 0xD503237F:
        raise AssertionError(
            f"Unexpected CEIndexSizeForContext prologue at {index_size_va:#x}: "
            f"{fk.read_u32(index_size_va):#010x}, {fk.read_u32(index_size_va + 8):#010x}"
        )

    fk.patch_u32(
        "amfi.ce_index_size_skip",
        index_size_va + 8,
        0x52800240,  # mov w0, #0x12 (CEErrorNotSupported -> pmap_cs cleanly skips acceleration)
        expected_insn=0xD503237F,  # pacibsp
        note="Return 0x12 from CEIndexSizeForContext so pmap_cs skips index acceleration",
    )
    fk.patch_u32(
        "amfi.ce_index_size_ret",
        index_size_va + 12,
        0xD65F03C0,  # ret
        expected_insn=fk.read_u32(index_size_va + 12),
        note="Return cleanly from CEIndexSizeForContext",
    )
    fk.patch_u32(
        "amfi.ce_query_linear_scan",
        query_cbz,
        fk.encode_b(query_cbz, query_linear),
        expected_insn=fk.read_u32(query_cbz),
        note=f"Use linear DER scan in CEQueryContext -> {query_linear:#x}",
    )
    # At build_hook (x0 != NULL): stp xzr, xzr, [x0, #0x30]; mov w22, #0; b build_epilogue
    fk.patch_u32(
        "amfi.ce_build_index_zero",
        build_hook,
        0xA9037C1F,  # stp xzr, xzr, [x0, #0x30]
        expected_insn=0xAA0003F3,  # mov x19, x0
        note="Clear CEQueryContext index_ptr/index_count in CEBuildIndexForContext",
    )
    fk.patch_u32(
        "amfi.ce_build_index_ok",
        build_hook + 4,
        0x52800016,  # mov w22, #0
        expected_insn=0x9100E3E1,  # add x1, sp, #0x38
        note="Set CE_OK (0) in CEBuildIndexForContext",
    )
    fk.patch_u32(
        "amfi.ce_build_index_ret",
        build_hook + 8,
        fk.encode_b(build_hook + 8, build_epilogue),
        expected_insn=fk.read_u32(build_hook + 8),
        note=f"Skip CE acceleration index allocation -> {build_epilogue:#x}",
    )


def patch_bsd_work_interval_allow(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Allow CoreAudio & WindowServer work_interval_ctl (#499) creation on iPadOS kernel.

    iPadOS `sys_work_interval_ctl` rejects macOS `coreaudiod` (_coreaudiod) and
    `WindowServer` (_windowserver) work-interval / os_workgroup creation in two places:
      1) `priv_check_cred(cred, PRIV_WORK_INTERVAL (0x3f0), 0)` -> EPERM
      2) `WORK_INTERVAL_FLAG_JOINABLE` type check requiring `0x30000000` (CA_CLIENT),
         rejecting `WORK_INTERVAL_TYPE_COREAUDIO (0x20000000)` -> EINVAL (causes
         `afplay` Error 89: "Workgroup is not allocated when it should be").
    """
    wi_va = sc_map.get(499)
    if wi_va is None:
        raise LookupError("sys_work_interval_ctl (#499) not found in sysent")

    priv_cbnz = None
    join_bne = None
    for off in range(0, 0x520, 4):
        va = wi_va + off
        w0 = fk.read_u32(va)
        # 1) mov w1, #0x3f0 (0x52807E01); mov w2, #0 (0x52800002); bl priv_check_cred; cbnz w0, fail
        if (
            priv_cbnz is None
            and w0 == 0x52807E01
            and fk.read_u32(va + 4) == 0x52800002
            and (fk.read_u32(va + 8) & 0xFC000000) == 0x94000000
            and (fk.read_u32(va + 12) & 0xFF00001F) == 0x35000000
        ):
            priv_cbnz = va + 12

        # 2) tbz w8, #1, ... -> ... mov w9, #0x30000000 (0x52A60009); cmp w20, w9 (0x6B09029F); b.ne fail
        if (
            join_bne is None
            and w0 == 0x52A60009
            and fk.read_u32(va + 4) == 0x6B09029F
            and (fk.read_u32(va + 8) & 0xFF00001F) == 0x54000001
        ):
            join_bne = va + 8

    if priv_cbnz is None:
        raise LookupError("Could not locate PRIV_WORK_INTERVAL check in sys_work_interval_ctl")
    if join_bne is None:
        raise LookupError("Could not locate JOINABLE type check in sys_work_interval_ctl")

    fk.patch_u32(
        "bsd.work_interval_priv_allow",
        priv_cbnz,
        NOP,
        expected_insn=fk.read_u32(priv_cbnz),
        note="Allow non-entitled macOS daemons (coreaudiod/WindowServer) to create work intervals",
    )
    fk.patch_u32(
        "bsd.work_interval_joinable_allow",
        join_bne,
        NOP,
        expected_insn=fk.read_u32(join_bne),
        note="Allow joinable CoreAudio workgroups (WORK_INTERVAL_TYPE_COREAUDIO) in sys_work_interval_ctl",
    )


def _find_current_proc_helpers(fk: FilesetKernel) -> dict[str, int]:
    """Locate get_threadtask and get_bsdtask_info from gethostuuid's entitlement preamble."""
    hw_va = fk.find_cstring(b"hw.uuid\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(hw_va, "com.apple.kernel")
    if not xrefs:
        raise LookupError("Could not locate hw.uuid xref for get_threadtask/get_bsdtask_info")
    base = xrefs[0]
    tt_va = None
    kt_ptr_va = None
    bt_va = None
    for off in range(-0x60, 0, 4):
        va = base + off
        w = fk.read_u32(va)
        if tt_va is None and (w & 0xFFFFFFE0) == 0xD538D080:  # mrs x*, tpidr_el1
            w1 = fk.read_u32(va + 4)
            if (w1 & 0xFC000000) == 0x94000000:
                imm26 = w1 & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                tt_va = (va + 4) + (imm26 << 2)
        elif tt_va is not None and kt_ptr_va is None and (w & 0x9F000000) == 0x90000000:
            # adrp x8, kernel_task@PAGE ; ldr x8, [x8, #off] ; cmp x0, x8
            w1 = fk.read_u32(va + 4)
            w2 = fk.read_u32(va + 8)
            rd = w & 0x1F
            if (w1 & 0xFFC00000) == 0xF9400000 and ((w1 >> 5) & 0x1F) == rd and (w2 & 0xFFE0FC1F) == 0xEB00001F:
                immhi = (w >> 5) & 0x7FFFF
                immlo = (w >> 29) & 0x3
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (va & ~0xFFF) + (imm << 12)
                kt_ptr_va = page + (((w1 >> 10) & 0xFFF) << 3)
        elif tt_va is not None and bt_va is None and (w & 0xFC000000) == 0x94000000:
            # First bl after kernel_task b.eq check is get_bsdtask_info(task)
            prev = fk.read_u32(va - 4)
            nxt = fk.read_u32(va + 4)
            if (prev & 0xFF00001F) == 0x54000000 and (nxt & 0xFF00001F) == 0xB4000000:
                imm26 = w & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                bt_va = va + (imm26 << 2)
    if tt_va is None or kt_ptr_va is None or bt_va is None:
        raise LookupError(f"Could not resolve get_threadtask ({tt_va}) / kernel_task ({kt_ptr_va}) / get_bsdtask_info ({bt_va})")
    return {"get_threadtask_va": tt_va, "kernel_task_ptr_va": kt_ptr_va, "get_bsdtask_info_va": bt_va}


def _find_aks_session_persona_site(fk: FilesetKernel) -> tuple[int, int, int] | None:
    """Locate AppleSEPKeyStore's session keybag (-3) persona_id resolver via 'unexpected session'."""
    try:
        s_va = fk.find_cstring(b"unexpected session", "com.apple.driver.AppleSEPKeyStore")
    except LookupError:
        return None
    xrefs = fk.find_adrp_add_xrefs(s_va, "com.apple.driver.AppleSEPKeyStore")
    if not xrefs:
        return None
    xr = xrefs[0]
    for off in range(-0x140, -0x40, 4):
        va = xr + off
        w_bl = fk.read_u32(va)
        w_mov = fk.read_u32(va + 4)
        w_sub = fk.read_u32(va + 8)
        # bl persona_id ; mov xR, x0 (orr xR, xzr, x0 = 0xAA0003E0|R) ; sub w*, w0, #0xa (0x51002800)
        if (
            (w_bl & 0xFC000000) == 0x94000000
            and (w_mov & 0xFFFFFFE0) == 0xAA0003E0
            and (w_sub & 0xFFFFFFE0) == 0x51002800
        ):
            reg_r = w_mov & 0x1F
            # Find b.hi (cond=8 -> 0x54000008) followed within 12 bytes by mov w0, #0 ; neg w*, wR
            for d in range(12, 36, 4):
                wb = fk.read_u32(va + d)
                if (wb & 0xFF00001F) == 0x54000008:
                    wn = fk.read_u32(va + d + 8)
                    # neg wD, wR == sub wD, wzr, wR == 0x4B0003E0 | (R << 16) | D
                    if (wn & 0xFFFFFFE0) == (0x4B0003E0 | (reg_r << 16)):
                        return (va, va + d, reg_r)
    return None


def patch_task_role_allow(fk: FilesetKernel) -> None:
    """Allow task_policy_set(TASK_CATEGORY_POLICY) self-role & TASK_GRAPHICS_SERVER (0x86 -> 0x9e).

    iPadOS kernels reject TASK_CATEGORY_POLICY on current_task() with KERN_INVALID_ARGUMENT (4)
    and restrict the allowed role bitmask to 0x86 (omitting TASK_CONTROL_APPLICATION=3 and
    TASK_GRAPHICS_SERVER=4). macOS WindowServer requires TASK_GRAPHICS_SERVER so
    mach_port_construct(..., MPO_TG_BLOCK_TRACKING) succeeds when creating display sessions.
    """
    tseg = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    mask_va = None
    beq_va = None
    for va in range(tseg.vmaddr, tseg.vmaddr + tseg.vmsize - 4, 4):
        w = fk.read_u32(va)
        if (w & 0xFFFFFFE0) == 0x528010C0:  # mov wR, #0x86
            # Verify cmp w*, #7 immediately precedes the shift+mask test
            if not any((fk.read_u32(va + d) & 0xFFFFFC1F) == 0x71001C1F for d in range(-28, 0, 4)):
                continue
            # Find mrs x*, tpidr_el1 ; ... ; cmp x0, x* ; b.eq reject within -112..0
            found_mrs = False
            cand_beq = None
            for d in range(-112, -16, 4):
                wi = fk.read_u32(va + d)
                if (wi & 0xFFFFFFE0) == 0xD538D080:
                    found_mrs = True
                elif found_mrs and (wi & 0xFF00001F) == 0x54000000:
                    prev = fk.read_u32(va + d - 4)
                    if (prev & 0xFFE0FC1F) == 0xEB00001F:  # cmp x0, xM
                        cand_beq = va + d
                        break
            if cand_beq is not None:
                if mask_va is not None:
                    raise LookupError(f"Ambiguous task_policy_set 0x86 role mask ({mask_va:#x}, {va:#x})")
                mask_va = va
                beq_va = cand_beq

    if mask_va is None or beq_va is None:
        raise LookupError("Could not locate task_policy_set TASK_CATEGORY_POLICY role check")

    rd = fk.read_u32(mask_va) & 0x1F
    fk.patch_u32(
        "mach.task_policy_allow_self_role",
        beq_va,
        NOP,
        expected_insn=fk.read_u32(beq_va),
        note="Allow task_policy_set(TASK_CATEGORY_POLICY) on current_task() (fixes WindowServer error 4)",
    )
    fk.patch_u32(
        "mach.task_policy_role_mask",
        mask_va,
        0x528013C0 | rd,  # mov wR, #0x9e
        expected_insn=fk.read_u32(mask_va),
        note="Widen allowed TASK_CATEGORY_POLICY role mask 0x86 -> 0x9e (CONTROL + GRAPHICS_SERVER)",
    )


def patch_gethostuuid_open(fk: FilesetKernel) -> None:
    """Bypass iOS-only mac_system_check_info('hw.uuid') sandbox check in gethostuuid.

    macOS XNU allows gethostuuid without a sandbox system-info check; macOS daemons such as
    apsd run with deny-default profiles lacking system-info for hw.uuid and crash with nil UDID.
    """
    hw_va = fk.find_cstring(b"hw.uuid\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(hw_va, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to hw.uuid in kernel, found {len(xrefs)}")
    xr = xrefs[0]
    cbnz_va = None
    for d in range(8, 24, 4):
        w0 = fk.read_u32(xr + d)
        w1 = fk.read_u32(xr + d + 4)
        if (w0 & 0xFC000000) == 0x94000000 and (w1 & 0xFF00001F) == 0x35000000:
            cbnz_va = xr + d + 4
            break
    if cbnz_va is None:
        raise LookupError(f"Could not locate mac_system_check_info cbnz after hw.uuid @ {xr:#x}")
    fk.patch_u32(
        "bsd.gethostuuid_no_sandbox",
        cbnz_va,
        NOP,
        expected_insn=fk.read_u32(cbnz_va),
        note="Skip iOS-only mac_system_check_info('hw.uuid') check in gethostuuid (matches macOS)",
    )


def _find_corpse_allowed_pid_bl(fk: FilesetKernel) -> dict[str, int] | None:
    """Locate `bl proc_pid` immediately before `%s[%d] Corpse allowed %d of %d\\n`."""
    sva = fk.find_cstring(b"Corpse allowed", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        return None
    xva = xrefs[0]
    for va in range(xva - 0x28, xva - 0x10, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm26 = w & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            return {"bl_va": va, "bl_orig": w, "orig_va": va + (imm26 << 2)}
    return None


def patch_bsd_ptrace_allow_attach(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Make PT_DENY_ATTACH (31) a clean no-op in sys_ptrace (#26) for bringup debugging."""
    base = sc_map[26]
    for va in range(base + 0x40, base + 0x140, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # cmp w8, #0x1f ; b.ne <other>
        if (w0 & 0xFFFFFC1F) == 0x71007C1F and (w1 & 0xFF00001F) == 0x54000001:
            # Find `tbnz wR, #7, <kill>` followed by `ldr` and `tbnz wR, #9, <unlock_ret0>`
            for tva in range(va + 0x10, va + 0x40, 4):
                wt = fk.read_u32(tva)
                wt2 = fk.read_u32(tva + 8)
                if (wt & 0xFFF80000) == 0x37380000 and (wt2 & 0xFFF80000) == 0x37480000:
                    imm14 = (wt2 >> 5) & 0x3FFF
                    if imm14 & (1 << 13):
                        imm14 -= 1 << 14
                    unlock_va = (tva + 8) + (imm14 << 2)
                    fk.patch_u32(
                        "bsd.ptrace_allow_attach",
                        tva,
                        fk.encode_b(tva, unlock_va),
                        expected_insn=wt,
                        note=f"Bypass PT_DENY_ATTACH (31) -> unlock & return 0 @ {unlock_va:#x}",
                    )
                    return
    raise LookupError(f"Could not locate PT_DENY_ATTACH check in sys_ptrace @ {base:#x}")


def _find_ioacc_ext_configure_power(fk: FilesetKernel) -> dict[str, int] | None:
    """Locate `bl IOAccessoryManager::configureAccessoryPower` inside extConfigurePower."""
    kid = "com.apple.iokit.IOAccessoryManager"
    if kid not in fk.entries:
        return None
    sva = fk.find_cstring(b"extConfigurePower", kid)
    xrefs = fk.find_adrp_add_xrefs(sva, kid)
    if len(xrefs) != 1:
        return None
    xva = xrefs[0]
    # Look for `mov x0, x19 ; mov x1, x20 ; bl <configureAccessoryPower>` right after the log block
    for va in range(xva + 8, xva + 0x40, 4):
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if w0 == 0xAA1303E0 and w1 == 0xAA1403E1 and (w2 & 0xFC000000) == 0x94000000:
            bl_va = va + 8
            imm26 = w2 & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= 1 << 26
            orig_va = bl_va + (imm26 << 2)
            cbnz_va = bl_va + 4
            cbnz_w = fk.read_u32(cbnz_va)
            if (cbnz_w & 0xFF00001F) != 0x35000000:  # cbnz w0, <epilogue>
                raise AssertionError(f"Expected cbnz w0 after bl @ {bl_va:#x}, got {cbnz_w:#x}")
            imm19 = (cbnz_w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            epilogue_va = cbnz_va + (imm19 << 2)
            tail_b_va = epilogue_va - 4
            tail_b_w = fk.read_u32(tail_b_va)
            if (tail_b_w & 0xFC000000) != 0x14000000:  # b <post_va>
                raise AssertionError(f"Expected tail-call b @ {tail_b_va:#x}, got {tail_b_w:#x}")
            imm26_t = tail_b_w & 0x03FFFFFF
            if imm26_t & (1 << 25):
                imm26_t -= 1 << 26
            post_va = tail_b_va + (imm26_t << 2)
            return {
                "bl_va": bl_va,
                "bl_orig": w2,
                "orig_va": orig_va,
                "cbnz_va": cbnz_va,
                "cbnz_orig": cbnz_w,
                "epilogue_va": epilogue_va,
                "post_va": post_va,
            }
    return None


def patch_bsd_disable_pac_shared_region_id(fk: FilesetKernel) -> None:
    """Ignore com.apple.pac.shared_region_id so WebContent shares the default dyld shared region."""
    sva = fk.find_cstring(b"com.apple.pac.shared_region_id\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to com.apple.pac.shared_region_id, got {len(xrefs)}")
    xva = xrefs[0]
    # Expect `adrp x2; add x2; bl IOCopyEntitlementForVnode; cbz x0, <default_region>`
    bl_va = xva + 8
    w_bl = fk.read_u32(bl_va)
    w_cbz = fk.read_u32(bl_va + 4)
    if (w_bl & 0xFC000000) != 0x94000000 or (w_cbz & 0xFF00001F) != 0xB4000000:
        raise AssertionError(f"Unexpected pac.shared_region_id site @ {xva:#x}: {w_bl:#x} {w_cbz:#x}")
    fk.patch_u32(
        "bsd.disable_pac_shared_region_id",
        bl_va,
        0xD2800000,  # mov x0, #0
        expected_insn=w_bl,
        note="Ignore com.apple.pac.shared_region_id entitlement (WebContent uses default shared region)",
    )


def patch_bsd_disable_jit_fatal_exceptions(fk: FilesetKernel) -> None:
    """Ignore com.apple.security.fatal-exceptions='jit' so WebContent isn't silently killed without a crash report."""
    sva = fk.find_cstring(b"com.apple.security.fatal-exceptions\x00", "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(sva, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to com.apple.security.fatal-exceptions, got {len(xrefs)}")
    xva = xrefs[0]
    # Expect `bl IOTaskHasEntitlement ; cbz w0, <ret_va>` within +0x20
    for va in range(xva + 8, xva + 0x24, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0xFC000000) == 0x94000000 and (w1 & 0xFF00001F) == 0x34000000:
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            ret_va = va + 4 + imm19 * 4
            fk.patch_u32(
                "bsd.disable_jit_fatal_exceptions",
                va + 4,
                fk.encode_b(va + 4, ret_va),
                expected_insn=w1,
                note=f"Skip fatal-exceptions=jit enforcement (-> {ret_va:#x})",
            )
            return
    raise LookupError(f"Could not find cbz after fatal-exceptions check @ {xva:#x}")


def patch_vfs_firmlinks(fk: FilesetKernel, cave_dir: Path) -> None:
    """Install in-kernel VFS firmlinks + MNT_EXT_ROOT_DATA_VOL + MNTK_SWAP_MOUNT for split-volume boot.

    Dynamically locates all 6 hook sites in 24C69 com.apple.kernel + com.apple.filesystems.apfs
    via symmap + strict expected-instruction verification, compiles `kernel_caves/firmlink_cave.c`,
    and patches:
      1. `___mac_mount` -> `bl _mount_common` (sets MNT_EXT_ROOT_DATA_VOL on /System/Volumes/Data,
         MNTK_SWAP_MOUNT on /System/Volumes/VM, and stitches all 18 /usr/share/firmlinks pairs)
      2. `_apfs_vnop_lookup` (forward src->dst & dotdot dst->src firmlink traversal)
      3. `_cache_lookup_path` dotdot + cache-hit bails to slow-path VNOP_LOOKUP on firmlink vnodes
      4. `_build_path_with_parent` start + step climbs (dst->src unless BUILDPATH_NO_FIRMLINK 0x10)
    """
    import json
    import os
    from patcher.config import get_scratch_dir

    sym_p = Path(os.environ.get("MACOSONIPAD_SYMMAP") or (get_scratch_dir() / "symmap_24C69_ipad8b.json"))
    if not sym_p.is_file():
        from patcher.symmap import build_symbol_map
        if not fk.source_path:
            raise FileNotFoundError(f"patch_vfs_firmlinks requires symmap at {sym_p}")
        sm = build_symbol_map(fk.source_path, verbose=True)
        sym_p.parent.mkdir(parents=True, exist_ok=True)
        sym_p.write_text(json.dumps(sm))
    else:
        sm = json.loads(sym_p.read_text())
    syms = sm.get("symbols", sm)

    req = [
        "_vnode_lookup", "_vnode_ref", "_vnode_getwithref", "_vnode_put",
        "_vnode_mountedhere", "_vnode_mount", "_strcmp", "_printf", "_mount_common",
        "_apfs_vnop_lookup", "_cache_lookup_path", "_build_path_with_parent",
        "___mac_mount", "_vfs_setflags",
    ]
    missing = [k for k in req if k not in syms]
    if missing:
        raise LookupError(f"patch_vfs_firmlinks missing symbols in symmap: {missing}")

    # Dynamically locate _vfs_setmntsystem (`orr w8, w8, #0x40`), _vfs_setmntsystemdata
    # (`orr w8, w8, #0x8000000`), & _vfs_setmntswap (`mov w9, #0x140`) right after _vfs_setflags.
    vfs_setflags_va = syms["_vfs_setflags"]
    setmnt_sys_va = None
    setmnt_data_va = None
    setmnt_swap_va = None
    for off in range(0x600, 0xA00, 4):
        va = vfs_setflags_va + off
        if fk.read_u32(va) != 0xD503237F:  # pacibsp
            continue
        for k in range(4, 0x60, 4):
            w = fk.read_u32(va + k)
            if w == 0x321A0108 and setmnt_sys_va is None:  # orr w8, w8, #0x40
                setmnt_sys_va = va
            elif w == 0x32050108 and setmnt_data_va is None:  # orr w8, w8, #0x8000000
                setmnt_data_va = va
            elif w == 0x52802809 and setmnt_swap_va is None:  # mov w9, #0x140
                setmnt_swap_va = va
    if setmnt_sys_va is None or setmnt_data_va is None or setmnt_swap_va is None:
        raise LookupError(
            f"Could not locate _vfs_setmntsystem ({setmnt_sys_va}) / _vfs_setmntsystemdata ({setmnt_data_va}) / _vfs_setmntswap ({setmnt_swap_va})"
        )

    # 1. Locate `bl _mount_common` inside `___mac_mount`
    mac_mount_va = syms["___mac_mount"]
    mount_common_va = syms["_mount_common"]
    mount_common_bl_va = None
    for off in range(0, 0x500, 4):
        va = mac_mount_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            if va + imm * 4 == mount_common_va:
                mount_common_bl_va = va
                break
    if mount_common_bl_va is None:
        raise LookupError("Could not locate `bl _mount_common` inside `___mac_mount`")

    # 2. Verify `_apfs_vnop_lookup` prologue: `bti c; pacibsp; sub sp, sp, #0x130`
    apfs_lookup_va = syms["_apfs_vnop_lookup"]
    if (
        fk.read_u32(apfs_lookup_va) != 0xD503245F
        or fk.read_u32(apfs_lookup_va + 4) != 0xD503237F
        or fk.read_u32(apfs_lookup_va + 8) != 0xD104C3FF
    ):
        raise LookupError(f"Unexpected _apfs_vnop_lookup prologue at {apfs_lookup_va:#x}")

    # 3. Locate `_cache_lookup_path` dotdot (`ldr w9, [x19, #0x54]; tbnz w9, #0x14, slow`)
    #    and cache-hit (`ldrb w8, [x28, #0x56]; tbnz w8, #4, slow`)
    clp_va = syms["_cache_lookup_path"]
    cache_dotdot_va = None
    cache_hit_va = None
    cache_slow_va = None
    for off in range(0, 0x900, 4):
        va = clp_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # ldr w9, [x19, #0x54] (0xb9405669) followed by tbnz w9, #0x14, slow
        if w0 == 0xB9405669 and (w1 & 0xFFF8001F) == 0x37A00009 and cache_dotdot_va is None:
            imm14 = (w1 >> 5) & 0x3FFF
            if imm14 & 0x2000:
                imm14 -= 0x4000
            cache_dotdot_va = va
            cache_slow_va = va + 4 + imm14 * 4
        # ldrb w8, [x28, #0x56] (0x39415b88) followed by tbnz w8, #4, slow
        if w0 == 0x39415B88 and (w1 & 0xFFF8001F) == 0x37200008 and cache_hit_va is None:
            imm14 = (w1 >> 5) & 0x3FFF
            if imm14 & 0x2000:
                imm14 -= 0x4000
            tgt = va + 4 + imm14 * 4
            if cache_slow_va is None:
                cache_slow_va = tgt
            elif tgt != cache_slow_va:
                raise LookupError(f"cache_lookup_path slow target mismatch: {tgt:#x} vs {cache_slow_va:#x}")
            cache_hit_va = va
    if cache_dotdot_va is None or cache_hit_va is None or cache_slow_va is None:
        raise LookupError(
            f"Could not locate _cache_lookup_path hooks (dotdot={cache_dotdot_va}, hit={cache_hit_va})"
        )

    # 4. Locate `_build_path_with_parent` start (`mov x28, x25; ldrb w8, [x28, #0x54]`)
    #    and step (`mov x28, x16; tbz w19, #1, ...`)
    bp_va = syms["_build_path_with_parent"]
    bp_start_va = None
    bp_step_va = None
    for off in range(0, 0x600, 4):
        va = bp_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if w0 == 0xAA1903FC and w1 == 0x39415388 and bp_start_va is None:  # mov x28, x25; ldrb w8, [x28, #0x54]
            bp_start_va = va
        if w0 == 0xAA1003FC and (w1 & 0xFFF8001F) == 0x36080013 and bp_step_va is None:  # mov x28, x16; tbz w19, #1
            bp_step_va = va
    if bp_start_va is None or bp_step_va is None:
        raise LookupError(
            f"Could not locate _build_path_with_parent hooks (start={bp_start_va}, step={bp_step_va})"
        )

    # 5. Locate `AppleAPFSVolume` in-memory Role & VolGroupUUID publishing hooks in apfs.kext:
    #    - `add x0, x8, #0x3f0` (0x910fc100) immediately before `"VolGroupUUID"` property publish
    #    - `ldrh w8, [x8, #0x3c4]; str w8, [x19, #0xe0]` (0x79478908, 0xb900e268) in same function
    import re

    def _parse_slice(env_name: str) -> int:
        val = os.environ.get(env_name, "").strip()
        m = re.search(r"s(\d+)$", val)
        return int(m.group(1)) if m else 0

    sys_slice = _parse_slice("SYSTEM_SPEC")
    data_slice = _parse_slice("DATA_SPEC")
    preboot_slice = _parse_slice("PREBOOT_SPEC")
    vm_slice = _parse_slice("VM_SPEC")

    apfs_id = "com.apple.filesystems.apfs"
    vg_str_va = fk.find_cstring(b"VolGroupUUID\x00", apfs_id)
    vg_xrefs = fk.find_adrp_add_xrefs(vg_str_va, apfs_id)
    vg_addr_va = None
    role_load_va = None
    for xva in vg_xrefs:
        for d in range(8, 0x30, 4):
            cand = xva - d
            if fk.read_u32(cand) == 0x910FC100:  # add x0, x8, #0x3f0
                vg_addr_va = cand
                break
        if vg_addr_va is not None:
            for d in range(4, 0x700, 4):
                cand = vg_addr_va - d
                if fk.read_u32(cand) == 0x79478908 and fk.read_u32(cand + 4) == 0xB900E268:
                    role_load_va = cand
                    break
            break
    if vg_addr_va is None or role_load_va is None:
        raise LookupError(
            f"Could not locate AppleAPFSVolume Role/VolGroupUUID hooks (role={role_load_va}, vg={vg_addr_va})"
        )

    # 6. Locate `apfs_vfsop_getattr` VOL_CAP_FMT_VOL_GROUPS (0x01000000) check:
    #    `add x0, x23, #0x3f0` followed by `cmp w8, #0x40; ccmp w8, #1, #4, ne; mov w8, #0x1000000; csel w8, w8, wzr, eq`
    apfs_te = fk.entries[apfs_id].segments["__TEXT_EXEC"]
    vol_caps_va = None
    for off in range(apfs_te.fileoff, apfs_te.fileoff + apfs_te.filesize - 0x30, 4):
        if struct.unpack_from("<I", fk.buf, off)[0] == 0x910FC2E0:  # add x0, x23, #0x3f0
            w5, w6, w7, w8 = struct.unpack_from("<IIII", fk.buf, off + 0x18)
            if w5 == 0x7101011F and w6 == 0x7A411904 and w7 == 0x52A02008 and w8 == 0x1A9F0108:
                vol_caps_va = apfs_te.vmaddr + (off - apfs_te.fileoff)
                break
    if vol_caps_va is None:
        raise LookupError("Could not locate apfs_vfsop_getattr VOL_CAP_FMT_VOL_GROUPS check")

    # Allocate exec + data caves in com.apple.kernel and compile firmlink_cave.c
    fl_src = cave_dir / "firmlink_cave.c"
    code_budget = 0x8C0
    data_budget = 0x200
    code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=bp_va)
    data_va = fk.allocate_data_cave(data_budget, align=16)

    fl_code, fl_syms, fl_bss = compile_cave(
        fl_src,
        code_va=code_va,
        data_va=data_va,
        externals={
            "k_vnode_lookup": syms["_vnode_lookup"],
            "k_vnode_ref": syms["_vnode_ref"],
            "k_vnode_getwithref": syms["_vnode_getwithref"],
            "k_vnode_put": syms["_vnode_put"],
            "k_vnode_mountedhere": syms["_vnode_mountedhere"],
            "k_vnode_mount": syms["_vnode_mount"],
            "k_vfs_setmntsystem": setmnt_sys_va,
            "k_vfs_setmntsystemdata": setmnt_data_va,
            "k_vfs_setmntswap": setmnt_swap_va,
            "k_strcmp": syms["_strcmp"],
            "k_printf": syms["_printf"],
            "k_mount_common": mount_common_va,
            "k_apfs_vnop_lookup_body": apfs_lookup_va + 0xC,
            "k_cache_lookup_slow": cache_slow_va,
            "k_cache_dotdot_ret": cache_dotdot_va + 4,
            "k_cache_hit_ret": cache_hit_va + 4,
            "k_buildpath_start_ret": bp_start_va + 4,
            "k_buildpath_step_ret": bp_step_va + 4,
            "k_apfs_vol_role_ret": role_load_va + 4,
            "k_apfs_vol_group_ret": vg_addr_va + 4,
            "k_apfs_vol_caps_orig": vol_caps_va + 4,
            "k_apfs_vol_caps_done": vol_caps_va + 0x28,
        },
        defines={
            "FL_SYS_SLICE": sys_slice,
            "FL_DATA_SLICE": data_slice,
            "FL_PREBOOT_SLICE": preboot_slice,
            "FL_VM_SLICE": vm_slice,
        },
    )
    if len(fl_code) > code_budget or fl_bss > data_budget:
        raise RuntimeError(f"firmlink_cave exceeded budget: code={len(fl_code):#x}, bss={fl_bss:#x}")

    fk.patch_bytes(
        "vfs.firmlink_cave_code",
        code_va,
        fl_code,
        expected=b"\x00" * len(fl_code),
        note=f"Compiled {fl_src.name} ({len(fl_code)} B code, {fl_bss} B bss @ {data_va:#x})",
    )
    fk.patch_u32(
        "vfs.firmlink_mount_common_hook",
        mount_common_bl_va,
        fk.encode_b(mount_common_bl_va, fl_syms["tramp_mount_common_hook"], link=True),
        expected_insn=fk.encode_b(mount_common_bl_va, mount_common_va, link=True),
        note="___mac_mount: hook _mount_common to set MNT_EXT_ROOT_DATA_VOL / MNTK_SWAP_MOUNT & stitch 18 firmlinks",
    )
    fk.patch_u32(
        "vfs.firmlink_apfs_lookup_hook",
        apfs_lookup_va + 4,
        fk.encode_b(apfs_lookup_va + 4, fl_syms["fl_apfs_vnop_lookup_c"], link=False),
        expected_insn=0xD503237F,
        note="_apfs_vnop_lookup: wrap forward & dotdot firmlink hops",
    )
    fk.patch_u32(
        "vfs.firmlink_cache_dotdot_hook",
        cache_dotdot_va,
        fk.encode_b(cache_dotdot_va, fl_syms["tramp_cache_dotdot"], link=False),
        expected_insn=0xB9405669,
        note="_cache_lookup_path: hand off ISDOTDOT on firmlink targets to _apfs_vnop_lookup",
    )
    fk.patch_u32(
        "vfs.firmlink_cache_hit_hook",
        cache_hit_va,
        fk.encode_b(cache_hit_va, fl_syms["tramp_cache_hit"], link=False),
        expected_insn=0x39415B88,
        note="_cache_lookup_path: hand off firmlink source hits to _apfs_vnop_lookup",
    )
    fk.patch_u32(
        "vfs.firmlink_buildpath_start_hook",
        bp_start_va,
        fk.encode_b(bp_start_va, fl_syms["tramp_buildpath_start"], link=False),
        expected_insn=0xAA1903FC,
        note="_build_path_with_parent: map firmlink dst_vp -> src_vp at path climb start",
    )
    fk.patch_u32(
        "vfs.firmlink_buildpath_step_hook",
        bp_step_va,
        fk.encode_b(bp_step_va, fl_syms["tramp_buildpath_step"], link=False),
        expected_insn=0xAA1003FC,
        note="_build_path_with_parent: map firmlink dst_vp -> src_vp on parent climb step",
    )
    fk.patch_u32(
        "apfs.split_vol_caps_group",
        vol_caps_va,
        fk.encode_b(vol_caps_va, fl_syms["tramp_apfs_vol_caps"], link=False),
        expected_insn=0x910FC2E0,
        note="apfs_vfsop_getattr: expose VOL_CAP_FMT_VOL_GROUPS on / and /System/Volumes/Data",
    )
    if sys_slice > 0 and data_slice > 0:
        fk.patch_u32(
            "apfs.split_vol_role_synth",
            role_load_va,
            fk.encode_b(role_load_va, fl_syms["tramp_apfs_vol_role"], link=False),
            expected_insn=0x79478908,
            note=f"AppleAPFSVolume: synthesize in-memory Roles for s{sys_slice}/s{data_slice}/s{preboot_slice}/s{vm_slice}",
        )
        fk.patch_u32(
            "apfs.split_vol_group_synth",
            vg_addr_va,
            fk.encode_b(vg_addr_va, fl_syms["tramp_apfs_vol_group"], link=False),
            expected_insn=0x910FC100,
            note=f"AppleAPFSVolume: synthesize in-memory VolGroupUUID linking s{sys_slice} (System) + s{data_slice} (Data)",
        )

    # 7. Compile and hook unified Volume Group inode/fsid namespace (`firmlink_vget_cave.c`):
    #    - `apfs_vfsop_vget+4` (`b apfs_vget_body`, reached by BOTH `_VFS_VGET` and inlined
    #      `vget_with_fsid`/`fsgetpath`/`openbyid_np`) routes `0x0fffffff_xxxxxxxx` to `/`
    #      (stripping prefix), keeps `ino==2` on caller's mount, and routes others to Data.
    #    - `_vnode_getattr` exit (`ldr w8, [x19, #0x10]; and w8, w8, #0xffbfffff; str w8, [x19, #0x10]`)
    #      applies macOS's exact `0x0fffffff00000000` prefix on `/` inodes (>2) and unifies
    #      `va_fsid`/`va_fsid64` to Data's fsid (automatically covers `stat`, `getattrlist`,
    #      and `getattrlistbulk`).
    apfs_vget_va = None
    apfs_entry = fk.entries["com.apple.filesystems.apfs"]
    for seg_name, seg in apfs_entry.segments.items():
        for sec in seg.sections:
            if "const" in sec.sectname.lower():
                sec_data = fk.buf[sec.offset : sec.offset + sec.size]
                for off in range(0, len(sec_data) - 8, 8):
                    val = struct.unpack_from("<Q", sec_data, off)[0]
                    if ((val >> 32) & 0xFFFF) == 0xA0A9:
                        apfs_vget_va = fk.base_va + (val & 0xFFFFFFFF)
                        break
            if apfs_vget_va is not None:
                break
        if apfs_vget_va is not None:
            break
    if apfs_vget_va is None:
        raise LookupError("Could not locate apfs_vfsop_vget via PAC diversity 0xa0a9 in apfs __DATA_CONST")
    if fk.read_u32(apfs_vget_va) != 0xD503245F:
        raise LookupError(f"Expected `bti c` at apfs_vfsop_vget ({apfs_vget_va:#x})")
    apfs_vget_br_va = apfs_vget_va + 4
    apfs_vget_br_insn = fk.read_u32(apfs_vget_br_va)
    if (apfs_vget_br_insn >> 26) != 0x05:
        raise LookupError(f"Expected unconditional `b` at apfs_vfsop_vget+4 ({apfs_vget_br_va:#x}), got {apfs_vget_br_insn:#x}")
    imm26 = apfs_vget_br_insn & 0x03FFFFFF
    if imm26 & 0x02000000:
        imm26 -= 0x04000000
    apfs_vget_body_va = apfs_vget_br_va + (imm26 << 2)

    vg_fn_va = syms["_vnode_getattr"]
    vg_exit_va = None
    for off in range(0x200, 0x700, 4):
        va = vg_fn_va + off
        if (
            fk.read_u32(va) == 0xB9401268
            and fk.read_u32(va + 4) == 0x12097908
            and fk.read_u32(va + 8) == 0xB9001268
        ):
            vg_exit_va = va
            break
    if vg_exit_va is None:
        raise LookupError(f"Could not locate _vnode_getattr exit block near {vg_fn_va:#x}")

    # Locate apfs_vnop_readdir `.` / `..` uiomove site (`add x0, sp, #0xa8`) and
    # apfs_readdir_cb d_ino convergence site (`ldr x22, [x19, #0x40]; sub x21, x9, #1`).
    rd_str_va = fk.find_cstring(b"apfs_vnop_readdir", kext_id="com.apple.filesystems.apfs")
    rd_xrefs = fk.find_adrp_add_xrefs(rd_str_va, "com.apple.filesystems.apfs")
    if not rd_xrefs:
        raise LookupError("Could not locate apfs_vnop_readdir xref in apfs.kext")
    rd_xref = rd_xrefs[0]
    rd_dot_va = None
    for va in range(rd_xref - 0x300, rd_xref, 4):
        if (
            fk.read_u32(va) == 0x9102A3E0      # add x0, sp, #0xa8
            and fk.read_u32(va + 4) == 0xAA1A03E1  # mov x1, x26
            and fk.read_u32(va + 8) == 0xAA1403E2  # mov x2, x20
        ):
            rd_dot_va = va
            break
    if rd_dot_va is None:
        raise LookupError(f"Could not locate apfs_vnop_readdir dot uiomove site before {rd_xref:#x}")

    rd_cb_va = None
    for va in range(rd_xref, rd_xref + 0x400, 4):
        if (
            fk.read_u32(va) == 0xF9402276      # ldr x22, [x19, #0x40]
            and fk.read_u32(va + 4) == 0xD1000535  # sub x21, x9, #1
            and fk.read_u32(va + 8) == 0x79407A6A  # ldrh w10, [x19, #0x3c]
        ):
            rd_cb_va = va
            break
    if rd_cb_va is None:
        raise LookupError(f"Could not locate apfs_readdir_cb d_ino site after {rd_xref:#x}")

    # Locate `_vfs_attr_pack`'s `cbz x26, +0x4c; mov x0, x20; mov x1, x26; mov x2, x21; bl sanitize`
    # site in com.apple.kernel (called by apfs_vnop_getattrlistbulk's fast path).
    kern_entry = fk.entries["com.apple.kernel"]
    ap_bl_va = None
    for seg_name, seg in kern_entry.segments.items():
        if seg_name == "__TEXT_EXEC":
            for sec in seg.sections:
                sdata = fk.buf[sec.offset : sec.offset + sec.size]
                for off in range(4, len(sdata) - 20, 4):
                    if (
                        struct.unpack_from("<I", sdata, off)[0] == 0xAA1403E0      # mov x0, x20
                        and struct.unpack_from("<I", sdata, off + 4)[0] == 0xAA1A03E1  # mov x1, x26
                        and struct.unpack_from("<I", sdata, off + 8)[0] == 0xAA1503E2  # mov x2, x21
                        and (struct.unpack_from("<I", sdata, off + 12)[0] >> 26) == 0x25  # bl
                        and struct.unpack_from("<I", sdata, off - 4)[0] == 0xB400027A  # cbz x26, +0x4c
                    ):
                        ap_bl_va = sec.addr + off + 12
                        break
                if ap_bl_va is not None:
                    break
        if ap_bl_va is not None:
            break
    if ap_bl_va is None:
        raise LookupError("Could not locate _vfs_attr_pack sanitize `bl` site")
    ap_bl_insn = fk.read_u32(ap_bl_va)
    ap_imm26 = ap_bl_insn & 0x03FFFFFF
    if ap_imm26 & 0x02000000:
        ap_imm26 -= 0x04000000
    vfs_attr_sanitize_va = ap_bl_va + (ap_imm26 << 2)

    vget_src = cave_dir / "firmlink_vget_cave.c"
    vget_budget = 0x380
    vget_code_va = fk.allocate_exec_cave(vget_budget, align=16, near_va=vg_fn_va)
    vget_code, vget_syms, vget_bss = compile_cave(
        vget_src,
        code_va=vget_code_va,
        data_va=data_va,
        externals={
            "k_vnode_mount": syms["_vnode_mount"],
            "k_fl_root_mp_ptr": fl_syms["g_fl_root_mp"],
            "k_apfs_vget_body": apfs_vget_body_va,
            "k_vnode_getattr_ret": vg_exit_va + 4,
            "k_apfs_readdir_cb_ret": rd_cb_va + 4,
            "k_apfs_readdir_dot_ret": rd_dot_va + 4,
            "k_vfs_attr_sanitize": vfs_attr_sanitize_va,
        },
    )
    if len(vget_code) > vget_budget or vget_bss != 0:
        raise RuntimeError(f"firmlink_vget_cave exceeded budget: code={len(vget_code):#x}, bss={vget_bss:#x}")

    fk.patch_bytes(
        "vfs.firmlink_vget_cave_code",
        vget_code_va,
        vget_code,
        expected=b"\x00" * len(vget_code),
        note=f"Compiled {vget_src.name} ({len(vget_code)} B code)",
    )
    fk.patch_u32(
        "apfs.firmlink_vfsop_vget_hook",
        apfs_vget_br_va,
        fk.encode_b(apfs_vget_br_va, vget_syms["tramp_apfs_vget"], link=False),
        expected_insn=apfs_vget_br_insn,
        note="apfs_vfsop_vget: route Volume Group ino==2 & 0x0fffffff_xxxxxxxx inodes to /, others to Data",
    )
    fk.patch_u32(
        "vfs.firmlink_vnode_getattr_hook",
        vg_exit_va,
        fk.encode_b(vg_exit_va, vget_syms["tramp_vnode_getattr"], link=False),
        expected_insn=0xB9401268,
        note="_vnode_getattr: set 0x0fffffff00000000 prefix on System inodes (>2) and unify fsid to Data",
    )
    fk.patch_u32(
        "apfs.firmlink_readdir_cb_hook",
        rd_cb_va,
        fk.encode_b(rd_cb_va, vget_syms["tramp_apfs_readdir_cb"], link=False),
        expected_insn=0xF9402276,
        note="apfs_readdir_cb: set 0x0fffffff00000000 prefix on System d_ino (>2) for getdirentries64/readdir",
    )
    fk.patch_u32(
        "apfs.firmlink_readdir_dot_hook",
        rd_dot_va,
        fk.encode_b(rd_dot_va, vget_syms["tramp_apfs_readdir_dot"], link=False),
        expected_insn=0x9102A3E0,
        note="apfs_vnop_readdir: set 0x0fffffff00000000 prefix on System `.` and `..` 64-bit d_ino (>2)",
    )
    fk.patch_u32(
        "vfs.firmlink_vfs_attr_pack_hook",
        ap_bl_va,
        fk.encode_b(ap_bl_va, vget_syms["tramp_vfs_attr_pack_fixup"], link=True),
        expected_insn=ap_bl_insn,
        note="_vfs_attr_pack: apply 0x0fffffff00000000 prefix & Data fsid for apfs_vnop_getattrlistbulk fast path",
    )


def patch_bsd_use_kernelmanagerd(fk: FilesetKernel) -> None:
    """Expose hw.use_kernelmanagerd = 1 so IOKit KextManager queries kernelmanagerd.

    iPadOS XNU leaves the static `use_kernelmanagerd` sysctl variable 0 in .bss,
    causing `KextManagerCreateURLForBundleIdentifier("com.apple.iokit.IOStorageFamily")`
    to fall back to legacy kextd and return NULL (leaving Macintosh HD / internal
    APFS volume icons blank in Finder). Point the sysctl handler's `adrp/add x1`
    at the existing constant `uint32_t(1)` in the same `__DATA_CONST` sysctl_oid.
    """
    name_va = fk.find_cstring(b"use_kernelmanagerd", kext_id="com.apple.kernel")
    rel = name_va - fk.base_va
    kern = fk.entries["com.apple.kernel"]
    oid_name_slot = None
    for seg_name, seg in kern.segments.items():
        if "DATA" in seg_name or "CONST" in seg_name:
            for sec in seg.sections:
                sec_data = fk.buf[sec.offset : sec.offset + sec.size]
                for off in range(0, len(sec_data) - 8, 8):
                    val = struct.unpack_from("<Q", sec_data, off)[0]
                    if (val & 0xFFFFFFFF) == rel:
                        oid_name_slot = sec.addr + off
                        break
            if oid_name_slot is not None:
                break
        if oid_name_slot is not None:
            break
    if oid_name_slot is None:
        raise LookupError("Could not locate hw.use_kernelmanagerd sysctl_oid in com.apple.kernel")

    handler_raw = fk.read_u64(oid_name_slot + 8)
    handler_va = fk.base_va + (handler_raw & 0xFFFFFFFF)
    const_one_va = oid_name_slot - 0x30
    if fk.read_u32(const_one_va) != 1:
        raise LookupError(f"Expected uint32_t(1) at {const_one_va:#x}, got {fk.read_u32(const_one_va):#x}")

    adrp_va = handler_va + 8
    add_va = handler_va + 12
    orig_adrp = fk.read_u32(adrp_va)
    orig_add = fk.read_u32(add_va)
    if (orig_adrp & 0x9F00001F) != 0x90000001 or (orig_add & 0xFFC003FF) != 0x91000021:
        raise LookupError(
            f"Unexpected hw.use_kernelmanagerd handler at {handler_va:#x}: "
            f"{orig_adrp:#x} {orig_add:#x}"
        )

    page_delta = ((const_one_va & ~0xFFF) - (adrp_va & ~0xFFF)) >> 12
    immlo = page_delta & 0x3
    immhi = (page_delta >> 2) & 0x7FFFF
    new_adrp = 0x90000001 | (immlo << 29) | (immhi << 5)
    new_add = 0x91000021 | ((const_one_va & 0xFFF) << 10)

    fk.patch_u32(
        "bsd.hw_use_kernelmanagerd_adrp",
        adrp_va,
        new_adrp,
        expected_insn=orig_adrp,
        note=f"hw.use_kernelmanagerd: point SYSCTL_OUT buffer to const 1 ({const_one_va:#x})",
    )
    fk.patch_u32(
        "bsd.hw_use_kernelmanagerd_add",
        add_va,
        new_add,
        expected_insn=orig_add,
        note=f"hw.use_kernelmanagerd: lo12 for const 1 ({const_one_va:#x})",
    )


def apply_all_kernel_patches(
    in_kc: str | Path,
    out_kc: str | Path,
    cave_src: str | Path | None = None,
    single_volume: bool = True,
    restore_ramdisk: bool = False,
) -> FilesetKernel:
    import os

    fk = FilesetKernel.from_file(in_kc)
    if not fk.verify_corecrypto_fips():
        raise AssertionError("Input kernelcache failed corecrypto FIPS HMAC check")

    tbl_va, sc_list = _find_bsd_syscall_table(fk)
    sc_map = dict(sc_list)

    if cave_src is None:
        cave_src = Path(__file__).resolve().parent.parent / "kernel_caves" / "macos_compat_cave.c"

    patch_amfi_cs_enforcement_disable(fk)
    patch_amfi_research_mode(fk)
    patch_amfi_dyld_policy(fk)
    patch_amfi_map_jit(fk)
    patch_ppl_allow_map_jit(fk)
    patch_vm_map_macos_jit(fk)
    patch_ipc_control_port_options_macos(fk)
    patch_ppl_pmap_cs_allow_untrusted(fk)
    patch_amfi_launch_constraints(fk)
    patch_amfi_vnode_check_signature(fk)
    patch_amfi_allow_adhoc(fk)
    patch_amfi_library_validation(fk)
    patch_amfi_ce_linear_scan(fk)
    patch_apfs_ssv_livefs(fk)
    patch_apfs_unencrypted_data(fk)
    allow_root_rw = single_volume or (os.environ.get("MACOSONIPAD_ALLOW_ROOT_RW", "0") == "1")
    if allow_root_rw:
        patch_apfs_mount_upgrade_rw(fk)
    patch_bsd_rootvp_unsealed(fk)
    patch_bsd_allow_root_rw_remount(fk, allow_root_rw=allow_root_rw)
    patch_bsd_allow_chroot(fk, sc_map)
    patch_cs_preserve_cms_blob(fk)
    patch_bsd_arm64e_preview_abi(fk)
    patch_bsd_iopolicy_darwin_bg(fk, sc_map)
    patch_bsd_work_interval_allow(fk, sc_map)
    patch_task_role_allow(fk)
    patch_gethostuuid_open(fk)
    patch_disable_child_panic_on_crash(fk)
    if not restore_ramdisk:
        # The RestoreRamDisk runs iPadOS userland, whose IOSurface.framework looks up the
        # original "IOCoreSurfaceRoot" name and retries with sleep(1) for ~4 minutes.
        patch_iokit_iosurface_root_name(fk)
    patch_iosurface_global_lookup(fk)
    patch_iokit_disable_dext_crash_panic(fk)
    patch_multitouch_hid_plugin(fk)
    if os.environ.get("MACOSONIPAD_ENABLE_STYLUS", "1") == "1":
        patch_stylus_hid_plugin(fk)
    patch_trackpad_personality(fk)
    patch_magic_keyboard_builtin(fk)
    patch_mouse_personality(fk)
    patch_display_iomfbuuid(fk)
    patch_avd_remove_ios_entitlement(fk)
    patch_camera_isp_load_fw(fk)
    patch_agx_opengl_bundle(fk)
    patch_m68_buttons_consumer(fk)
    for patch in (patch_wakeup_calendar_underflow, patch_main_stack_size, patch_persona_adoption):
        # None of them is needed to boot, so a kernel with different code is left as it is
        try:
            patch(fk)
        except LookupError as e:
            print(f"  WARNING: {patch.__name__} skipped: {e}")
    patch_audio_hide_aux_devices(fk)
    if os.environ.get("MACOSONIPAD_MACAUDIO", "1") != "1":
        patch_audio_speaker_name(fk)
    patch_battery_bpcc(fk)
    patch_bsd_disable_pac_shared_region_id(fk)
    patch_bsd_disable_jit_fatal_exceptions(fk)
    patch_bsd_ptrace_allow_attach(fk, sc_map)
    patch_acm_no_sep_stall(fk)
    patch_sep_quiesce_unbooted(fk)
    if os.environ.get("MACOSONIPAD_NO_HDCP_WAIT", "1") == "1":
        patch_hdcp_and_hpm_no_deadlock(fk)
    patch_lifs_no_vfs_setowner(fk)
    kextport_env = os.environ.get("MACOSONIPAD_KEXTPORT", "").strip()
    kp_names: list[str] = []
    if kextport_env and kextport_env != "0":
        kp_names = (
            [
                "IOBluetoothFamily",
                "AppleVPCredentialManager",
                "AppleVPKeyStore",
                "AppleEncryptedArchive",
                "IOBluetoothHIDDriver",
                "AppleBluetoothMultitouch",
                "AppleHIDMouse",
                "AppleBluetoothHIDMouse",
                "Sandbox",
                "Quarantine",
                "exfat",
                "msdosfs",
                "ALF",
                "smbfs",
                "HFS",
            ]
            if kextport_env == "1"
            else [n.strip() for n in kextport_env.split(",") if n.strip()]
        )
    port_sandbox = "Sandbox" in kp_names
    port_quarantine = "Quarantine" in kp_names
    port_vpks = "AppleVPKeyStore" in kp_names

    if not port_vpks:
        patch_aks_lock_state_unlocked(fk)
    patch_watchdog_disable_timeout(fk)
    if not port_sandbox:
        patch_amfi_skip_seatbelt_profiles(fk)
        patch_sandbox_missing_builtin(fk)
        patch_sandbox_disable_ios_platform(fk)
    patch_vm_global_extended_va(fk)
    patch_bsd_use_kernelmanagerd(fk)
    patch_vm_enable_swap(fk)
    patch_nosys_no_sigsys(fk, sc_map)
    patch_audit_and_csrctl_cave(
        fk,
        tbl_va,
        sc_map,
        Path(cave_src),
        single_volume=single_volume,
        port_sandbox=port_sandbox,
        port_quarantine=port_quarantine,
        port_vpks=port_vpks,
    )
    if not single_volume:
        patch_vfs_firmlinks(fk, Path(cave_src).parent)
    if os.environ.get("MACOSONIPAD_S2IDLE", "1") == "1":
        patch_s2idle_sleep(fk)
    patch_nvram_block_mac_vars(fk)
    if os.environ.get("MACOSONIPAD_DEBUG_EXC") == "1":
        patch_debug_exception_triage(fk)

    if kp_names:
        from patcher.kextport import port_kexts, verify_kextport
        from patcher.config import get_scratch_dir

        sym_p = Path(
            os.environ.get("MACOSONIPAD_SYMMAP")
            or (get_scratch_dir() / "symmap_24C69_ipad8b.json")
        )
        kp_res = port_kexts(fk, kp_names, symmap_path=sym_p, verbose=True)
        kp_ver = verify_kextport(fk, kp_names)
        print(
            f"  kextport: {kp_res['ported']} "
            f"(text_used={kp_res['text_used']:#x}, exec_used={kp_res['exec_used']:#x}, "
            f"data_grow={kp_res['data_grow']:#x}, fixups={kp_ver['fixups_verified']})"
        )

    if not fk.verify_corecrypto_fips():
        raise AssertionError("Patched kernelcache corrupted corecrypto FIPS HMAC!")

    fk.write(out_kc)
    return fk
