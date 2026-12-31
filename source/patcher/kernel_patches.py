"""Pattern-verified binary patches for iPadOS arm64e kernelcache.

Every patch locates its target dynamically via string/code anchors and strictly asserts the
expected ARM64 instruction before writing, so mismatched builds fail loudly instead of corrupting
the kernelcache.
"""

from __future__ import annotations

import struct
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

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
    """Return full Darwin dyld policy allow mask (0x3ff) from AMFI op 0x5a.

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
                note="Return full Darwin AMFI_DYLD_OUTPUT allow mask (0x3ff) for DYLD_INSERT_LIBRARIES",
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


def patch_amfi_macos_task_policy(fk: FilesetKernel) -> None:
    """Allow macOS `task_for_pid` / `debugserver` in AMFI `macos_task_policy`.

    iPadOS AMFI's `macos_task_policy` (`mpo_proc_check_get_task`) is compiled
    for iOS: it checks only the iOS `"get-task-allow"` entitlement (not macOS
    `"com.apple.security.get-task-allow"`) and omits macOS's
    `csr_check(CSR_ALLOW_TASK_FOR_PID)` bypass, rejecting both `root` and
    Xcode's stock `debugserver` (`com.apple.debugserver`) with `KERN_FAILURE`
    before `taskgated` is ever consulted.

    Changing `cmp wN, #3; b.eq allow` (the `TASK_FLAVOR_NAME` fast-allow right
    after `proc_find_ident`) to an unconditional `b allow` matches macOS AMFI
    with `CSR_ALLOW_TASK_FOR_PID` enabled (`csr_active_config = 0xfef`) while
    preserving `proc_find_ident`/`proc_rele`, `_task_for_pid_posix_check`,
    Sandbox `mpo_proc_check_get_task`, and `taskgated` (`TASK_ACCESS_PORT`).
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"get-task-allow", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    matches: list[tuple[int, int, int]] = []
    for xva in xrefs:
        for back in range(4, 0x28, 4):
            va = xva - back
            w0 = fk.read_u32(va)
            w1 = fk.read_u32(va + 4)
            # cmp wN, #3 -> 0x71000C1F (Rn in bits 9:5)
            if (w0 & 0xFFFFFC1F) != 0x71000C1F:
                continue
            # b.eq target -> 0x54xxxxxx with cond=0 (bits 3:0 == 0)
            if (w1 & 0xFF00001F) != 0x54000000:
                continue
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & 0x40000:
                imm19 -= 0x80000
            target = va + 4 + imm19 * 4
            # Verify allow block returns 0 (mov w0, #0 within 16 bytes of target)
            if any(fk.read_u32(target + d) == MOV_W0_0 for d in range(0, 16, 4)):
                matches.append((va + 4, w1, target))
                break
    if len(matches) != 1:
        raise LookupError(f"Expected 1 AMFI macos_task_policy b.eq site, found {len(matches)}")
    beq_va, w1, target = matches[0]
    b_insn = 0x14000000 | (((target - beq_va) >> 2) & 0x03FFFFFF)
    fk.patch_u32(
        "amfi.macos_task_policy_allow",
        beq_va,
        b_insn,
        expected_insn=w1,
        note=f"Allow macOS task_for_pid / Xcode debugserver in AMFI macos_task_policy (CSR_ALLOW_TASK_FOR_PID parity) -> b {target:#x}",
    )


def patch_bsd_allow_dyld_sim(fk: FilesetKernel) -> None:
    """Allow `fcntl(F_ADDFILESIGS_FOR_DYLD_SIM)` for Apple-signed Simulator `dyld_sim`.

    On macOS, `dyld_sim` inside downloaded iOS Simulator runtime DMGs is signed
    by `macOS Software Signing` (outside `StaticTrustCache.img4`) and macOS AMFI
    marks it `CS_PLATFORM_BINARY`. iPadOS AMFI does not mark macOS-signed
    binaries outside the static trustcache as `CS_PLATFORM_BINARY`, so
    `_ubc_cs_blob_add` rejects `F_ADDFILESIGS_FOR_DYLD_SIM` (`flags & 1`) with
    `EPERM`, causing `dyld4::prepareSim` in `launchd_sim` to abort and iOS
    Simulator boot to fail with `"Interrupted system call"`.

    NOP the `tbnz wFlag, #0, EPERM` check in `_ubc_cs_blob_add`'s non-platform
    branch (right before the `bfxil wR, wS, #0x1a, #2` platform-bits store).
    """
    kentry = fk.entries["com.apple.kernel"]
    seg = kentry.segments["__TEXT_EXEC"]
    matches: list[tuple[int, int]] = []
    for off in range(0, seg.filesize - 0x20, 4):
        va = seg.vmaddr + off
        w0 = fk.read_u32(va)
        # tbnz wR, #0x1a, +0x14 -> 0x37D000A0 (rt in 4:0)
        if (w0 & 0xFFFFFFE0) != 0x37D000A0:
            continue
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)
        w4 = fk.read_u32(va + 16)
        w5 = fk.read_u32(va + 20)
        # and wD, wN, #0xfc (0x121e1400 mask 0xfffffc00)
        # strb wD, [sp, #imm] (0x390003e0 mask 0xffc003e0)
        # tbnz wF, #0, target (0x37000000 mask 0xfff80000)
        # b +0x10 (0x14000004)
        # bfxil wN, wR, #0x1a, #2 (0x331a6c00 mask 0xfffffc00)
        if (
            (w1 & 0xFFFFFC00) == 0x121E1400
            and (w2 & 0xFFC003E0) == 0x390003E0
            and (w3 & 0xFFF80000) == 0x37000000
            and w4 == 0x14000004
            and (w5 & 0xFFFFFC00) == 0x331A6C00
        ):
            matches.append((va + 12, w3))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 _ubc_cs_blob_add dyld_sim platform check, found {len(matches)}")
    patch_va, w3 = matches[0]
    fk.patch_u32(
        "bsd.ubc_cs_blob_add_allow_dyld_sim",
        patch_va,
        NOP,
        expected_insn=w3,
        note="Allow F_ADDFILESIGS_FOR_DYLD_SIM for macOS-signed iOS Simulator dyld_sim outside StaticTrustCache",
    )


def patch_image4_macos_cryptex_class(fk: FilesetKernel) -> None:
    """Switch Image4.kext's default Cryptex1 hardware class from iPadOS (0xf2) to macOS (0xf1).

    On iPadOS XNU, `com.apple.security.Image4` already defaults Cryptex1 `fchp` to `0xff10`
    (matching macOS Apple Silicon), but defaults `clas` to `0xf2` (iOS/iPadOS) instead of
    `0xf1` (macOS). Every personalized macOS Cryptex1 mount (iOS Simulator Runtime, DDI,
    MetalToolchain, Safari Cryptex) therefore fails APFS `validate_payload_and_manifest` ->
    `image4v2_trust_evaluate` with `'clas' property mismatch: 5007` -> `fmount: EAUTH (80)`.
    For CoreSimulator, this makes `cryptexd` fail and leaves `simdiskimaged` unmounting and
    re-registering the Simulator runtime DMG out from under running Simulators.
    """
    if "com.apple.security.Image4" not in fk.entries:
        return
    ke = fk.entries["com.apple.security.Image4"]
    tseg = ke.segments["__TEXT_EXEC"]
    tdata = fk.buf[tseg.fileoff : tseg.fileoff + tseg.filesize]
    matches: list[int] = []
    for off in range(0, len(tdata) - 0x80, 4):
        w0 = struct.unpack_from("<I", tdata, off)[0]
        w1 = struct.unpack_from("<I", tdata, off + 4)[0]
        # mov w8, #0xff10 (0x529FE208) ; str w8, [x19] (0xB9000268)
        if w0 == 0x529FE208 and w1 == 0xB9000268:
            for d in range(0x20, 0x80, 4):
                wc0 = struct.unpack_from("<I", tdata, off + d)[0]
                wc1 = struct.unpack_from("<I", tdata, off + d + 4)[0]
                # mov w8, #0xf2 (0x52801E48) ; str w8, [x19] (0xB9000268)
                if wc0 == 0x52801E48 and wc1 == 0xB9000268:
                    matches.append(tseg.vmaddr + off + d)
                    break
    if len(matches) != 1:
        raise LookupError(f"Expected 1 Image4 default Cryptex1 clas=0xf2 site, found {len(matches)}")
    patch_va = matches[0]
    fk.patch_u32(
        "image4.macos_cryptex_clas",
        patch_va,
        0x52801E28,  # mov w8, #0xf1 (macOS Cryptex1 class)
        expected_insn=0x52801E48,
        note=f"Switch Image4 default Cryptex1 clas 0xf2 (iPadOS) -> 0xf1 (macOS) at {patch_va:#x} so cryptexd mounts Simulator/DDI/MetalToolchain cryptexes",
    )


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
    patched_nested_main = False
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
        # (b2) PMAP_TYPE_NESTED main-binary panic: Apple's Rosetta aot_shared_cache.0..6 sets
        #      CS_EXECSEG_MAIN_BINARY (0x1) and is mapped into the x86_64 nested shared region.
        #      Pattern: cmp w10, #3; b.ne ...; cmp w9, #7; b.ls ...; tbnz w8, #0, panic_nested_main
        if (
            not patched_nested_main
            and w0 == 0x71000D5F                           # cmp w10, #3 (PMAP_TYPE_NESTED)
            and (w1 & 0xFF00001F) == 0x54000001            # b.ne
            and fk.read_u32(va + 8) == 0x71001D3F          # cmp w9, #7
            and (fk.read_u32(va + 12) & 0xFF00001F) == 0x54000009  # b.ls
            and (fk.read_u32(va + 16) & 0xFFF8001F) == 0x37000008  # tbnz w8, #0, panic
        ):
            fk.patch_u32(
                "ppl.pmap_cs_nested_allow_main_binary",
                va + 16,
                NOP,
                expected_insn=fk.read_u32(va + 16),
                note="Allow CS_EXECSEG_MAIN_BINARY (Rosetta aot_shared_cache) in nested shared region pmap",
            )
            patched_nested_main = True
        # (c) main-binary trust >= 8 exact-match check: preserve the idempotent duplicate fast-path
        #     (start/size/offset == main_binary -> return 0), and redirect ONLY the 3 mismatch-panic
        #     `b.ne panic` branches (`+0x14`, `+0x20`, `+0x2c`) to the existing multi-segment handler
        #     (`0x...408` target of `b.lo`) so `node` can remap slices of itself via mach_vm_remap.
        if (
            not patched_main_remap
            and (w0 & 0xFFC003FF) == 0xB940010A  # ldr w10, [x8, #0x244] (newer XNU) / [x8, #0x234] (older XNU)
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
    if not (patched_jit_ovl and patched_subfile and patched_nested_main and patched_main_remap):
        raise LookupError(
            f"Missing pmap_cs_associate remap hooks after {assoc_anchor:#x}: "
            f"jit_ovl={patched_jit_ovl} subfile={patched_subfile} nested_main={patched_nested_main} main_remap={patched_main_remap}"
        )


def patch_ppl_second_program_file(fk: FilesetKernel) -> None:
    """Let a process load a second program file like a library (Tailscale does this with its own network extension).

    iPadOS PPL accepts one file with CS_EXECSEG_MAIN_BINARY per process, macOS has no such rule: the mapping of a second
    one is refused, so it loses its execute right and the process dies at the first call ("CODESIGNING / Invalid Page").
    pmap_cs_associate_internal_options ends that way at `cmp main, new; b.ne refuse; b associate`. Send the refused case
    to the check for libraries instead, which every other file outside the main program goes through.
    """
    ppl = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]

    def target(va: int, w: int) -> int:
        disp = (w >> 5) & 0x7FFFF
        return va + 4 * (disp - (1 << 19) if disp & (1 << 18) else disp)

    hits: list[tuple[int, int, int]] = []  # (b.ne, the word there, start of the check for libraries)
    for va in range(ppl.vmaddr, ppl.vmaddr + ppl.filesize - 12, 4):
        # cmp x8, x19 (signature of the main program, signature of the new mapping); b.ne refuse; b associate
        w0, w1, w2 = struct.unpack("<3I", fk.read_bytes(va, 12))
        if w0 != 0xEB13011F or (w1 & 0xFF00001F) != 0x54000001 or (w2 & 0xFC000000) != 0x14000000:
            continue
        refuse = target(va + 4, w1)
        # the check for libraries: ldr x0, [x20, #main region]; bl signature_of_region; cbz x0, refuse
        for lib in range(va - 0x200, va, 4):
            w = fk.read_u32(lib + 8)
            if (
                (fk.read_u32(lib) & 0xFFC003FF) == 0xF9400280
                and (fk.read_u32(lib + 4) & 0xFC000000) == 0x94000000
                and (w & 0xFF00001F) == 0xB4000000
                and target(lib + 8, w) == refuse
            ):
                hits.append((va + 4, w1, lib))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 place that refuses a second program file, got {len(hits)}")
    va, w1, lib = hits[0]
    fk.patch_u32(
        "ppl.pmap_cs_second_program_as_library",
        va,
        0x54000001 | ((((lib - va) >> 2) & 0x7FFFF) << 5),
        expected_insn=w1,
        note=f"Check a second program file like a library -> {lib:#x} (Tailscale)",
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

    # 1. Preserve VM_PROT_EXECUTE on non-MAP_JIT RWX mappings (`and wR, wR, #0xfffffffb` -> NOP)
    rwx_hits = _scan([
        (0xFFFFFFFF, 0x528000C8),  # mov w8, #6
        (0xFFE0FFFF, 0x6A20011F),  # bics wzr, w8, wR (w28 on newer XNU, w25 on older XNU)
        (0xFF00001F, 0x54000001),  # b.ne
        (0xFFE0001F, 0xB7200015),  # tbnz x21, #0x24..0x27 (0x26 on newer XNU, 0x25 on older XNU)
    ])
    if len(rwx_hits) != 1:
        raise LookupError(f"Expected 1 vm_map_enter RWX strip site, got {len(rwx_hits)}")
    prot_reg = (fk.read_u32(rwx_hits[0] + 4) >> 16) & 0x1F
    want_and = 0x121D7800 | (prot_reg << 5) | prot_reg  # and wR, wR, #0xfffffffb
    patched_rwx = False
    for off in range(0x10, 0x60, 4):
        va = rwx_hits[0] + off
        if fk.read_u32(va) == want_and:
            fk.patch_u32(
                "vm.map_enter_preserve_rwx",
                va,
                NOP,
                expected_insn=want_and,
                note="Do not strip VM_PROT_EXECUTE from non-MAP_JIT RWX mappings (macOS parity)",
            )
            patched_rwx = True
            break
    if not patched_rwx:
        raise LookupError(f"Could not find `and w{prot_reg}, w{prot_reg}, #~4` after {rwx_hits[0]:#x}")

    # 2. Permit MAP_JIT with PROT_NONE / any prot (`tbnz w9, #0, skip` -> unconditional `b skip`,
    #    or on older iPadOS `tbz x21, #0x25, skip; cmp wR, #7; b.eq skip` -> `b skip`)
    prot_hits = _scan([
        (0xFFFFFFFF, 0x52800E09),  # mov w9, #0x70
        (0xFFFFFFFF, 0x6A28013F),  # bics wzr, w9, w8
        (0xFFFFFFFF, 0x52000289),  # eor w9, w20, #1
        (0xFFFFFFFF, 0x1A9F1529),  # csinc w9, w9, wzr, ne
        (0xFFF8001F, 0x37000009),  # tbnz w9, #0, skip
    ])
    if len(prot_hits) == 1:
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
    else:
        # older iPadOS (A12): inline check inside vm_map_enter right after rwx_hits[0]
        prot26_hits = []
        want_cmp7 = 0x71001C1F | (prot_reg << 5)  # cmp wR, #7
        for off in range(0x40, 0x200, 4):
            va = rwx_hits[0] + off
            w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
            if (w0 & 0xFFF8001F) == 0xB6280015 and w1 == want_cmp7 and (w2 & 0xFF00001F) == 0x54000000:
                prot26_hits.append(va)
        if len(prot26_hits) != 1:
            raise LookupError(f"Expected 1 vm_map MAP_JIT prot==7 check, got {len(prot_hits)} (older XNU: {len(prot26_hits)})")
        beq_va = prot26_hits[0] + 8
        w_beq = fk.read_u32(beq_va)
        disp19 = (w_beq >> 5) & 0x7FFFF
        if disp19 & (1 << 18):
            disp19 -= 1 << 19
        skip_va = beq_va + (disp19 << 2)
        fk.patch_u32(
            "vm.map_jit_allow_any_prot",
            beq_va,
            fk.encode_b(beq_va, skip_va),
            expected_insn=w_beq,
            note="Allow MAP_JIT with PROT_NONE/partial prot on older XNU (fixes V8 CodeRange EACCES)",
        )

    # 3. Never permanently latch map->jit_entry_exists (`orr w9, w9, #0x40` -> NOP,
    #    or on older iPadOS `orr w8, w9, #0x100; str w8, [x22, #0xe8]` -> NOP store)
    latch_hits = _scan([
        (0xFFFFFFFF, 0xB940F809),  # ldr w9, [x0, #0xf8]
        (0xFFFFFFFF, 0x321A0129),  # orr w9, w9, #0x40
        (0xFFFFFFFF, 0xB900F809),  # str w9, [x0, #0xf8]
    ])
    if len(latch_hits) == 1:
        fk.patch_u32(
            "vm.map_jit_allow_multiple",
            latch_hits[0] + 4,
            NOP,
            expected_insn=0x321A0129,
            note="Allow multiple MAP_JIT regions per process like macOS (do not latch map->jit_entry_exists)",
        )
    else:
        latch26_hits = _scan([
            (0xFFF8001F, 0xB6280015),  # tbz x21, #0x25, skip
            (0xFFFFFFFF, 0xB940EAC9),  # ldr w9, [x22, #0xe8]
            (0xFFF8001F, 0x37400009),  # tbnz w9, #8, skip
            (0xFFFFFFFF, 0x320A0108),  # orr w8, w8, #0x400000
            (0xFFFFFFFF, 0xB9003B88),  # str w8, [x28, #0x38]
            (0xFFFFFFFF, 0x32180128),  # orr w8, w9, #0x100
            (0xFFFFFFFF, 0xB900EAC8),  # str w8, [x22, #0xe8]
        ])
        if len(latch26_hits) != 1:
            raise LookupError(f"Expected 1 map->jit_entry_exists latch site, got {len(latch_hits)} (older XNU: {len(latch26_hits)})")
        fk.patch_u32(
            "vm.map_jit_allow_multiple",
            latch26_hits[0] + 24,
            NOP,
            expected_insn=0xB900EAC8,
            note="Allow multiple MAP_JIT regions per process on older XNU (do not latch map->jit_entry_exists)",
        )

    # 4. Preserve VM_PROT_EXECUTE in vm_map_protect callback (`and w20, w20, #0xfffffffb` -> NOP)
    #    Symmetric twin of #1 for mprotect(RWX) on non-MAP_JIT mappings under cs_enforcement_disable=1.
    prot_rwx_hits = _scan([
        (0xFFFBFFFF, 0x120A0108),  # and w8, w8, #0x40000 (newer XNU) or #0x400000 (older XNU) (used_for_jit)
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

    # 6. pmap_cs_check_pte_exclusivity: allow same-pmap and fork()-COW MAP_JIT/unsigned page
    #    re-faults (V8/Node MAP_JIT pages, Rosetta 2 fork() COW MAP_JIT cache) without requiring
    #    pmap_cs_allow_modified_code_pages or com.apple.private.cs.debugger (matching macOS).
    excl_xrefs = [x for x in fk.find_adrp_add_xrefs(dbg_str, "com.apple.kernel") if x != dbg_xrefs[0]]
    if len(excl_xrefs) != 1:
        raise LookupError(f"Expected 1 pmap_cs_check_pte_exclusivity debugger xref, got {len(excl_xrefs)}")
    excl_anchor = excl_xrefs[0]
    # Walk back for:
    #   (a) `ldaprb w8, [x8]; tbnz w8, #0, same_pmap_check; mov w0, #0x32` (-0x60..-0x40)
    #   (b) `cmp x20, x19 ; b.eq same_pmap_ok` (-0x40..-0x30) -> allow cross-pmap fork() COW MAP_JIT
    #   (c) `ldrb w8, [x19, #0xc2]; tst w8, #1; mov w8, #0x32; csel w0, wzr, w8, ne` (-0x20..-0x08)
    #   (d) `ldrb w8, [x19, #0xc2]; tbnz w8, #0, ret_ok` (-0x08..-0x04)
    p_mod, p_fork, p_csel, p_same = False, False, False, False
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
        if not p_fork and w0 == 0xEB13029F and (w1 & 0xFF00001F) == 0x54000000:
            disp = (w1 >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            tgt = (va + 4) + (disp << 2)
            fk.patch_u32(
                "vm.pmap_cs_excl_allow_fork_cow",
                va + 4,
                fk.encode_b(va + 4, tgt),
                expected_insn=w1,
                note="pmap_cs_check_pte_exclusivity: allow fork() COW-shared MAP_JIT pages across parent/child pmaps",
            )
            p_fork = True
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
    if not (p_mod and p_fork and p_csel and p_same):
        raise LookupError(
            f"Missing pmap_cs_check_pte_exclusivity hooks before {excl_anchor:#x}: "
            f"mod={p_mod} fork={p_fork} csel={p_csel} same={p_same}"
        )


def patch_ipc_control_port_options_macos(fk: FilesetKernel) -> None:
    """Match macOS ipc_control_port_options (0x2e -> 0x0e) so pinned-port guards are non-fatal.

    iPadOS sets bit 5 (0x20, IPC_CONTROL_PORT_OPTIONS_PINNED_HARD) in ipc_control_port_options,
    causing EXC_GUARD / GUARD_TYPE_MACH_PORT (ILLEGAL_MOVE) SIGKILL on 3rd-party macOS apps
    such as Firefox and Google Chrome Helper. macOS ships with 0x0e (soft/non-fatal).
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


def patch_ipc_policy_for_task_simulated(fk: FilesetKernel) -> None:
    """Return IPC_SPACE_POLICY_DEFAULT for Simulator tasks in _ipc_policy_for_task.

    On real macOS, `_ipc_policy_for_task(task)` sets `IPC_SPACE_POLICY_SIMULATED` (0x20)
    whenever `proc_is_simulated(proc)` is true (platforms 7=iOSSim, 8=tvOSSim, 9=watchOSSim,
    12=xrOSSim), and all 8 strict IPC hardening guard sites across XNU (`mach_port_construct`,
    `ipc_validate_kmsg`, `mach_port_destruct`, `ipc_right_copyin`, etc.) skip strict hardening
    when `is_policy & 0xe0`. On iPadOS, `#if XNU_TARGET_OS_OSX` dead-code-eliminates `0xe0`.

    Checking `task->t_proc_ro->p_platform` in `_ipc_policy_for_task` and returning
    `IPC_SPACE_POLICY_DEFAULT` (0x1 | opt-out bit 3, clearing strict bits 1/2/8/9/10) for
    simulated platforms (7, 8, 9, 12) satisfies ALL 8 macOS `#0xe0` IPC hardening sites at
    their single root-cause producer while preserving 100% full IPC hardening for native macOS.
    """
    k_texec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    tex_fo = k_texec.fileoff
    policy_hits: list[tuple[int, int, int, int, int]] = []
    for off in range(8, k_texec.filesize - 0x48, 4):
        w = struct.unpack_from("<I", fk.buf, tex_fo + off)[0]
        if (w & 0xFFFFFFE0) != 0x528080E0:  # movz wR, #0x407
            continue
        near = struct.unpack_from("<6I", fk.buf, tex_fo + off)
        if not (
            any((x & 0xFFFFFFE0) == 0x52808060 for x in near)  # movz w*, #0x403
            and any((x & 0xFFFFFFE0) == 0x52806060 for x in near)  # movz w*, #0x303
        ):
            continue
        va = k_texec.vmaddr + off
        w_bl = struct.unpack_from("<I", fk.buf, tex_fo + off - 8)[0]
        w_mov = struct.unpack_from("<I", fk.buf, tex_fo + off - 12)[0]
        if (w_bl & 0xFC000000) != 0x94000000 or (w_mov & 0xFFFFFFE0) != 0xAA0003E0:
            continue
        task_reg = w_mov & 0x1F
        imm26 = w_bl & 0x3FFFFFF
        if imm26 & 0x2000000:
            imm26 -= 0x4000000
        helper_va = (va - 8) + (imm26 << 2)
        ro_off = None
        for k in range(8):
            hw = fk.read_u32(helper_va + k * 4)
            if (hw & 0xFFC003FF) == 0xF9400001:  # ldr x1, [x0, #imm]
                ro_off = ((hw >> 10) & 0xFFF) * 8
                break
        if ro_off is None:
            continue
        for d in range(0x20, 0x48, 4):
            ow = struct.unpack_from("<I", fk.buf, tex_fo + off + d)[0]
            if (ow & 0xFFE0FC1F) == 0x2A000000:  # orr w0, wP, wM
                policy_hits.append((va + d, ow, task_reg, ro_off, helper_va))
                break
    if len(policy_hits) == 1:
        orr_va, orr_w, task_reg, ro_off, helper_va = policy_hits[0]
        pol_reg = (orr_w >> 5) & 0x1F
        cave_va = fk.allocate_exec_cave(48, align=16, near_va=orr_va)
        cave_insns = [
            0xF9400000 | ((ro_off // 8) << 10) | (task_reg << 5) | 14,  # 0x00: ldr x14, [xTask, #ro_off]
            0xB400010E,                                                  # 0x04: cbz x14, +0x20 (.keep @ 0x24)
            0xB94041CE,                                                  # 0x08: ldr w14, [x14, #0x40] (proc_ro->p_platform)
            0x51001DCE,                                                  # 0x0c: sub w14, w14, #7 (PLATFORM_IOSSIMULATOR)
            0x710009DF,                                                  # 0x10: cmp w14, #2 (7=iOS, 8=tvOS, 9=watchOS Sim)
            0x54000069,                                                  # 0x14: b.ls +0x0c (.sim @ 0x20)
            0x710015DF,                                                  # 0x18: cmp w14, #5 (12=xrOS Sim)
            0x54000041,                                                  # 0x1c: b.ne +0x08 (.keep @ 0x24)
            0x52800020 | pol_reg,                                        # 0x20: movz wP, #1 (IPC_SPACE_POLICY_DEFAULT)
            orr_w,                                                       # 0x24: orr w0, wP, wM (original)
            fk.encode_b(cave_va + 0x28, orr_va + 4),                     # 0x28: b orr_va + 4
        ]
        fk.patch_bytes(
            "ipc.policy_for_task_simulated_cave",
            cave_va,
            struct.pack(f"<{len(cave_insns)}I", *cave_insns),
            expected=b"\x00" * (len(cave_insns) * 4),
            note=f"Return IPC_SPACE_POLICY_DEFAULT (0x1) for simulated platforms (7/8/9/12) in _ipc_policy_for_task (ro_off={ro_off:#x})",
        )
        fk.patch_u32(
            "ipc.policy_for_task_simulated",
            orr_va,
            fk.encode_b(orr_va, cave_va),
            expected_insn=orr_w,
            note=f"Hook _ipc_policy_for_task for macOS IPC_SPACE_POLICY_SIMULATED parity -> {cave_va:#x}",
        )
    elif len(policy_hits) > 1:
        raise LookupError(f"Expected 1 _ipc_policy_for_task site, got {len(policy_hits)}")


def patch_plugin_hosts(fk: FilesetKernel, cave_dir: Path) -> None:
    """Run Apple's programs that load plug-ins of other developers without pointer signing, as macOS does.

    Compiles `kernel_caves/plugin_host_cave.c` and connects it to load_machfile(), exec_mach_imgact() and
    ipc_policy_for_task(). MACOSONIPAD_PLUGIN_HOSTS sets kern.plugin_hosts at the start (0 = off, 1 = on).
    """
    import json
    import os
    from .config import resolve_symmap_path

    sm = json.loads(resolve_symmap_path(fk.source_path).read_text())
    syms = sm.get("symbols", sm)
    copy_entitlement = "__ZN12IOUserClient26copyClientEntitlementVnodeEP5vnodexPKc"
    release = (  # object->release(), as after every copyClientEntitlementVnode()
        0xF9400010,  # ldr   x16, [x0]
        0xAA0003F1,  # mov   x17, x0
        0xF2F9B431,  # movk  x17, #0xcda1, lsl #48
        0xDAC11A30,  # autda x16, x17
        0xF8428E08,  # ldr   x8, [x16, #0x28]!
    )

    def words(va: int, n: int) -> list[int]:
        return list(struct.unpack(f"<{n}I", fk.read_bytes(va, 4 * n)))

    def one(name: str, size: int, pattern: tuple, what: str) -> int:
        start = syms[name]
        code = words(start, size // 4)
        hits = [
            i
            for i in range(len(code) - len(pattern) + 1)
            if all(p is None or p == w for p, w in zip(pattern, code[i:]))
        ]
        if len(hits) != 1:
            raise LookupError(f"{name}: expected 1 {what}, found {len(hits)}")
        return start + 4 * hits[0]

    # load_machfile(): x20 = imgp, x24 = result, x21 = map
    begin = one(
        "_load_machfile",
        0x5F0,
        (
            0xA904E7E8,  # stp   x8, x25, [sp, #0x48]     current task, header
            0x53037F89,  # lsr   w9, w28, #3              result->is_64bit_addr = ip_flags & IMGPF_IS_64BIT_ADDR
            0x79408B0A,  # ldrh  w10, [x24, #0x44]
        ),
        "begin",
    ) + 4
    flags = one(
        "_load_machfile",
        0x5F0,
        (
            0xB9404A89,  # ldr   w9, [x20, #0x48]
            0x531D7D29,  # lsr   w9, w9, #29
            0x121E0139,  # and   w25, w9, #4              PMAP_CREATE_DISABLE_JOP = ip_flags & IMGPF_NOJOP
        ),
        "choice of the flags of the address space",
    )
    loaded = one(
        "_load_machfile",
        0x5F0,
        (
            0x34000060,  # cbz   w0, +0xc                 parse_machfile() == LOAD_SUCCESS
            0xF9017E95,  # str   x21, [x20, #0x2f8]       imgp->ip_free_map = map
            None,
            0xAA1403E0,  # mov   x0, x20
            0x52800001,  # mov   w1, #0                   exec_check_security_entitlement(imgp, HARDENED_PROCESS)
        ),
        "end of the loading",
    ) + 12
    if not 0 < flags - begin < 0x40 or loaded < flags:
        raise LookupError("load_machfile does not do its work in the known order")
    # exec_mach_imgact(): result is at sp + 0x80, its thread state at +0x98 and the size of that at +0xa0
    one("_exec_mach_imgact", 0x1100, (0x910203E4,), "place of the result (add x4, sp, #0x80)")
    one("_exec_mach_imgact", 0x1100, (0xF9408FE1, None, 0xF94093E2, 0xF9008FFF), "release of the thread state")
    region = one(
        "_exec_mach_imgact",
        0x1100,
        (
            0xF940D2C8,  # ldr   x8, [x22, #0x1a0]
            0xB9400508,  # ldr   w8, [x8, #4]
            0x6B14011F,  # cmp   w8, w20                  cpu_type() == CPU_TYPE_ARM64
            0x52000348,  # eor   w8, w26, #1              the program is arm64e
            0x1A9F0508,  # csinc w8, w8, wzr, eq
            None,        # tbnz  w8, #0, <no arm64e>
        ),
        "choice of the shared region",
    )
    old_branch = fk.read_u32(region + 20)
    if old_branch & 0xFFF8001F != 0x37000008 or fk.read_u32(region + 24) != 0xB945C6A8:  # ldr w8, [x21, #0x5c4]
        raise LookupError("exec_mach_imgact chooses the shared region in another way")
    # ipc_policy_for_task(): x19 = task, w0 = task_ro_flags_get(task)
    policy = one(
        "_ipc_policy_for_task",
        0x80,
        (
            0x7219001F,  # tst   w0, #0x80                TFRO_PLATFORM
            0x1A8A1129,  # csel  w9, w9, w10, ne
            0x53047D08,  # lsr   w8, w8, #4
        ),
        "choice of the rules for a program of Apple",
    ) + 4
    if fk.read_u32(syms["_ipc_policy_for_task"] + 0x20) != 0xAA0003F3:  # mov x19, x0
        raise LookupError("ipc_policy_for_task does not keep the task in x19")
    # The fields that the cave uses
    one("_machdep_ptrauth_enabled", 0x40, (0x394D6008,), "read of task->disable_user_jop (ldrb w8, [x0, #0x358])")
    if words(syms["_csblob_get_platform_binary"], 2)[1] != 0x39437008:  # ldrb w8, [x0, #0xdc]
        raise LookupError("struct cs_blob has csb_platform_binary somewhere else")
    check = words(syms["_exec_check_security_entitlement"], 0x38)
    at = [i for i in range(len(check) - 6) if tuple(check[i : i + 4]) == release[:4] and check[i + 4] == release[4]]
    if len(at) != 2 or 0xF9401260 not in check or 0xF9404A61 not in check:  # ldr x0, [x19, #0x20]; ldr x1, [x19, #0x90]
        raise LookupError("exec_check_security_entitlement does not ask for a right in the known way")
    checker = "_exec_check_security_entitlement"
    false_ref = one(checker, 0xE0, (0xF9450AA8, 0xEB08029F), "comparison with kOSBooleanFalse")
    adrp = next((w for w in check if w & 0x9F00001F == 0x90000015), None)  # adrp x21, page
    if adrp is None:
        raise LookupError("no page of kOSBooleanFalse")
    adrp_va = syms[checker] + 4 * check.index(adrp)
    imm = ((adrp >> 5) & 0x7FFFF) << 2 | (adrp >> 29) & 3
    imm -= (imm & (1 << 20)) << 1
    boolean_false = (adrp_va & ~0xFFF) + (imm << 12) + ((fk.read_u32(false_ref) >> 10) & 0xFFF) * 8
    if boolean_false != syms["_kOSBooleanFalse"]:
        raise LookupError("kOSBooleanFalse is somewhere else")

    src = cave_dir / "plugin_host_cave.c"
    code_budget, data_budget = 0x600, 0x70
    bb = _cave_donor(fk)
    if bb is None or "__TEXT_EXEC" not in bb.segments:
        raise LookupError("no kext to take the code")
    # Behind fdesc_cave, registered in _allocated_caves so that kextport skips these pages
    code_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x16000 + 15) & ~15
    fk._allocated_caves.append((code_va, code_va + code_budget))
    data_va = fk.allocate_data_cave(data_budget, align=16)
    code, cave, bss = compile_cave(
        src,
        code_va=code_va,
        data_va=data_va,
        externals={
            "csvnode_get_blob": syms["_csvnode_get_blob"],
            "csblob_get_identity": syms["_csblob_get_identity"],
            "copy_entitlement": syms[copy_entitlement],
            "vm_map_deallocate": syms["_vm_map_deallocate"],
            "kfree_ext": syms["_kfree_ext"],
            "sysctl_register_oid": syms["_sysctl_register_oid"],
            "sysctl_handle_int": syms["_sysctl_handle_int"],
            "k_heap_data": syms["_KHEAP_DATA_PRIVATE"],
            "k_boolean_false": boolean_false,
            "k_sysctl_kern_children": syms["_sysctl__kern_children"],
            "load_machfile_begin": begin,
            "ipc_policy_resume": policy + 4,
        },
        defines={"PLUGIN_HOSTS_DEFAULT": int(os.environ.get("MACOSONIPAD_PLUGIN_HOSTS", "0"))},
    )
    if len(code) > code_budget or bss > data_budget:
        raise RuntimeError(
            f"plugin_host_cave exceeded budget: code={len(code):#x}/{code_budget:#x}, bss={bss:#x}/{data_budget:#x}"
        )
    fk.patch_bytes(
        "cave.plugin_host_code",
        code_va,
        code,
        note=f"Compiled {src.name} ({len(code)} B code @ {code_va:#x}, {bss} B bss @ {data_va:#x})",
    )
    fk.patch_u32(
        "bsd.exec_plugin_host_before",
        flags,
        fk.encode_b(flags, cave["cave_plugin_host_before"], link=True),
        expected_insn=0xB9404A89,
        note="A plug-in host that has been started before gets an address space without pointer signing",
    )
    fk.patch_u32(
        "bsd.exec_plugin_host_loaded",
        loaded,
        fk.encode_b(loaded, cave["cave_plugin_host_loaded"], link=True),
        expected_insn=0xAA1403E0,
        note="Load a program again without pointer signing if it turns out to be a plug-in host",
    )
    fk.patch_bytes(
        "bsd.exec_shared_region_nojop",
        region,
        struct.pack("<2I", 0xB9404A68, fk.encode_b(region + 4, region + 20)),  # ldr w8, [x19, #0x48]
        expected=struct.pack("<2I", 0xF940D2C8, 0xB9400508),
        note="An arm64e program without pointer signing uses the shared region like an arm64 program",
    )
    fk.patch_u32(
        "bsd.exec_shared_region_nojop",
        region + 20,
        old_branch | 31 << 19,  # tbnz w8, #31, <no arm64e>
        expected_insn=old_branch,
        note="IMGPF_NOJOP decides, not the type of the program",
    )
    fk.patch_u32(
        "ipc.policy_plugin_host",
        policy,
        fk.encode_b(policy, cave["cave_plugin_host_policy"]),
        expected_insn=0x1A8A1129,
        note="Plug-in hosts are opted out of the strict Mach message rules (task_disable_mach_hardening)",
    )


def patch_ppl_pmap_cs_allow_untrusted(fk: FilesetKernel) -> None:
    """Allow ad-hoc and Developer ID binaries outside TrustCache in pmap_cs (macOS parity).

    On iPadOS, PPL's pmap_cs_authorize_cd_entry() (called from ubc_cs_blob_add via PPL #0x52)
    rejects both ad-hoc signed binaries (CS_ADHOC) and macOS Developer ID CMS signatures
    that are not in a TrustCache by jumping to `mov w0, #0x15; b ret` (silently returning
    EPERM -> SIGKILL 137 with no crash log).

    Rewriting that single rejection block to assign trust level 9
    (PMAP_CS_IN_LOADED_TRUST_CACHE) and rejoin the normal CodeDirectory validation path
    (`str w8, [sp, #0x2c]; b validate_cd`) preserves full CD integrity & page-hash
    verification while allowing ad-hoc & Developer ID binaries outside TrustCache.

    Not level 8: macOS 26.1 moved the numbers, 8 is now PMAP_CS_IN_MOBILE_ASSET_TRUST_CACHE (xnu osfmk/vm/pmap_cs.h).
    There PPL takes a library only if it is in the same mobile asset trust cache as the main program, so
    every app with its own libraries (Chrome, Electron) was killed ("CODESIGNING / Invalid Page").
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
    trust_val = 0xA if dev_trust else 0x9  # 0xa = PMAP_CS_IN_STATIC_TRUST_CACHE (dev iteration without TrustCache rebuilds)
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


def patch_ppl_fork_split_program(fk: FilesetKernel) -> None:
    """Keep a program executable in the child after fork() when its code is mapped in several pieces.

    fork() registers the main program of the parent for the child in one piece (pmap_cs_fork_prepare) and then every
    map entry by itself. pmap_cs_associate_internal_options takes an entry for already registered only if it is exactly
    the main program. The code gets split as soon as one page of it differs, e.g. rewritten by arm64_dbt_cave.c: then
    every piece collides with the main program and loses its execute right, and the child dies at its first instruction
    ("CODESIGNING / Invalid Page", seen with the terminal helper of an Electron app). Accept a piece of the main
    program too.
    """
    ppl = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]
    # x9 main region (+0x10 start, +0x18 size, +0x20 file offset), x8 its signature
    # new mapping: x21 start, x22 size, x24 file offset, x19 signature
    old = (
        0xF940092A,  # ldr x10, [x9, #0x10]
        0xEB15015F,  # cmp x10, x21
        None,        # b.ne other
        0xF9400D2A,  # ldr x10, [x9, #0x18]
        0xEB16015F,  # cmp x10, x22
        None,        # b.ne other
        0xF9401129,  # ldr x9, [x9, #0x20]
        0xEB18013F,  # cmp x9, x24
        None,        # b.ne other
        0xEB13011F,  # cmp x8, x19
        None,        # b.ne panic
    )

    def target(va: int) -> int:
        disp = (fk.read_u32(va) >> 5) & 0x7FFFF
        return va + 4 * (disp - (1 << 19) if disp & (1 << 18) else disp)

    hits: list[tuple[int, int]] = []
    for va in range(ppl.vmaddr, ppl.vmaddr + ppl.filesize - 4 * len(old), 4):
        if fk.read_u32(va) != old[0] or any(
            fk.read_u32(va + 4 * i) != w if w is not None else (fk.read_u32(va + 4 * i) & 0xFF00001F) != 0x54000001
            for i, w in enumerate(old)
        ):
            continue
        # patch_ppl_allow_map_jit has sent the three mismatches to the code for other mappings: cmp x8, x19
        other = target(va + 8)
        if target(va + 20) == other and target(va + 32) == other and fk.read_u32(other) == 0xEB13011F:
            hits.append((va, other))
    if len(hits) != 1:
        raise LookupError(f"Expected 1 comparison with the main program, got {len(hits)}")
    va, other = hits[0]

    def b_cond(i: int, cond: int) -> int:
        return 0x54000000 | ((((other - va - 4 * i) >> 2) & 0x7FFFF) << 5) | cond

    fk.patch_bytes(
        "ppl.pmap_cs_piece_of_main_program",
        va,
        struct.pack(
            "<11I",
            0xA9412D2A,      # ldp  x10, x11, [x9, #0x10]
            0xF9401129,      # ldr  x9, [x9, #0x20]
            0xEB0A02AA,      # subs x10, x21, x10        distance from the start of the main program
            0x8B16014C,      # add  x12, x10, x22
            0xFA4B2182,      # ccmp x12, x11, #2, hs     does not begin before it and does not end behind it
            b_cond(5, 0x8),  # b.hi other
            0x8B0A0129,      # add  x9, x9, x10
            0xEB18013F,      # cmp  x9, x24              same place in the file
            0xFA530100,      # ccmp x8, x19, #0, eq      same signature
            b_cond(9, 0x1),  # b.ne other
            NOP,
        ),
        expected=bytes(fk.buf[fk.va_to_off(va) : fk.va_to_off(va) + 4 * len(old)]),
        note="A piece of the main program is registered with it (code of a split program after fork())",
    )


def patch_amfi_launch_constraints(fk: FilesetKernel) -> None:
    """Allow macOS daemons/shims through AMFI mpo_proc_check_launch_constraints."""
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    sva = fk.find_cstring(b"AMFI: Failed to allocate ProcessAccessor objects\n\x00", amfi)
    xrefs = fk.find_adrp_add_xrefs(sva, amfi)
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to ProcessAccessor string, got {len(xrefs)}")
    # Walk back up to 0x400 to function prologue (`bti c; pacibsp; sub sp` on newer XNU,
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
                return
    raise LookupError(f"Could not find vnode_check_signature accept branch after {start:#x}")


def patch_amfi_platform_entitlements_validated(fk: FilesetKernel) -> None:
    """Report platform binaries as CS_ENTITLEMENTS_VALIDATED (0x4000), as AMFI does on a Mac.

    iPadOS sets that flag only for App Store, locally signed and profile validated code; its own
    daemons are recognised by CS_PLATFORM_BINARY. The macOS Security framework ignores
    application-identifier and application-groups without it (SecTaskEntitlementsValidated), so
    searchpartyuseragent, identityservicesd and others get errSecMissingEntitlement from secd.
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    te = fk.entries[amfi].segments["__TEXT_EXEC"]
    hits = []
    for va in range(te.vmaddr, te.vmaddr + te.filesize - 16, 4):
        if fk.read_u32(va + 4) != 0x32060108:  # orr w8, w8, #0x4000000 (CS_PLATFORM_BINARY)
            continue
        ldr, st = fk.read_u32(va), fk.read_u32(va + 8)
        # cbz w0, <not in trust cache> ; ldr w8, [xR] ; orr ; str w8, [xR]
        if (ldr & 0xFFFFFC1F) == 0xB9400008 and st == ldr - 0x400000 and (fk.read_u32(va - 4) & 0xFF00001F) == 0x34000000:
            hits.append(va + 4)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 platform binary flag site in AMFI, got {len(hits)}")
    site = hits[0]
    cave = fk.allocate_exec_cave(12, align=16, near_va=site)
    fk.patch_bytes(
        "amfi.platform_entitlements_validated_cave",
        cave,
        struct.pack("<3I", 0x32060108, 0x32120108, fk.encode_b(cave + 8, site + 4)),
        expected=bytes(12),
        note="CS_PLATFORM_BINARY | CS_ENTITLEMENTS_VALIDATED",
    )
    fk.patch_u32(
        "amfi.platform_entitlements_validated",
        site,
        fk.encode_b(site, cave),
        expected_insn=0x32060108,
        note="Platform binaries carry CS_ENTITLEMENTS_VALIDATED as on macOS",
    )


def _find_kalloc_kfree_data(fk: FilesetKernel) -> tuple[int, int]:
    """Locate XNU's `_kalloc_data` and `_kfree_data` dynamically via KHEAP_DATA_BUFFERS."""
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    ka_hits: list[tuple[int, int]] = []
    for off in range(0, k_exec.filesize - 24, 4):
        va = k_exec.vmaddr + off
        if (
            fk.read_u32(va) == 0xAA0003E8          # mov x8, x0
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
    return kalloc_data_va, kf_hits[0]


# Stock iPadOS kexts that drive the built-in cellular modem (Intel ICE19 on J418 and the other
# A12Z cellular boards). AppleBasebandI19 matches the `baseband,i19` platform node and
# AppleConvergedIPCBBControl carries the PCIe transport, the ICE control service, the PDP manager
# and the cellular data plane.
CELLULAR_KEXT_BIDS: tuple[str, str] = (
    "com.apple.driver.AppleBasebandI19",
    "com.apple.driver.AppleConvergedIPCBBControl",
)
# Stock kext whose __TEXT_EXEC hosts the fixed-offset caves. The default build never loads the
# cellular control kext, so the caves live there. A cellular build keeps both modem kexts intact
# and moves the caves into the Face ID SEP driver, which cannot start on an AP-only boot and is
# removed by kextport.
_DEFAULT_CAVE_DONOR_BID = "com.apple.driver.AppleConvergedIPCBBControl"
_CELLULAR_CAVE_DONOR_BID = "com.apple.driver.ApplePearlSEPDriver"


def cellular_enabled() -> bool:
    """Opt-in (`MACOSONIPAD_CELLULAR=1`): keep the stock cellular modem kexts byte-identical."""
    import os

    return os.environ.get("MACOSONIPAD_CELLULAR", "0") == "1"


def cave_donor_bid() -> str | None:
    """Bundle ID of the kext that hosts the fixed-offset caves, or None for kernel slack only."""
    import os

    if not cellular_enabled():
        return _DEFAULT_CAVE_DONOR_BID
    # The Face ID driver is only dead code once kextport has removed it from the fileset.
    if os.environ.get("MACOSONIPAD_KEXTPORT", "").strip() in ("", "0"):
        return None
    return _CELLULAR_CAVE_DONOR_BID


def _cave_donor(fk: FilesetKernel):
    bid = cave_donor_bid()
    return fk.entries.get(bid) if bid else None


def patch_amfi_xml_entitlements_cave(fk: FilesetKernel, cave_dir: Path) -> None:
    """Parse actual XML-only entitlements into CoreEntitlements DER in AMFI (1:1 macOS parity).

    Legacy macOS apps (pre-DER Developer ID binaries) embed CSSLOT_ENTITLEMENTS (XML)
    without CSSLOT_DER_ENTITLEMENTS (DER). Instead of failing or discarding their
    entitlements, this replaces AMFI's dead XML-only error block with a call to
    `xml_ent_cave.c::cave_xml_ent_to_ent()`, which compiles the XML plist into a
    canonical CoreEntitlements DER CS_GenericBlob (0xfade7172), constructs a real
    `OSEntitlements` object via `OSEntitlements::withEntitlements`, and attaches the
    transmuted blob to `ro+0xe0` via `zalloc_ro_mut` so `invalidateEntitlements()`
    frees it via `kfree_data`. Falls back cleanly to empty OSEntitlements on error.
    """
    amfi = "com.apple.driver.AppleMobileFileIntegrity"
    amfi_te = fk.entries[amfi].segments["__TEXT_EXEC"]

    xsva = fk.find_cstring(b"binary has XML entitlements but no DER slot is present.\x00", amfi)
    xxrefs = fk.find_adrp_add_xrefs(xsva, amfi)
    if len(xxrefs) != 1:
        raise LookupError(f"Expected 1 xref to XML-only entitlement error string, got {len(xxrefs)}")
    xerr = xxrefs[0]

    fail_va = None
    empty_va = None
    for xoff in range(0x10, 0x80, 4):
        xva = xerr - xoff
        xw0 = fk.read_u32(xva)
        xw_prev = fk.read_u32(xva - 4)
        if (xw0 & 0xFF00001F) == 0xB4000008 and (xw_prev & 0xFC000000) == 0x14000000:
            xt = _decode_cond_b_target(xva, xw0)
            pi = xw_prev & 0x03FFFFFF
            if pi & (1 << 25):
                pi -= 1 << 26
            eva = (xva - 4) + pi * 4
            if xerr - 0x10 <= xt <= xerr and eva < xva:
                fail_va = xt
                empty_va = eva
                break
    if fail_va is None or empty_va is None:
        raise LookupError(f"Could not find XML-only entitlement cbz before {xerr:#x}")

    # Dynamically verify stack frame offsets of xml_ptr and xml_len from the first
    # `add x1, sp, #off_ptr; add x2, sp, #off_len; mov x0, x20; bl csblob_get_entitlements`
    # call before empty_va (followed by csblob_get_der_entitlements).
    slot_calls: list[tuple[int, int]] = []
    for va in range(empty_va - 0xB0, empty_va - 0x10, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)
        if (
            (w0 & 0xFF8003FF) == 0x910003E1
            and (w1 & 0xFF8003FF) == 0x910003E2
            and w2 == 0xAA1403E0
            and (w3 & 0xFC000000) == 0x94000000
        ):
            slot_calls.append(((w0 >> 10) & 0xFFF, (w1 >> 10) & 0xFFF))
    if len(slot_calls) != 2 or slot_calls[0][0] != slot_calls[0][1] + 8 or (slot_calls[0][1] % 8) != 0:
        raise LookupError(f"Unexpected xml/der slot stack offsets before {empty_va:#x}: {slot_calls}")
    sp_len_off = slot_calls[0][1]

    # Locate OSEntitlements::withEntitlements call & continuation (`mov x23, x0`)
    with_ent_va = None
    cont_va = None
    for off in range(0x14, 0x70, 4):
        va = fail_va + off
        w = fk.read_u32(va)
        if (
            (w & 0xFC000000) == 0x94000000
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0xB4000000
            and fk.read_u32(va + 8) == 0xAA0003F7
        ):
            with_ent_va = _extract_bl_target(w, va)
            cont_va = va + 8
            break
    if with_ent_va is None or cont_va is None:
        raise LookupError(f"Could not locate OSEntitlements::withEntitlements after {fail_va:#x}")

    # Locate zalloc_ro_mut stub & AMFI read-only zone ID via OSEntitlements::invalidateEntitlements
    ro_hits: list[tuple[int, int]] = []
    for off in range(0, amfi_te.filesize - 0x40, 4):
        va = amfi_te.vmaddr + off
        if (
            fk.read_u32(va) == 0x52801C02      # mov w2, #0xe0
            and fk.read_u32(va + 4) == 0x52800104  # mov w4, #8
            and (fk.read_u32(va + 8) & 0xFC000000) == 0x94000000
        ):
            zmut_stub = _extract_bl_target(fk.read_u32(va + 8), va + 8)
            zone_id_va = None
            for back in range(4, 0x40, 4):
                wb = fk.read_u32(va - back)
                wb1 = fk.read_u32(va - back + 4)
                if (wb & 0x9F000000) == 0x90000000 and (wb1 & 0xFFC0001F) == 0x79400000:
                    if (wb & 31) == ((wb1 >> 5) & 31):
                        imm = (((wb >> 5) & 0x7FFFF) << 2) | ((wb >> 29) & 3)
                        if imm & (1 << 20):
                            imm -= 1 << 21
                        zone_id_va = ((va - back) & ~0xFFF) + (imm << 12) + (((wb1 >> 10) & 0xFFF) << 1)
                        break
            if zone_id_va is not None:
                ro_hits.append((zmut_stub, zone_id_va))
    if len(ro_hits) != 1:
        raise LookupError(f"Expected 1 OSEntitlements ro+0xe0 zalloc_ro_mut site, found {len(ro_hits)}")
    zmut_stub_va, zone_id_va = ro_hits[0]

    kalloc_data_va, kfree_data_va = _find_kalloc_kfree_data(fk)

    xml_src = cave_dir / "xml_ent_cave.c"
    xml_budget = 0x1C00
    bb = _cave_donor(fk)
    if bb is not None and "__TEXT_EXEC" in bb.segments:
        # Place at +0x5000 of zero-rdep AppleConvergedIPCBBControl (after +0x4000 arm64_emu_ext)
        # and register in _allocated_caves so kextport skips these pages cleanly.
        xml_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x5000 + 15) & ~15
        fk._allocated_caves.append((xml_va, xml_va + xml_budget))
        xml_expected: bytes | None = None
    else:
        xml_va = fk.allocate_exec_cave(xml_budget, align=16, near_va=fail_va)
        xml_expected = b"\x00" * xml_budget
    xml_code, xml_syms, xml_bss = compile_cave(
        xml_src,
        code_va=xml_va,
        data_va=0,
        externals={
            "k_kalloc_data": kalloc_data_va,
            "k_kfree_data": kfree_data_va,
            "amfi_with_entitlements": with_ent_va,
            "k_zalloc_ro_mut": zmut_stub_va,
            "amfi_ro_zone_id": zone_id_va,
        },
        extra_cflags=["-fno-builtin"],
    )
    if len(xml_code) > xml_budget or xml_bss != 0:
        raise RuntimeError(f"xml_ent_cave exceeded budget: code={len(xml_code):#x}, bss={xml_bss:#x}")
    fk.patch_bytes(
        "cave.amfi_xml_ent_code",
        xml_va,
        xml_code,
        expected=xml_expected[: len(xml_code)] if xml_expected is not None else None,
        note=f"Compiled {xml_src.name} ({len(xml_code)} B code -> XML plist to CoreEntitlements DER)",
    )

    ldp_insn = 0xA94003E1 | (((sp_len_off // 8) & 0x7F) << 15)  # ldp x1, x0, [sp, #sp_len_off]
    cbz_empty = 0xB4000000 | ((((empty_va - (fail_va + 8)) // 4) & 0x7FFFF) << 5)
    fk.patch_u32(
        "amfi.xml_ent_hook_0",
        fail_va,
        ldp_insn,
        expected_insn=fk.read_u32(fail_va),
        note=f"Load (xml_blob, xml_len) from [sp, #{sp_len_off:#x}]",
    )
    fk.patch_u32(
        "amfi.xml_ent_hook_1",
        fail_va + 4,
        fk.encode_b(fail_va + 4, xml_syms["cave_xml_ent_to_ent"], link=True),
        expected_insn=fk.read_u32(fail_va + 4),
        note=f"Transmute XML-only entitlements to CoreEntitlements DER -> {xml_syms['cave_xml_ent_to_ent']:#x}",
    )
    fk.patch_u32(
        "amfi.xml_ent_hook_2",
        fail_va + 8,
        cbz_empty,
        expected_insn=fk.read_u32(fail_va + 8),
        note=f"Fallback to empty OSEntitlements on malformed XML -> {empty_va:#x}",
    )
    fk.patch_u32(
        "amfi.xml_ent_hook_3",
        fail_va + 12,
        fk.encode_b(fail_va + 12, cont_va),
        expected_insn=fk.read_u32(fail_va + 12),
        note=f"Continue AMFI identity attachment & store with parsed OSEntitlements -> {cont_va:#x}",
    )

    # Also allow OSEntitlements::adjustWithMonitor(monitor_ctx) to keep AMFI's
    # transmuted XML->DER OSEntitlements when pmap_cs had no on-disk DER slot
    # (monitor_ctx == NULL, ro->ctx != NULL) instead of panicking on
    # "AMFI: inconsistency between instance and monitor context: 1 | 0".
    inc_va = fk.find_cstring(b"inconsistency between instance and monitor context", amfi)
    inc_xrefs = fk.find_adrp_add_xrefs(inc_va, amfi)
    if len(inc_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to adjustWithMonitor inconsistency panic, got {len(inc_xrefs)}")
    inc_xr = inc_xrefs[0]
    adj_va = None
    ret_va = None
    panic_va = None
    for off in range(0x80, 0x140, 4):
        va = inc_xr - off
        # cmp x20, #0; cset w8, ne; cmp x21, #0; cset w9, ne; cmp w8, w9; b.ne panic_va
        if (
            fk.read_u32(va) == 0xF100029F
            and fk.read_u32(va + 4) == 0x1A9F07E8
            and fk.read_u32(va + 8) == 0xF10002BF
            and fk.read_u32(va + 12) == 0x1A9F07E9
            and fk.read_u32(va + 16) == 0x6B09011F
            and (fk.read_u32(va + 20) & 0xFF00001F) == 0x54000001
        ):
            w_cbz_ret = fk.read_u32(va + 28)  # ldr x8, [x19, #0xd0]; cbz x8, ret_va
            if (w_cbz_ret & 0xFF00001F) == 0xB4000008:
                adj_va = va
                panic_va = _decode_cond_b_target(va + 20, fk.read_u32(va + 20))
                ret_va = _decode_cond_b_target(va + 28, w_cbz_ret)
                break
    if adj_va is None or ret_va is None or panic_va is None:
        raise LookupError(f"Could not locate adjustWithMonitor ctx check before {inc_xr:#x}")
    fk.patch_u32(
        "amfi.adjust_monitor_allow_transmuted_0",
        adj_va,
        0xB4000014 | ((((ret_va - adj_va) // 4) & 0x7FFFF) << 5),  # cbz x20, ret_va
        expected_insn=0xF100029F,
        note=f"Keep transmuted XML->DER OSEntitlements when monitor_ctx is NULL ({adj_va:#x} -> {ret_va:#x})",
    )
    fk.patch_u32(
        "amfi.adjust_monitor_allow_transmuted_1",
        adj_va + 4,
        0xB4000015 | ((((panic_va - (adj_va + 4)) // 4) & 0x7FFFF) << 5),  # cbz x21, panic_va
        expected_insn=0x1A9F07E8,
        note=f"Still panic if monitor_ctx != NULL while ro->ctx == NULL ({adj_va + 4:#x} -> {panic_va:#x})",
    )
    fk.patch_u32(
        "amfi.adjust_monitor_allow_transmuted_2",
        adj_va + 8,
        fk.encode_b(adj_va + 8, adj_va + 32),  # b adopt_monitor_ctx
        expected_insn=0xF10002BF,
        note=f"Adopt monitor_ctx normally when both non-NULL ({adj_va + 8:#x} -> {adj_va + 32:#x})",
    )


def patch_pmap_cs_allow_xml_only_entitlements(fk: FilesetKernel) -> None:
    """Allow legacy macOS binaries with XML entitlements (slot 5) and no DER slot (slot 7).

    In `pmap_cs_cd_extract_entitlements`, when `CSSLOT_DER_ENTITLEMENTS` (slot 7,
    magic `0xfade7172`) is absent (`x0 == NULL`) while `CSSLOT_ENTITLEMENTS` (slot 5,
    magic `0xfade7171`) is present (`x22 != NULL`), iPadOS `pmap_cs` checks
    `require_der_entitlements` and returns `0` (`SIGKILL` before AMFI or userland
    runs), rejecting pre-DER macOS Developer ID binaries such as stock Geekbench 5
    even when `amfi.xml_only_entitlements_empty` accepts them.

    Redirecting the `cbz xXML, ret_ok` on the `der == NULL` path to `b ret_ok`
    matches desktop macOS acceptance of legacy XML-only binaries while keeping
    full DER validation intact whenever a DER slot is present.
    """
    te = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    hits: dict[tuple[int, int], int] = {}
    for off in range(0, te.filesize - 0xC0, 4):
        va = te.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # mov wR, #0x7171; movk wR, #0xfade, lsl #16 (CSMAGIC_EMBEDDED_ENTITLEMENTS)
        if (w0 & 0xFFFFFFE0) == 0x528E2E20 and (w1 & 0xFFFFFFE0) == 0x72BF5BC0 and (w0 & 31) == (w1 & 31):
            for d in range(8, 0x50, 4):
                if fk.read_u32(va + d) == 0x528000E2 and (fk.read_u32(va + d + 4) & 0xFC000000) == 0x94000000:
                    cbz_va = va + d + 8
                    w_cbz = fk.read_u32(cbz_va)
                    if (w_cbz & 0xFF00001F) == 0xB4000000:  # cbz x0, no_der_va
                        no_der_va = _decode_cond_b_target(cbz_va, w_cbz)
                        w_nd0 = fk.read_u32(no_der_va)
                        if (w_nd0 & 0xFF000000) == 0xB4000000:  # cbz xXML, ok_va
                            ok_va = _decode_cond_b_target(no_der_va, w_nd0)
                            if fk.read_u32(ok_va) == 0x52800020:  # mov w0, #1
                                hits[(no_der_va, ok_va)] = w_nd0
                                break
    if len(hits) != 1:
        raise LookupError(f"Expected 1 pmap_cs XML-only entitlement check, found {len(hits)}")
    (no_der_va, ok_va), orig_insn = next(iter(hits.items()))
    fk.patch_u32(
        "pmap_cs.allow_xml_only_entitlements",
        no_der_va,
        fk.encode_b(no_der_va, ok_va),
        expected_insn=orig_insn,
        note=f"Accept legacy XML-only binaries without DER entitlement slot in pmap_cs ({no_der_va:#x} -> {ok_va:#x})",
    )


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
    if not hits:
        # older iPadOS (A12) predates the iOS 27 EBADARCH PTRAUTH_VERSION gate in
        # exec_mach_imgact and already accepts preview ABI in _ml_grade_binary
        # (`tst w2, #0xf000000; mov w8, #0xb; cinc w8, w8, eq`).
        has_grade_preview = any(
            struct.unpack_from("<III", fk.buf, o) == (0x72080C5F, 0x52800168, 0x1A881508)
            for o in range(k_exec.fileoff, k_exec.fileoff + k_exec.filesize - 12, 4)
        )
        if has_grade_preview:
            return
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
    # macOS libsandbox.1.dylib compiles profiles using macOS operation indices that
    # do not match iPadOS Sandbox.kext, causing launchd to deny mach-lookup with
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


def patch_vm_global_extended_va(fk: FilesetKernel, va47: bool = False) -> None:
    """Grant extended-virtual-addressing (jumbo VA) to all processes.

    macOS libsystem_malloc (xzone_malloc) maps range groups at 0x71_8000_0000..0x80_0000_0000
    (454..512 GiB). ipad8b already runs hardware TCR_EL1.T0SZ=21 (43-bit = 8 TiB) and 128-entry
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
        # When 47-bit user VA (T0SZ=17, 16 KiB L1) is active, raise the native ARM64 extended-VA
        # ceiling and its 8 TiB clamps to 112 TiB (0x7000_0000_0000, matching Apple Silicon macOS
        # MACH_VM_MAX_ADDRESS) so libsystem_malloc's Nano Zone V2 at 0x6000_0000_0000 reserves
        # cleanly (fixes `malloc: nano zone abandoned due to inability to reserve vm space` in
        # Homebrew portable-ruby and older macOS SDK binaries). On 43-bit / 39-bit boards, keep
        # the 2 TiB ceiling so JSC 128 GiB Gigacage still fits above the 385 GiB guard.
        for va in range(set_limit_va + 0x100, set_limit_va + 0x1A0, 4):
            w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
            if w0 == 0xB26217EA and w1 == 0xEB0A011F and w2 == 0xD2C0100B:
                if va47:
                    fk.patch_u32(
                        "vm.extended_va_47bit",
                        va + 8,
                        0xD2CE000B,  # mov x11, #0x700000000000 (112 TiB = MACH_VM_MAX_ADDRESS)
                        expected_insn=0xD2C0100B,
                        note="Raise extended-VA ceiling 512 GiB -> 112 TiB (0x7000_0000_0000) for macOS Nano Zone V2 (0x6000_0000_0000)",
                    )
                    clamps = 0
                    for cva in range(va - 0x80, va + 0x80, 4):
                        cw = fk.read_u32(cva)
                        if cw == 0xD2C1000A:  # movz x10, #0x800, lsl #32
                            fk.patch_u32(
                                f"vm.extended_va_47bit_clamp_{clamps}",
                                cva,
                                0xD2CE000A,  # movz x10, #0x7000, lsl #32
                                expected_insn=cw,
                                note="Widen _vm_map_set_max_addr 8 TiB clamp -> 112 TiB (0x7000_0000_0000)",
                            )
                            clamps += 1
                        elif cw == 0xD2C1000B:  # movz x11, #0x800, lsl #32
                            fk.patch_u32(
                                f"vm.extended_va_47bit_clamp_{clamps}",
                                cva,
                                0xD2CE000B,  # movz x11, #0x7000, lsl #32
                                expected_insn=cw,
                                note="Widen _vm_map_set_max_addr 8 TiB clamp -> 112 TiB (0x7000_0000_0000)",
                            )
                            clamps += 1
                    if clamps != 2:
                        raise LookupError(f"Expected 2 8-TiB clamps around {va:#x}, got {clamps}")
                else:
                    fk.patch_u32(
                        "vm.extended_va_2tb",
                        va + 8,
                        0xD2C0400B,  # mov x11, #0x20000000000 (2 TiB)
                        expected_insn=0xD2C0100B,
                        note="Raise extended-VA ceiling 512 GiB -> 2 TiB so JSC 128 GiB Gigacage mmap fits above guard",
                    )
                break


def patch_vm_47bit_va(fk: FilesetKernel) -> bool:
    """Upgrade user virtual address space from 43-bit (T0SZ=21, 1 KiB L1) to 47-bit (T0SZ=17, 16 KiB L1).

    Matches A12Z Mac DTK (20D91, TCR_EL1=0x000800226511a511) and M1 macOS (47-bit / 128 TiB user VA)
    while keeping native ARM64 processes at their existing 2 TiB vm_map ceiling so 43-bit ISA_MASK
    narrowing in libobjc/libswiftCore stays 100% compatible. Required for Rosetta 2 (x86_64 runtime
    at 0x7ff800000000 and x86_64 commpage at 0x7fffffe00000).
    """
    tx = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    ppl = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]

    # 1. TCR_EL1: T0SZ 21 (0xa515) -> 17 (0xa511) while keeping T1SZ=25 (0x6519) intact
    tcr_hits: list[int] = []
    tcr39_hits: list[int] = []
    for off in range(0, tx.filesize - 8, 4):
        va = tx.vmaddr + off
        if fk.read_u32(va) == 0xF2ACA321:  # movk x1, #0x6519, lsl #16
            w_lo = fk.read_u32(va + 4)
            if w_lo == 0xF294A2A1:  # movk x1, #0xa515 (T0SZ=21, 43-bit VA: A12X/A12Z)
                tcr_hits.append(va + 4)
            elif w_lo == 0xF294A321:  # movk x1, #0xa519 (T0SZ=25, 39-bit VA: A12)
                tcr39_hits.append(va + 4)
    if not tcr_hits and len(tcr39_hits) == 1:
        # 39-bit VA (T0SZ=25, 64B L1) A12 kernels do not use the 43-bit->47-bit Rosetta L1 upgrade
        return False
    if len(tcr_hits) != 1:
        raise LookupError(f"Expected 1 TCR_EL1 movk x1,#0xa515 site, got {len(tcr_hits)}")
    fk.patch_u32(
        "vm.va47_tcr_t0sz",
        tcr_hits[0],
        0xF294A221,  # movk x1, #0xa511 (T0SZ=17 = 47-bit user VA)
        expected_insn=0xF294A2A1,
        note="Switch TCR_EL1.T0SZ 21 (43-bit) -> 17 (47-bit user VA, matching A12Z DTK)",
    )

    # 2. _pmap_create_options_internal & _pmap_destroy_internal: allocate/free full 16 KiB (2048-entry) L1 root tables
    #    Locate _pmap_create_options_internal via `cmp w26, #1 ; mov w8, #0x4000 ; mov w9, #0x400 ; csel x23, x9, x8, ne`
    pc_hits: list[int] = []
    for off in range(0, ppl.filesize - 20, 4):
        va = ppl.vmaddr + off
        if (
            fk.read_u32(va) == 0x7100075F      # cmp w26, #1
            and fk.read_u32(va + 4) == 0x52880008   # mov w8, #0x4000
            and fk.read_u32(va + 8) == 0x52808009   # mov w9, #0x400
            and fk.read_u32(va + 12) == 0x9A881137  # csel x23, x9, x8, ne
        ):
            pc_hits.append(va)
    if len(pc_hits) != 1:
        raise LookupError(f"Expected 1 pmap_create_options_internal 1KB root-alloc anchor, got {len(pc_hits)}")
    pc_va = pc_hits[0]
    w_pc_bne = fk.read_u32(pc_va + 16)
    if (w_pc_bne & 0xFF00001F) != 0x54000001:
        raise AssertionError(f"Unexpected instruction after csel at {pc_va + 16:#x}: {w_pc_bne:#x}")
    fk.patch_u32(
        "vm.va47_pmap_create_size",
        pc_va + 8,
        0x52880009,  # mov w9, #0x4000
        expected_insn=0x52808009,
        note="pmap_create_options_internal: user L1 root size 1 KiB -> 16 KiB",
    )
    fk.patch_u32(
        "vm.va47_pmap_create_freelist",
        pc_va + 16,
        NOP,
        expected_insn=w_pc_bne,
        note="pmap_create_options_internal: pop user L1 roots from 16 KiB free list",
    )
    # Zero all 2048 entries (0x800) instead of 128 (0x80): `cmp w26, #1 ; mov w9, #8 ; mov w10, #0x80`
    bzero_va = None
    for off in range(0x80, 0x120, 4):
        va = pc_va + off
        if (
            fk.read_u32(va) == 0x7100075F      # cmp w26, #1
            and fk.read_u32(va + 4) == 0x52800109   # mov w9, #8
            and fk.read_u32(va + 8) == 0x5280100A   # mov w10, #0x80
        ):
            bzero_va = va + 8
            break
    if bzero_va is None:
        raise LookupError(f"Could not find L1 zero-loop mov w10,#0x80 after {pc_va:#x}")
    fk.patch_u32(
        "vm.va47_pmap_create_bzero",
        bzero_va,
        0x5281000A,  # mov w10, #0x800 (2048 L1 entries = 16 KiB)
        expected_insn=0x5280100A,
        note="pmap_create_options_internal: zero all 2048 user L1 entries (16 KiB)",
    )
    # Skip 1 KiB sub-page slicing when allocating a fresh 16 KiB page: `cmp w26, #1 ; b.eq full_page_done`
    slice_va = None
    for off in range(0x280, 0x320, 4):
        va = pc_va + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0x7100075F and (w1 & 0xFF00001F) == 0x54000000:
            disp = (w1 >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            tgt = (va + 4) + (disp << 2)
            # Target starts with `lsr x8, x23, #0xa` (0xD34AFEE8)
            if fk.read_u32(tgt) == 0xD34AFEE8:
                slice_va = (va + 4, w1, tgt)
                break
    if slice_va is None:
        raise LookupError(f"Could not find 1 KiB sub-page slice skip branch after {pc_va:#x}")
    fk.patch_u32(
        "vm.va47_pmap_create_noslice",
        slice_va[0],
        fk.encode_b(slice_va[0], slice_va[2]),
        expected_insn=slice_va[1],
        note=f"pmap_create_options_internal: keep full 16 KiB L1 page without slicing -> {slice_va[2]:#x}",
    )

    # _pmap_destroy_internal: `cmp w20, #1 ; mov w8, #0x400 ; mov w9, #0x4000 ; csel x20, x9, x8, eq ; b.ne`
    pd_hits: list[int] = []
    for off in range(0, ppl.filesize - 20, 4):
        va = ppl.vmaddr + off
        if (
            fk.read_u32(va) == 0x7100069F      # cmp w20, #1
            and fk.read_u32(va + 4) == 0x52808008   # mov w8, #0x400
            and fk.read_u32(va + 8) == 0x52880009   # mov w9, #0x4000
            and fk.read_u32(va + 12) == 0x9A880134  # csel x20, x9, x8, eq
        ):
            pd_hits.append(va)
    if len(pd_hits) != 1:
        raise LookupError(f"Expected 1 pmap_destroy_internal 1KB root-free anchor, got {len(pd_hits)}")
    pd_va = pd_hits[0]
    w_pd_bne = fk.read_u32(pd_va + 16)
    if (w_pd_bne & 0xFF00001F) != 0x54000001:
        raise AssertionError(f"Unexpected instruction after pmap_destroy csel at {pd_va + 16:#x}: {w_pd_bne:#x}")
    fk.patch_u32(
        "vm.va47_pmap_destroy_size",
        pd_va + 4,
        0x52880008,  # mov w8, #0x4000
        expected_insn=0x52808008,
        note="pmap_destroy_internal: user L1 root size 1 KiB -> 16 KiB",
    )
    fk.patch_u32(
        "vm.va47_pmap_destroy_freelist",
        pd_va + 16,
        NOP,
        expected_insn=w_pd_bne,
        note="pmap_destroy_internal: return user L1 roots to 16 KiB free list",
    )

    # 3. PPL L1 VA index masks: `movz xR, #0x7f0, lsl #32` -> `movz xR, #0x7ff0, lsl #32`
    #    PPL 43-bit max VA:     `orr xR, xzr, #0x7ffffffffff` -> `orr xR, xzr, #0x7fffffffffff`
    #    PPL L1 byte-off mask:  `and x10, x8, #0x3f8` -> `and x10, x8, #0x3ff8`
    n_l1mask = 0
    n_maxva = 0
    n_offmask = 0
    for off in range(0, ppl.filesize, 4):
        va = ppl.vmaddr + off
        w = fk.read_u32(va)
        if (w & 0xFFFFFFE0) == 0xD2C0FE00:  # movz xR, #0x7f0, lsl #32 (0x7f000000000)
            rd = w & 0x1F
            fk.patch_u32(
                f"vm.va47_ppl_l1_mask_{n_l1mask}",
                va,
                0xD2CFFE00 | rd,  # movz xR, #0x7ff0, lsl #32 (0x7ff000000000)
                expected_insn=w,
                note="Widen PPL L1 index mask 0x7f000000000 -> 0x7ff000000000 (47-bit)",
            )
            n_l1mask += 1
        elif (w & 0xFFFFFFE0) == 0xB240ABE0:  # orr xR, xzr, #0x7ffffffffff (43-bit max)
            rd = w & 0x1F
            fk.patch_u32(
                f"vm.va47_ppl_max_va_{n_maxva}",
                va,
                0xB240BBE0 | rd,  # orr xR, xzr, #0x7fffffffffff (47-bit max)
                expected_insn=w,
                note="Widen PPL user VA mask 0x7ffffffffff -> 0x7fffffffffff (47-bit)",
            )
            n_maxva += 1
        elif w == 0x927D190A:  # and x10, x8, #0x3f8 (128 L1 entries * 8)
            fk.patch_u32(
                f"vm.va47_ppl_l1_offmask_{n_offmask}",
                va,
                0x927D290A,  # and x10, x8, #0x3ff8 (2048 L1 entries * 8)
                expected_insn=w,
                note="Widen PPL L1 byte-offset mask 0x3f8 -> 0x3ff8 (47-bit)",
            )
            n_offmask += 1
    if n_l1mask < 15 or n_maxva < 2 or n_offmask != 1:
        raise LookupError(
            f"Unexpected PPL 47-bit mask counts: l1_mask={n_l1mask} max_va={n_maxva} offmask={n_offmask}"
        )

    # 4. _pmap_create_options_internal `{pmap->min, pmap->max}` literal in __TEXT:
    #    `adrp x8, page ; ldr q0, [x8, #off] ; str q0, [x19, #0x10]` -> {0, 0x80000000000} -> {0, 0x800000000000}
    pmap_max_va = None
    for off in range(-0x100, 0, 4):
        va = pc_va + off
        w0, w1, w2 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8)
        if (w0 & 0x9F00001F) == 0x90000008 and (w1 & 0xFFC003FF) == 0x3DC00100 and w2 == 0x3D800660:
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (va & ~0xFFF) + (imm << 12)
            qoff = ((w1 >> 10) & 0xFFF) << 4
            lit_va = page + qoff
            if fk.read_u64(lit_va) == 0 and fk.read_u64(lit_va + 8) == 0x0000080000000000:
                pmap_max_va = lit_va + 8
                break
    if pmap_max_va is None:
        raise LookupError("Could not find _pmap_create_options_internal {min, max} literal {0, 0x80000000000}")
    fk.patch_bytes(
        "vm.va47_pmap_max_const",
        pmap_max_va,
        struct.pack("<Q", 0x0000800000000000),
        expected=struct.pack("<Q", 0x0000080000000000),
        note="Widen pmap->max init constant 0x80000000000 (8 TiB) -> 0x800000000000 (128 TiB, 47-bit)",
    )

    # 5. Non-PPL __TEXT_EXEC pmap L1 VA index masks: `movz xR, #0x7f0, lsl #32` -> `#0x7ff0, lsl #32`
    n_tx_l1mask = 0
    for off in range(0, tx.filesize, 4):
        va = tx.vmaddr + off
        w = fk.read_u32(va)
        if (w & 0xFFFFFFE0) == 0xD2C0FE00:  # movz xR, #0x7f0, lsl #32 (0x7f000000000)
            rd = w & 0x1F
            fk.patch_u32(
                f"vm.va47_tx_l1_mask_{n_tx_l1mask}",
                va,
                0xD2CFFE00 | rd,  # movz xR, #0x7ff0, lsl #32 (0x7ff000000000)
                expected_insn=w,
                note="Widen non-PPL pmap L1 index mask 0x7f000000000 -> 0x7ff000000000 (47-bit)",
            )
            n_tx_l1mask += 1
    if n_tx_l1mask < 6:
        raise LookupError(f"Expected >= 6 __TEXT_EXEC pmap L1 mask sites, got {n_tx_l1mask}")

    # 6. native_pt_attr.pta_max_address in __DATA_CONST: 0x000007ffffffffff -> 0x00007fffffffffff
    dc = fk.entries["com.apple.kernel"].segments["__DATA_CONST"]
    pt_pat = struct.pack("<QQQQ", 0x4000, 0x4000, 0x0E, 0x000007FFFFFFFFFF)
    pt_hits: list[int] = []
    pos = dc.fileoff
    end = dc.fileoff + dc.filesize
    while True:
        idx = fk.buf.find(pt_pat, pos, end)
        if idx < 0:
            break
        pt_hits.append(dc.vmaddr + (idx - dc.fileoff) + 24)
        pos = idx + 8
    if len(pt_hits) != 1:
        raise LookupError(f"Expected 1 native_pt_attr pta_max_address 0x7ffffffffff in __DATA_CONST, got {len(pt_hits)}")
    fk.patch_bytes(
        "vm.va47_native_pt_attr_max_va",
        pt_hits[0],
        struct.pack("<Q", 0x00007FFFFFFFFFFF),
        expected=struct.pack("<Q", 0x000007FFFFFFFFFF),
        note="Widen native_pt_attr.pta_max_address 0x7ffffffffff -> 0x7fffffffffff (47-bit)",
    )

    # 5. machdep.virtual_address_size sysctl handler: mov w8, #0x2b (43) -> mov w8, #0x2f (47)
    vas_hits: list[int] = []
    for off in range(0, tx.filesize - 28, 4):
        va = tx.vmaddr + off
        if (
            fk.read_u32(va) == 0xAA0303E0      # mov x0, x3
            and fk.read_u32(va + 4) == 0x52800568   # mov w8, #0x2b (43)
            and fk.read_u32(va + 8) == 0xB81FC3A8   # stur w8, [x29, #-4]
            and fk.read_u32(va + 24) == 0xD28D04F1  # mov x17, #0x6827 (oldfunc PAC)
        ):
            vas_hits.append(va + 4)
    if len(vas_hits) != 1:
        raise LookupError(f"Expected 1 machdep.virtual_address_size mov w8,#0x2b site, got {len(vas_hits)}")
    fk.patch_u32(
        "vm.va47_virtual_address_size",
        vas_hits[0],
        0x528005E8,  # mov w8, #0x2f (47)
        expected_insn=0x52800568,
        note="Report machdep.virtual_address_size = 47",
    )
    return True


def _install_fdesc_cave(
    fk: FilesetKernel,
    syms: dict[str, int],
    cave_dir: Path,
    dev_root_ptr_va: int,
    devfs_mutex_va: int,
    uu_dupfd_off: int,
) -> int:
    """Build fdesc_cave.c (/dev/fd as on macOS) and connect it to devfs. Returns the address of cave_fdesc_init().

    Six functions in the operation table of devfs folders are replaced in the static list from which the kernel fills
    the table when it starts (devfs_vnodeop_entries), so nothing has to be changed in the running kernel.
    """
    # The cave uses these fields directly. Stop here if a new kernel has them somewhere else.
    for name, insn, what in (
        ("_vnode_vtype", 0x3941C400, "ldrb w0, [x0, #0x71]"),
        ("_vnode_tag", 0x7940E400, "ldrh w0, [x0, #0x72]"),
        ("_vnode_fsnode", 0xF9407000, "ldr x0, [x0, #0xe0]"),
    ):
        if fk.read_u32(syms[name]) != insn:
            raise LookupError(f"{name} is not '{what}': struct vnode has changed")
    findname = [fk.read_u32(syms["_dev_findname"] + off) for off in range(0, 0xA0, 4)]
    if not any(
        (a & 0xFFFFFFE0) == 0xF9404C00 and (b & 0xFFFFFFE0) == (0xF9405000 | ((a & 0x1F) << 5))
        for a, b in zip(findname, findname[1:])  # ldr xN, [x0, #0x98] (parent); ldr xM, [xN, #0xa0] (myname)
    ):
        raise LookupError("dev_findname does not read Dir.parent/Dir.myname at +0x98/+0xa0: struct devnode has changed")
    kseg = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    kfoff = fk.va_to_off(kseg.vmaddr)
    fd_reads = 0  # mac_vnode_label_associate_fdesc: ldr w8, [x1, #0x1c] (fd_fd); cmn w8, #1
    pos = fk.buf.find(struct.pack("<II", 0xB9401C28, 0x3100051F), kfoff, kfoff + kseg.filesize)
    while pos != -1:
        fd_reads += pos % 4 == 0
        pos = fk.buf.find(struct.pack("<II", 0xB9401C28, 0x3100051F), pos + 4, kfoff + kseg.filesize)
    if not fd_reads:
        raise LookupError("mac_vnode_label_associate_fdesc does not read the descriptor number at +0x1c")

    nfiles_off = None
    for off in range(0, 0x100, 4):
        w0, w1 = fk.read_u32(syms["_fp_lookup"] + off), fk.read_u32(syms["_fp_lookup"] + off + 4)
        # ldr wN, [x0, #fd_nfiles]; cmp wM, wN
        if (w0 & 0xFFC003E0) == 0xB9400000 and (w1 & 0xFFFFFC1F) == (0x6B00001F | ((w0 & 0x1F) << 16)):
            nfiles_off = ((w0 >> 10) & 0xFFF) * 4
            break
    if nfiles_off is None:
        raise LookupError("Could not extract the offset of fd_nfiles from fp_lookup")

    src = cave_dir / "fdesc_cave.c"
    code_budget = 0x1000
    data_budget = 0x10
    bb = _cave_donor(fk)
    if bb is not None and "__TEXT_EXEC" in bb.segments:
        # Place at +0x15000 of zero-rdep AppleConvergedIPCBBControl (behind arm64_emu_fhm_cave)
        # and register in _allocated_caves so kextport skips these pages cleanly.
        code_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x15000 + 15) & ~15
        fk._allocated_caves.append((code_va, code_va + code_budget))
        expected_zero = False
    else:
        code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=syms["_devfs_lookup"])
        expected_zero = True
    data_va = fk.allocate_data_cave(data_budget, align=16)
    same_name = (
        "devfs_lookup devfs_readdir devfs_vnop_remove devfs_rmdir devfs_rename devfs_link vn_default_error nullop "
        "dev_add_entry devfs_propogate lck_mtx_lock lck_mtx_unlock current_proc vfs_context_proc fp_lookup fp_drop "
        "vnode_create_internal vnode_mount vnode_recycle vnode_setneedinactive vnode_getfromfd vnode_getwithref "
        "vnode_put vnode_authorize vnode_getattr pipe_stat soo_stat uiomove uio_resid uio_offset uio_setoffset"
    ).split()
    described = "open close access getattr setattr fsync inactive reclaim pathconf".split()
    code, cave, bss = compile_cave(
        src,
        code_va=code_va,
        data_va=data_va,
        externals={
            **{n: syms["_" + n] for n in same_name},
            **{f"k_desc_{n}": syms[f"_vnop_{n}_desc"] for n in described},
            "k_kalloc_data": syms["_kalloc_data"],
            "k_kfree_data": syms["_kfree_data"],
            "memset": syms["_memset"],
            "k_dev_root_ptr": dev_root_ptr_va,
            "k_devfs_mutex": devfs_mutex_va,
        },
        defines={"UU_DUPFD_OFF": f"{uu_dupfd_off:#x}u", "P_FD_NFILES_OFF": f"{nfiles_off:#x}u"},
    )
    if len(code) > code_budget or bss > data_budget:
        raise RuntimeError(
            f"fdesc_cave exceeded budget: code={len(code):#x}/{code_budget:#x}, bss={bss:#x}/{data_budget:#x}"
        )

    # devfs_vnodeop_entries[] = { { &vnop_default_desc, vn_default_error }, { &vnop_lookup_desc, devfs_lookup }, ... }
    def target(q: int) -> int:
        return fk.base_va + (q & 0x3FFFFFFF)

    tables = []
    needle = struct.pack("<I", syms["_devfs_lookup"] - fk.base_va)
    for seg in fk.entries["com.apple.kernel"].segments.values():
        if not seg.name.startswith("__DATA") or not seg.filesize:
            continue
        lo = seg.fileoff
        pos = fk.buf.find(needle, lo, lo + seg.filesize)
        while pos != -1:
            if (pos - lo) % 8 == 0 and struct.unpack_from("<I", fk.buf, pos + 4)[0] & 0x8000FFFF == 0x8000307A:
                tables.append(seg.vmaddr + (pos - lo) - 0x18)
            pos = fk.buf.find(needle, pos + 4, lo + seg.filesize)
    if len(tables) != 1:
        raise LookupError(f"Expected one devfs_vnodeop_entries list, found {len(tables)}")
    slots: dict[tuple[int, int], int] = {}
    va = tables[0]
    while fk.read_u64(va) and len(slots) < 80:
        slots[(target(fk.read_u64(va)), target(fk.read_u64(va + 8)))] = va + 8
        va += 16
    if (syms["_vnop_default_desc"], syms["_vn_default_error"]) not in slots:
        raise LookupError("devfs_vnodeop_entries does not begin with vnop_default_desc")

    fk.patch_bytes(
        "cave.fdesc_code",
        code_va,
        code,
        expected=(b"\x00" * len(code)) if expected_zero else None,
        note=f"Compiled {src.name} ({len(code)} B code @ {code_va:#x}, {bss} B bss @ {data_va:#x})",
    )
    for op, orig, repl in (
        ("lookup", "_devfs_lookup", "cave_devfs_lookup"),
        ("readdir", "_devfs_readdir", "cave_devfs_readdir"),
        ("remove", "_devfs_vnop_remove", "cave_devfs_remove"),
        ("rmdir", "_devfs_rmdir", "cave_devfs_rmdir"),
        ("rename", "_devfs_rename", "cave_devfs_rename"),
        ("link", "_devfs_link", "cave_devfs_link"),
    ):
        slot = slots.get((syms[f"_vnop_{op}_desc"], syms[orig]))
        if slot is None:
            raise LookupError(f"devfs_vnodeop_entries has no {op} entry with {orig}")
        old = fk.read_u64(slot)
        fk.patch_bytes(
            f"bsd.devfs_{op}",
            slot,
            struct.pack("<Q", (old & ~0x3FFFFFFF) | (cave[repl] - fk.base_va)),
            expected=struct.pack("<Q", old),
            note=f"devfs {op}: {repl} for /dev/fd, then {orig[1:]}",
        )
    return cave["cave_fdesc_init"]


def patch_rosetta(fk: FilesetKernel, cave_dir: Path) -> None:
    """Install Rosetta 2 (x86_64) kernel exec & runtime support on top of 47-bit user VA.

    Compiles `kernel_caves/rosetta_cave.c` and hooks:
      1. `_ml_grade_binary` -> accept CPU_TYPE_X86_64 (grade 1)
      2. `_exec_mach_imgact` -> accept CPU_TYPE_X86_64 as 64-bit
      3. `_load_machfile` -> 47-bit vm_map (0x7fffffe00000), lazy x86_64 commpage, sysctl.proc_translated
      4. `_load_unixthread` -> accept x86_THREAD_STATE64 (flavor 4, count 42)
      5. `_load_dylinker` + `_parse_machfile` -> allow & load /usr/libexec/rosetta/runtime
      6. `_exec_mach_imgact` (post dyld_info) -> P_LTRANSLATED, open main/dyld fds, push Rosetta stack words
      7. `_mach_trap_table[108]` -> thread_set_x86_64_compat_trap (KERN_SUCCESS no-op on ARMv8.3-A)
    """
    import json
    import os
    from .config import resolve_symmap_path

    sym_p = resolve_symmap_path(fk.source_path)
    if not sym_p.is_file():
        from .symmap import build_symbol_map
        if not fk.source_path:
            raise FileNotFoundError(f"patch_rosetta requires symmap at {sym_p}")
        sm = build_symbol_map(fk.source_path, verbose=True)
        sym_p.parent.mkdir(parents=True, exist_ok=True)
        sym_p.write_text(json.dumps(sm))
    else:
        sm = json.loads(sym_p.read_text())
    syms = sm.get("symbols", sm)

    req = [
        "_ml_grade_binary", "_fatfile_getarch", "_exec_mach_imgact", "_load_machfile", "_parse_machfile",
        "_load_dylinker", "_load_unixthread", "_vm_map_create_with_page_shift",
        "_vm_map_exec",
        "_pmap_create_options", "_ml_static_ptovirt", "_vm_map_fork",
        "_vm_shared_region_enter", "_IORWLockWrite", "_IORWLockRead", "_lck_rw_done",
        "_pmap_enter_options_addr", "_sptm_kvtophys", "_kalloc_data", "_strcmp",
        "_exec_prefault_data", "_falloc_withinit", "_VNOP_OPEN", "_vnode_ref_ext",
        "_vnode_lookup", "_vnode_put", "_lck_mtx_lock", "_lck_mtx_unlock",
        "_procfdtbl_releasefd", "_fp_drop", "_copyin", "_copyout", "_current_proc",
        "_proc_is_translated", "_sysctl_register_oid", "_sysctl_handle_int",
        "_sysctl_handle_quad", "_printf", "_vnops", "_sysctl__sysctl_children",
        "_sysctl__kern_children", "_sysctl__hw_children", "_sysctl__hw_optional_children",
        "_max_mem", "_mach_trap_table",
        "_commpage_populate", "_pmap_remove_options_internal",
    ]
    missing = [k for k in req if k not in syms]
    if missing:
        raise LookupError(f"patch_rosetta missing symbols in symmap: {missing}")

    # 1. Locate arm64_commpage_ptr slot in _commpage_populate (`adrp x21 ; str x19, [x21, #imm]`)
    cp_va = syms["_commpage_populate"]
    arm64_commpage_ptr_va = None
    for off in range(0x20, 0x60, 4):
        va = cp_va + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F00001F) == 0x90000015 and (w1 & 0xFFC003FF) == 0xF90002B3:  # adrp x21 ; str x19, [x21, #off]
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (va & ~0xFFF) + (imm << 12)
            arm64_commpage_ptr_va = page + (((w1 >> 10) & 0xFFF) * 8)
            break
    if arm64_commpage_ptr_va is None:
        raise LookupError(f"Could not locate arm64_commpage_ptr in _commpage_populate @ {cp_va:#x}")

    # 2. Locate exact hook sites dynamically by instruction verification
    ml_grade_va = syms["_ml_grade_binary"]
    if fk.read_u32(ml_grade_va) != 0x52800188:  # mov w8, #0xc
        raise AssertionError(f"Unexpected _ml_grade_binary prologue @ {ml_grade_va:#x}: {fk.read_u32(ml_grade_va):#x}")

    fat_getarch_va = syms["_fatfile_getarch"]
    fat_match_va = None
    for off in range(0, 0x100, 4):
        va = fat_getarch_va + off
        if fk.read_u32(va) == 0x0A19014A and (fk.read_u32(va + 4) & 0xFF00001F) == 0x3500000A:
            fat_match_va = va
            break
    if fat_match_va is None:
        raise LookupError(f"Could not locate and w10, w10, w25 in _fatfile_getarch ({fat_getarch_va:#x})")

    # _exec_mach_imgact: `mov w20, #0xc ; movk w20, #0x100, lsl #16 ; ldr w8, [x24, #4] ; cmp w8, w20`
    # and `ldr w4, [x8, #4]` right before `bl _vm_map_exec` (pass imgp->ip_origcputype instead of host ARM64)
    em_va = syms["_exec_mach_imgact"]
    em_cpu_va = None
    em_prefault_bl_va = None
    em_vme_cputype_va = None
    prefault_va = syms["_exec_prefault_data"]
    vm_map_exec_va = syms["_vm_map_exec"]
    for off in range(0, 0xF00, 4):
        va = em_va + off
        w = fk.read_u32(va)
        if (
            em_cpu_va is None
            and w == 0x52800194
            and fk.read_u32(va + 4) == 0x72A02014
            and fk.read_u32(va + 12) == 0x6B14011F  # cmp w8, w20
        ):
            em_cpu_va = va + 12
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            tgt = va + (imm << 2)
            if tgt == prefault_va:
                em_prefault_bl_va = va
            elif tgt == vm_map_exec_va and em_vme_cputype_va is None:
                for back in range(4, 0x70, 4):
                    if fk.read_u32(va - back) == 0xB9400504:  # ldr w4, [x8, #4]
                        em_vme_cputype_va = va - back
                        break
    if em_cpu_va is None or em_prefault_bl_va is None or em_vme_cputype_va is None:
        raise LookupError(
            f"Could not locate _exec_mach_imgact hooks (cpu={em_cpu_va}, prefault={em_prefault_bl_va}, vme_cpu={em_vme_cputype_va})"
        )

    # _load_machfile: `bl _pmap_create_options` and `bl _vm_map_create_with_page_shift`
    lm_va = syms["_load_machfile"]
    pmap_create_va = syms["_pmap_create_options"]
    vm_create_va = syms["_vm_map_create_with_page_shift"]
    lm_pmapcreate_bl_va = None
    lm_vmcreate_bl_va = None
    for off in range(0, 0x300, 4):
        va = lm_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            tgt = va + (imm << 2)
            if tgt == pmap_create_va and lm_pmapcreate_bl_va is None:
                lm_pmapcreate_bl_va = va
            elif tgt == vm_create_va and lm_vmcreate_bl_va is None:
                lm_vmcreate_bl_va = va
    if lm_pmapcreate_bl_va is None or lm_vmcreate_bl_va is None:
        raise LookupError(f"Could not locate _load_machfile hooks (pmap_create={lm_pmapcreate_bl_va}, vm_create={lm_vmcreate_bl_va})")

    # _vm_map_fork: `str w2, [sp, #0x5c]` (fork options) + `bl _pmap_create_options`
    vf_va = syms["_vm_map_fork"]
    vf_opts_str_va = None
    vf_pmapcreate_bl_va = None
    for off in range(0, 0x200, 4):
        va = vf_va + off
        w = fk.read_u32(va)
        if vf_opts_str_va is None and w == 0xB9005FE2:  # str w2, [sp, #0x5c]
            vf_opts_str_va = va
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == pmap_create_va:
                vf_pmapcreate_bl_va = va
                break
    if vf_opts_str_va is None or vf_pmapcreate_bl_va is None:
        raise LookupError(f"Could not locate _vm_map_fork hooks (opts={vf_opts_str_va}, pmap_create={vf_pmapcreate_bl_va})")

    # _vm_shared_region_enter: CPU_TYPE_X86_64 base/size switch + dynamic target_page_shift
    sre_va = syms["_vm_shared_region_enter"]
    sre_cputype_bne_va = None
    sre_cputype_reject_va = None
    sre_create_va = None
    sre_pshift_vas: list[int] = []
    for off in range(0x600, 0xD00, 4):
        va = sre_va + off
        w0, w1, w2, w3 = fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8), fk.read_u32(va + 12)
        if (
            sre_cputype_bne_va is None
            and w0 == 0x52800188                          # mov w8, #0xc
            and w1 == 0x72A02008                          # movk w8, #0x100, lsl #16
            and w2 == 0x6B08029F                          # cmp w20, w8
            and (w3 & 0xFF00001F) == 0x54000001           # b.ne reject
        ):
            disp = (w3 >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            # Verify it's the create block (preceded by cbz w25)
            if (fk.read_u32(va - 4) & 0xFF00001F) == 0x34000019:
                sre_cputype_bne_va = va + 12
                sre_cputype_reject_va = (va + 12) + (disp << 2)
        if (
            sre_create_va is None
            and w0 == 0xB81903BF                          # stur wzr, [x29, #-0x70]
            and w1 == 0x321902C2                          # orr w2, w22, #0x80
        ):
            sre_create_va = va
        if (
            w0 == 0x528001C3                              # mov w3, #0xe
            and w1 == 0x52800004                          # mov w4, #0
            and (w2 & 0xFC000000) == 0x94000000
        ):
            imm = w2 & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if (va + 8) + (imm << 2) == vm_create_va:
                sre_pshift_vas.append(va)
    if sre_cputype_bne_va is None or sre_create_va is None or len(sre_pshift_vas) != 2:
        raise LookupError(
            f"Could not locate _vm_shared_region_enter hooks (bne={sre_cputype_bne_va}, create={sre_create_va}, pshifts={len(sre_pshift_vas)})"
        )

    # Locate PPL handler table via pmap_create_options_internal (`mov w8, #-0xc6 ; and w8, w2, w8`)
    ppl_seg = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]
    dc_seg = fk.entries["com.apple.kernel"].segments["__DATA_CONST"]
    ppl_create_va = None
    for off in range(0, ppl_seg.filesize - 8, 4):
        va = ppl_seg.vmaddr + off
        if fk.read_u32(va) == 0x128018A8 and fk.read_u32(va + 4) == 0x0A080048:
            for back in range(4, 0x50, 4):
                if fk.read_u32(va - back) == 0xD503237F:  # pacibsp
                    ppl_create_va = va - back
                    break
            if ppl_create_va is not None:
                break
    if ppl_create_va is None:
        raise LookupError("Could not locate PPL pmap_create_options_internal")
    want_lo32 = (ppl_create_va - fk.base_va) & 0xFFFFFFFF
    ppl_table_va = None
    for off in range(0, dc_seg.filesize - 80 * 8, 8):
        va = dc_seg.vmaddr + off
        if (fk.read_u64(va + 8 * 8) & 0xFFFFFFFF) == want_lo32:
            # Verify PPL[0] and PPL[10] also land in __PPLTEXT
            h0 = fk.base_va + (fk.read_u64(va) & 0xFFFFFFFF)
            h10 = fk.base_va + (fk.read_u64(va + 10 * 8) & 0xFFFFFFFF)
            if (ppl_seg.vmaddr <= h0 < ppl_seg.vmaddr + ppl_seg.filesize and
                    ppl_seg.vmaddr <= h10 < ppl_seg.vmaddr + ppl_seg.filesize):
                ppl_table_va = va
                break
    if ppl_table_va is None:
        raise LookupError("Could not locate ppl_handler_table in __DATA_CONST")

    def ppl_handler(idx: int) -> int:
        return fk.base_va + (fk.read_u64(ppl_table_va + idx * 8) & 0xFFFFFFFF)

    # Locate pmap_vtophys from PPL[12] (pmap_find_pa_internal: `bl _IORWLockRead ; mov x0,x20 ; mov x1,x21 ; bl pmap_vtophys`)
    ppl_find_pa_va = ppl_handler(12)
    pmap_vtophys_va = None
    rw_read_va = syms["_IORWLockRead"]
    for off in range(0, 0x80, 4):
        va = ppl_find_pa_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == rw_read_va:
                w_bl = fk.read_u32(va + 12)
                imm2 = w_bl & 0x03FFFFFF
                if imm2 & (1 << 25):
                    imm2 -= 1 << 26
                pmap_vtophys_va = (va + 12) + (imm2 << 2)
                break
    if pmap_vtophys_va is None or fk.read_u32(pmap_vtophys_va) != 0xF9400808:  # ldr x8, [x0, #0x10]
        raise LookupError(f"Could not locate pmap_vtophys from PPL[12] ({pmap_vtophys_va})")

    # _parse_machfile: `bl _load_dylinker`
    pm_va = syms["_parse_machfile"]
    # _parse_machfile:
    #   (a) skip `(header->cputype ^ cpu_type()) & 0xffffff == 0` guard (`tst w8, #0xffffff ; b.eq ok`)
    #       so _ml_grade_binary right below validates cputype cleanly (arm64, arm64e, and x86_64)
    #   (b) allow static PIE arm64 MH_EXECUTE without MH_DYLDLINK (`/usr/libexec/rosetta/runtime` has
    #       filetype=MH_EXECUTE, flags=MH_PIE|MH_NOUNDEFS) by NOPing `b.ne reject` after `cmp w19, #0x01000007`
    #   (c) allow MH_DYLINKER at depth == 1 (x86_64 /usr/lib/dyld) AND depth == 2
    #       by changing `cmp w10, #2 ; b.ne reject` -> `b.lo reject` (depth >= 3 is already rejected at entry)
    #   (d) `bl _load_dylinker` -> `cave_load_dylinker_or_rosetta`
    pm_cputype_beq_va = None
    pm_static_bne_va = None
    pm_dylink_bne_va = None
    for off in range(0x80, 0x200, 4):
        va = pm_va + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if w0 == 0x72005D1F and (w1 & 0xFF00001F) == 0x54000000:  # tst w8, #0xffffff ; b.eq ok
            pm_cputype_beq_va = va + 4
        if (
            w0 == 0x528000E8                          # mov w8, #7
            and w1 == 0x72A02008                      # movk w8, #0x100, lsl #16 (CPU_TYPE_X86_64)
            and fk.read_u32(va + 8) == 0x6B08027F     # cmp w19, w8
            and (fk.read_u32(va + 12) & 0xFF00001F) == 0x54000001  # b.ne reject
        ):
            pm_static_bne_va = va + 12
        if w0 == 0x7100095F and (w1 & 0xFF00001F) == 0x54000001:  # cmp w10, #2 ; b.ne reject
            pm_dylink_bne_va = va + 4
    if pm_cputype_beq_va is None or pm_static_bne_va is None or pm_dylink_bne_va is None:
        raise LookupError(
            f"Could not locate _parse_machfile guards (cputype={pm_cputype_beq_va}, static={pm_static_bne_va}, dylink={pm_dylink_bne_va})"
        )

    ld_va = syms["_load_dylinker"]
    pm_ld_bl_va = None
    for off in range(0, 0x1000, 4):
        va = pm_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == ld_va:
                pm_ld_bl_va = va
                break
    if pm_ld_bl_va is None:
        raise LookupError(f"Could not locate bl _load_dylinker in _parse_machfile @ {pm_va:#x}")

    # _load_dylinker:
    #   (a) `bl _strcmp` against "/usr/lib/dyld"
    #   (b) `ldr w8, [sp, #0x3c] ; bfxil w26, w8, #0, #0x18` (don't clobber requested x86_64 arch with host arm64!)
    strcmp_va = syms["_strcmp"]
    ld_strcmp_bl_va = None
    ld_bfxil_va = None
    for off in range(0, 0x340, 4):
        va = ld_va + off
        w = fk.read_u32(va)
        if off < 0x120 and (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == strcmp_va:
                ld_strcmp_bl_va = va
        if w == 0xB9403FE8 and fk.read_u32(va + 4) == 0x33005D1A:  # ldr w8,[sp,#0x3c] ; bfxil w26,w8,#0,#0x18
            ld_bfxil_va = va + 4
    if ld_strcmp_bl_va is None or ld_bfxil_va is None:
        raise LookupError(
            f"Could not locate _load_dylinker hooks (strcmp={ld_strcmp_bl_va}, bfxil={ld_bfxil_va})"
        )

    # _load_unixthread:
    #   Loop 1 (SP): `cmp w9, #6 ; b.eq ... ; cmp w9, #1 ; b.ne reject` + `add x15, x13, #8`
    #   Loop 2 (PC): `cmp w14, #6 ; b.eq ... ; cmp w14, #1 ; b.ne reject` + `add x15, x12, #8`
    lu_va = syms["_load_unixthread"]
    lu_cmp1_va = None
    lu_next_va = None
    lu_pc_cmp1_va = None
    lu_pc_next_va = None
    for off in range(0x40, 0x240, 4):
        va = lu_va + off
        w0 = fk.read_u32(va)
        if off < 0x120:
            if w0 == 0x7100193F and fk.read_u32(va + 8) == 0x7100053F:  # cmp w9,#6 ; ... ; cmp w9,#1
                lu_cmp1_va = va + 8
            if w0 == 0x910021AF:  # add x15, x13, #8
                lu_next_va = va
        else:
            if w0 == 0x710019DF and fk.read_u32(va + 8) == 0x710005DF:  # cmp w14,#6 ; ... ; cmp w14,#1
                lu_pc_cmp1_va = va + 8
            if w0 == 0x9100218F:  # add x15, x12, #8
                lu_pc_next_va = va
    if None in (lu_cmp1_va, lu_next_va, lu_pc_cmp1_va, lu_pc_next_va):
        raise LookupError(
            f"Could not locate _load_unixthread hooks (cmp1={lu_cmp1_va}, next={lu_next_va}, "
            f"pc_cmp1={lu_pc_cmp1_va}, pc_next={lu_pc_next_va})"
        )

    # Locate the sole `bl _pmap_destroy_internal` call inside `_pmap_destroy`
    # (`pacibsp ; stp x20,x19,[sp,#-0x20]! ; stp x29,x30,[sp,#0x10] ; add x29,sp,#0x10 ; ldr x19,[x0,#0x20] ; bl <tramp> ; mov x20,x0`)
    tx = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    pd_bl_hits: list[tuple[int, int]] = []
    for off in range(0, tx.filesize - 28, 4):
        va = tx.vmaddr + off
        if (
            fk.read_u32(va) == 0xD503237F      # pacibsp
            and fk.read_u32(va + 4) == 0xA9BE4FF4   # stp x20, x19, [sp, #-0x20]!
            and fk.read_u32(va + 8) == 0xA9017BFD   # stp x29, x30, [sp, #0x10]
            and fk.read_u32(va + 12) == 0x910043FD  # add x29, sp, #0x10
            and fk.read_u32(va + 16) == 0xF9401013  # ldr x19, [x0, #0x20]
            and fk.read_u32(va + 24) == 0xAA0003F4  # mov x20, x0
        ):
            w_bl = fk.read_u32(va + 20)
            if (w_bl & 0xFC000000) == 0x94000000:
                imm = w_bl & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                tgt = (va + 20) + (imm << 2)
                pd_bl_hits.append((va + 20, tgt))
    if len(pd_bl_hits) != 1:
        raise LookupError(f"Expected 1 _pmap_destroy -> _pmap_destroy_internal call, got {len(pd_bl_hits)}")
    pd_bl_va, pmap_destroy_internal_va = pd_bl_hits[0]

    # Locate AMFI _policy_syscall prologue via `sub w16, w1, #0x5a ; cmp w16, #0xf`
    amfi_ent = fk.entries.get("com.apple.driver.AppleMobileFileIntegrity")
    amfi_pro_va = None
    if amfi_ent is not None and "__TEXT_EXEC" in amfi_ent.segments:
        amfi_tx = amfi_ent.segments["__TEXT_EXEC"]
        amfi_hits: list[int] = []
        for off in range(0, amfi_tx.filesize - 8, 4):
            va = amfi_tx.vmaddr + off
            if fk.read_u32(va) == 0x51016830 and fk.read_u32(va + 4) == 0x71003E1F:
                for back in range(4, 0x80, 4):
                    if fk.read_u32(va - back) == 0xD503237F:  # pacibsp
                        amfi_hits.append(va - back)
                        break
        if len(amfi_hits) == 1:
            amfi_pro_va = amfi_hits[0]
    if amfi_pro_va is None:
        raise LookupError("Could not locate AMFI _policy_syscall prologue for oahd syscall 0x5c")

    # Locate sleh_synchronous_data_abort's user & kernel-copyout calls to vm_fault_internal
    # (for temporary one-shot 8-fault 4 KiB MMU diagnostic; zero overhead for 16 KiB).
    sleh_vf_bl_vas: list[int] = []
    vm_fault_internal_va: int | None = None
    for off in range(0, tx.filesize - 40, 4):
        va = tx.vmaddr + off
        if (
            fk.read_u32(va) == 0x52800048       # movz w8, #0x2
            and fk.read_u32(va + 4) == 0xB90033E8  # str w8, [sp, #0x30]
            and fk.read_u32(va + 8) == 0xF90003FF  # str xzr, [sp]
            and fk.read_u32(va + 28) == 0x52800003 # movz w3, #0
            and fk.read_u32(va + 32) == 0xD2800004 # movz x4, #0
            and fk.read_u32(va + 36) == 0xD2800005 # movz x5, #0
            and fk.read_u32(va + 40) == 0xD2800006 # movz x6, #0
        ):
            w_bl = fk.read_u32(va + 44)
            if (w_bl & 0xFC000000) == 0x94000000:
                imm = w_bl & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                vm_fault_internal_va = (va + 44) + (imm << 2)
                sleh_vf_bl_vas.append(va + 44)
                # Also find the sibling kernel-copyout call within +0x1000
                for scan in range(0x100, 0x1000, 4):
                    sva = va + 44 + scan
                    if (
                        fk.read_u32(sva) == 0x52800003
                        and fk.read_u32(sva + 4) == 0xD2800004
                        and fk.read_u32(sva + 8) == 0xD2800005
                        and fk.read_u32(sva + 12) == 0xD2800006
                    ):
                        sw = fk.read_u32(sva + 16)
                        if (sw & 0xFC000000) == 0x94000000:
                            simm = sw & 0x03FFFFFF
                            if simm & 0x02000000:
                                simm -= 0x04000000
                            if (sva + 16) + (simm << 2) == vm_fault_internal_va:
                                sleh_vf_bl_vas.append(sva + 16)
                break
    if vm_fault_internal_va is None or len(sleh_vf_bl_vas) != 2:
        raise LookupError(f"Could not locate sleh vm_fault_internal sites: vf={vm_fault_internal_va}, sites={sleh_vf_bl_vas}")

    # Dynamically extract uthread->uu_dupfd offset from _open1's ENODEV -> _dupfdopen call
    open1_va = syms["_open1"]
    dupfd_va = syms["_dupfdopen"]
    uu_dupfd_off = None
    for off in range(0, 0x1200, 4):
        va = open1_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            if va + (imm << 2) == dupfd_va:
                for back in range(4, 0x30, 4):
                    bw = fk.read_u32(va - back)
                    if (bw & 0xFFC0001F) == 0xB9400002:  # ldr w2, [xN, #imm]
                        uu_dupfd_off = ((bw >> 10) & 0xFFF) * 4
                        break
                break
    if uu_dupfd_off is None:
        raise LookupError("Could not extract uthread->uu_dupfd offset from _open1")

    # Dynamically extract &_dev_root and &devfs_mutex from _devfs_sinit
    def _decode_adrp_add(va: int) -> int:
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return ((va & ~0xFFF) + (imm << 12)) + ((w1 >> 10) & 0xFFF)

    sinit_va = syms["_devfs_sinit"]
    devfs_mutex_va = None
    dev_root_ptr_va = None
    for off in range(0, 0x70, 4):
        va = sinit_va + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0x91000000:
            rd0 = w0 & 0x1F
            if rd0 == ((w1 >> 5) & 0x1F):
                if rd0 == 20 and devfs_mutex_va is None:
                    # _devfs_sinit loads &devfs_mutex.lck_mtx_data (+8) into x20 for inline casa;
                    # lck_mtx_lock/unlock expect &devfs_mutex (8 bytes earlier).
                    devfs_mutex_va = _decode_adrp_add(va) - 8
                elif rd0 == 6 and dev_root_ptr_va is None:
                    dev_root_ptr_va = _decode_adrp_add(va)
    if devfs_mutex_va is None or dev_root_ptr_va is None:
        raise LookupError(f"Could not extract devfs_mutex/dev_root from _devfs_sinit ({devfs_mutex_va}, {dev_root_ptr_va})")

    # Locate _parse_machfile's 2 `bl _load_segment` sites and _load_segment's `cmp w11, #0xc`
    load_seg_va = syms["_load_segment"]
    map_seg_va = syms["_map_segment"]
    pm_va_sym = syms["_parse_machfile"]
    pm_load_seg_bl_vas: list[int] = []
    for off in range(0, 0x1600, 4):
        va = pm_va_sym + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & 0x02000000:
                imm -= 0x04000000
            if va + (imm << 2) == load_seg_va:
                pm_load_seg_bl_vas.append(va)
    if len(pm_load_seg_bl_vas) != 2:
        raise LookupError(f"Expected 2 _parse_machfile -> _load_segment calls, got {len(pm_load_seg_bl_vas)}")
    ls_align_cmp_va = None
    for off in range(0x40, 0x90, 4):
        va = load_seg_va + off
        if fk.read_u32(va) == 0x7100317F and fk.read_u32(va + 4) == 0x1A9F07E9:  # cmp w11, #0xc ; cset w9, ne
            ls_align_cmp_va = va
            break
    if ls_align_cmp_va is None:
        raise LookupError("Could not locate `cmp w11, #0xc ; cset w9, ne` in _load_segment")

    # 2h. Locate _ipc_validate_kmsg_header_from_user policy unpack (`lsr x23, x20, #0x28`
    #     immediately preceding `mov x17, #0xa51f; blraa x8, x17` policy callback).
    k_texec_ipc = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    ipc_fo = fk.va_to_off(k_texec_ipc.vmaddr)
    ipc_val_hits: list[int] = []
    for off in range(0, k_texec_ipc.filesize - 0x24, 4):
        if struct.unpack_from("<I", fk.buf, ipc_fo + off)[0] == 0xD368FE97:  # lsr x23, x20, #0x28
            win = struct.unpack_from("<8I", fk.buf, ipc_fo + off + 4)
            for k_i in range(len(win) - 1):
                if win[k_i] == 0xD294A3F1 and win[k_i + 1] == 0xD73F0911:  # mov x17, #0xa51f; blraa x8, x17
                    ipc_val_hits.append(k_texec_ipc.vmaddr + off)
                    break
    if len(ipc_val_hits) != 1:
        raise LookupError(f"Expected 1 _ipc_validate_kmsg_header_from_user policy unpack site, got {len(ipc_val_hits)}")
    ipc_val_lsr_va = ipc_val_hits[0]
    ipc_val_tbz_va = None
    for back in range(4, 0x80, 4):
        cand_va = ipc_val_lsr_va - back
        w_tbz = fk.read_u32(cand_va)
        # tbz x2, #63, <ipc_val_lsr_va> -> op=0xB6, b5=1, b40=0x1f (0xB6F80000), rt=2
        if (w_tbz & 0xFFF8001F) == 0xB6F80002:
            imm14 = (w_tbz >> 5) & 0x3FFF
            if imm14 & 0x2000:
                imm14 -= 0x4000
            if cand_va + imm14 * 4 == ipc_val_lsr_va:
                ipc_val_tbz_va = cand_va
                break
    if ipc_val_tbz_va is None:
        raise LookupError(f"Could not locate `tbz x2, #63, {ipc_val_lsr_va:#x}` before {ipc_val_lsr_va:#x}")

    # 2i. Locate _vm_map_entry_cs_associate (PPL code-signing monitor association):
    #     On iPadOS, PPL rejects 4 KiB x86_64 code signatures and strips VM_PROT_ALLEXEC
    #     from both entry->protection and entry->max_protection, causing Rosetta's JIT to
    #     reject x86_64 dyld/__TEXT as non-executable. Skip PPL cs_associate on x86_64 maps.
    cs_assoc_hits: list[int] = []
    for off in range(0, k_texec_ipc.filesize - 0x40, 4):
        w0, w1, w2 = struct.unpack_from("<3I", fk.buf, ipc_fo + off)
        if w0 == 0xF8458C10 and (w1 & 0xFF00001F) == 0xB4000010 and w2 == 0xD503237F:
            win = struct.unpack_from("<12I", fk.buf, ipc_fo + off + 12)
            if 0xF2E4A193 in win:  # movk x19, #0x250c, lsl #48 (map->pmap PACDA salt)
                cs_assoc_hits.append(k_texec_ipc.vmaddr + off)
    if len(cs_assoc_hits) != 1:
        raise LookupError(f"Expected 1 _vm_map_entry_cs_associate site, got {len(cs_assoc_hits)}")
    cs_assoc_va = cs_assoc_hits[0]

    sysent_va, _ = _find_bsd_syscall_table(fk)
    munmap_va = fk.base_va + (fk.read_u64(sysent_va + 73 * 24) & 0x3FFFFFFF)

    # 3. Allocate exec + data caves and compile rosetta_cave.c
    # Locate _mach_vm_region -> b _vm_map_region, __Xmach_vm_region -> bl _vm_map_region,
    # and __Xmach_vm_region_recurse -> bl _vm_map_region_recurse_64
    vm_map_region_va = syms["_vm_map_region"]
    vm_map_region_recurse_va = syms["_vm_map_region_recurse_64"]
    mvr_va = syms["_mach_vm_region"]
    mvr_b_va = None
    for off in range(0, 0x40, 4):
        va = mvr_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x14000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == vm_map_region_va:
                mvr_b_va = va
                break
    xmv_va = syms["__Xmach_vm_region"]
    xmv_bl_va = None
    for off in range(0, 0x160, 4):
        va = xmv_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == vm_map_region_va:
                xmv_bl_va = va
                break
    xmvr_va = syms["__Xmach_vm_region_recurse"]
    xmvr_bl_va = None
    for off in range(0, 0x180, 4):
        va = xmvr_va + off
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:
            imm = w & 0x03FFFFFF
            if imm & (1 << 25):
                imm -= 1 << 26
            if va + (imm << 2) == vm_map_region_recurse_va:
                xmvr_bl_va = va
                break
    if mvr_b_va is None or xmv_bl_va is None or xmvr_bl_va is None:
        raise LookupError(f"Could not locate vm_region callsites (mvr_b={mvr_b_va}, xmv_bl={xmv_bl_va}, xmvr_bl={xmvr_bl_va})")

    bsdthread_term_va = fk.base_va + (fk.read_u64(sysent_va + 361 * 24) & 0x3FFFFFFF)

    # Locate pmap_set_jit_entitled via _proc_apply_jit_and_vm_policies (`mov x0, #0 ; bl <target>`
    # where <target> is the PPL trampoline `mov x15, #imm ; b ppl_dispatch`)
    paj_va = syms["_proc_apply_jit_and_vm_policies"]
    pmap_set_jit_va = None
    for off in range(0x100, 0x260, 4):
        va = paj_va + off
        if fk.read_u32(va) == 0xD2800000:  # mov x0, #0
            w_bl = fk.read_u32(va + 4)
            if (w_bl & 0xFC000000) == 0x94000000:
                imm = w_bl & 0x03FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                tgt = (va + 4) + (imm << 2)
                w0_t = fk.read_u32(tgt)
                w1_t = fk.read_u32(tgt + 4)
                if (w0_t & 0xFFE0001F) == 0xD280000F and (w1_t & 0xFC000000) == 0x14000000:
                    pmap_set_jit_va = tgt
                    break
    if pmap_set_jit_va is None:
        raise LookupError("Could not locate pmap_set_jit_entitled trampoline from _proc_apply_jit_and_vm_policies")

    # Locate _parse_machfile header read-size 16 KiB round-up (`mov w8, #0x3fff ; add x8, x27, x8 ; and x21, x8, #0x3ffffc000`)
    pm_va = syms["_parse_machfile"]
    pm_hdr_and_va = None
    for off in range(0x1c0, 0x340, 4):
        va = pm_va + off
        if (
            fk.read_u32(va) == 0x5287FFE8
            and fk.read_u32(va + 4) == 0x8B080368
            and fk.read_u32(va + 8) == 0x92724D15
        ):
            pm_hdr_and_va = va + 8
            break
    if pm_hdr_and_va is None:
        raise LookupError("Could not locate _parse_machfile 16 KiB header read-size clamp site")

    cave_src = cave_dir / "rosetta_cave.c"
    code_budget = 0x4000
    data_budget = 0x400
    try:
        code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=em_va)
        expected_code = b"\x00" * code_budget
    except RuntimeError:
        # In non-kextport mode (when legacy sandbox_ext_cave occupies 0xa20c5b0),
        # reclaim a 4 KiB-aligned exec slot from zero-rdep cellular baseband kext
        # AppleConvergedIPCBBControl (already reclaimed in kextport mode).
        bb = _cave_donor(fk)
        if bb is None or "__TEXT_EXEC" not in bb.segments:
            raise
        bb_seg = bb.segments["__TEXT_EXEC"]
        code_va = None
        for off in range(0x100, bb_seg.vmsize - code_budget, 0x100):
            cand = (bb_seg.vmaddr + off + 15) & ~15
            if not any(lo < cand + code_budget and cand < hi for lo, hi in fk._allocated_caves):
                code_va = cand
                break
        if code_va is None:
            raise RuntimeError(f"No free {code_budget:#x}-byte slot in the cave donor kext for rosetta_cave")
        fk._allocated_caves.append((code_va, code_va + code_budget))
        expected_code = None
    data_va = fk.allocate_data_cave(data_budget, align=16)

    # Resolve thread_act_subsystem[29] (MIG 3629 thread_raise_exception) dynamically
    # from _thread_act_server_routine (`adrp x9, ...; add x9, x9, #...`).
    tas_rt_va = syms["_thread_act_server_routine"]
    tas_routines_va = None
    for off in range(0, 0x40, 4):
        w0 = fk.read_u32(tas_rt_va + off)
        w1 = fk.read_u32(tas_rt_va + off + 4)
        if (w0 & 0x9F00001F) == 0x90000009 and (w1 & 0xFFC003FF) == 0x91000129:
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            tas_routines_va = ((tas_rt_va + off) & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF)
            break
    if tas_routines_va is None:
        raise LookupError("Could not locate thread_act_subsystem.routine[] from _thread_act_server_routine")

    # Resolve IOSurfaceRootUserClient::externalMethod + IOGPUDeviceUserClient::externalMethod
    iosurf_ext_va = syms["__ZN23IOSurfaceRootUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque"]
    iosurf_hook_va = iosurf_ext_va + 4 if fk.read_u32(iosurf_ext_va) == 0xD503245F else iosurf_ext_va
    iosurf_w0 = fk.read_u32(iosurf_hook_va)
    if (iosurf_w0 & 0x9F00001F) != 0x90000008:  # adrp x8, #page
        raise AssertionError(f"Expected adrp x8 at IOSurfaceRootUserClient::externalMethod ({iosurf_hook_va:#x}), got {iosurf_w0:#010x}")
    imm_ios = (((iosurf_w0 >> 5) & 0x7FFFF) << 2) | ((iosurf_w0 >> 29) & 3)
    if imm_ios & (1 << 20):
        imm_ios -= 1 << 21
    iosurf_table_page_va = (iosurf_hook_va & ~0xFFF) + (imm_ios << 12)

    iogpu_ext_va = syms["__ZN21IOGPUDeviceUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv"]
    iogpu_hook_va = iogpu_ext_va + 4 if fk.read_u32(iogpu_ext_va) == 0xD503245F else iogpu_ext_va
    if fk.read_u32(iogpu_hook_va) != 0x52805848:  # mov w8, #0x2c2
        raise AssertionError(f"Expected mov w8, #0x2c2 at IOGPUDeviceUserClient::externalMethod ({iogpu_hook_va:#x}), got {fk.read_u32(iogpu_hook_va):#010x}")

    iogpu_nuc_va = syms["__ZN5IOGPU13newUserClientEP4taskPvjPP12IOUserClient"]
    iogpu_nuc_cmp_va = None
    for off in range(0x28, 0x80, 4):
        if fk.read_u32(iogpu_nuc_va + off) == 0x7100053F:  # cmp w9, #1
            iogpu_nuc_cmp_va = iogpu_nuc_va + off
            break
    if iogpu_nuc_cmp_va is None:
        raise LookupError(f"Could not locate `cmp w9, #1` in IOGPU::newUserClient ({iogpu_nuc_va:#x})")

    # Dynamically locate _Xmach_make_memory_entry_64 in vm_map_subsystem (MIG #3825)
    # and mach_vm_subsystem (MIG #48xx) so we clamp 16 KiB outward-rounded *size <= req_size
    # for Rosetta tasks (prevents PLCrashReporter VM_FLAGS_OVERWRITE slab clobber).
    k_dc_mme = fk.entries["com.apple.kernel"].segments["__DATA_CONST"]
    vm_map_sub_va = None
    mach_vm_sub_va = None
    for off in range(0, k_dc_mme.filesize - 0x40, 4):
        s_id, e_id = struct.unpack_from("<II", fk.buf, k_dc_mme.fileoff + off)
        if s_id == 3800 and 3826 <= e_id <= 3860 and vm_map_sub_va is None:
            vm_map_sub_va = k_dc_mme.vmaddr + off - 8
        elif s_id == 4800 and 4815 <= e_id <= 4850 and mach_vm_sub_va is None:
            mach_vm_sub_va = k_dc_mme.vmaddr + off - 8
    if vm_map_sub_va is None or mach_vm_sub_va is None:
        raise LookupError(f"Could not locate vm_map_subsystem ({vm_map_sub_va}) / mach_vm_subsystem ({mach_vm_sub_va})")

    def _decode_sub_fn(slot_va: int) -> int:
        q = fk.read_u64(slot_va)
        return fk.base_va + (q & 0x3FFFFFFF)

    def _find_mme_bl(fn_va: int) -> tuple[int, int] | None:
        for d in range(0x80, 0x180, 4):
            va = fn_va + d
            w_prev = fk.read_u32(va - 4)
            w = fk.read_u32(va)
            if w_prev == 0xD2800004 and (w >> 26) == 0x25:  # mov x4, #0 ; bl <target>
                imm = w & 0x3FFFFFF
                if imm & 0x2000000:
                    imm -= 0x4000000
                return (va, va + imm * 4)
        return None

    xmme_vm_va = _decode_sub_fn(vm_map_sub_va + 0x28 + 25 * 0x20)
    mme_hit = _find_mme_bl(xmme_vm_va)
    if mme_hit is None:
        raise LookupError(f"Could not locate bl _mach_make_memory_entry_internal in MIG #3825 ({xmme_vm_va:#x})")
    mme_vm_bl_va, mme_internal_va = mme_hit
    mme_bl_sites: list[tuple[str, int]] = [("rosetta.mach_make_memory_entry_64", mme_vm_bl_va)]
    mach_vm_end = struct.unpack_from("<I", fk.buf, fk.va_to_off(mach_vm_sub_va + 12))[0]
    for idx in range(mach_vm_end - 4800):
        q = fk.read_u64(mach_vm_sub_va + 0x28 + idx * 0x20)
        if (q >> 63) != 1:
            continue
        fn_va = fk.base_va + (q & 0x3FFFFFFF)
        hit = _find_mme_bl(fn_va)
        if hit is not None and hit[1] == mme_internal_va:
            mme_bl_sites.append(("rosetta.mach_vm_make_memory_entry_64", hit[0]))
            break
    if len(mme_bl_sites) != 2:
        raise LookupError("Could not locate mach_vm_subsystem _Xmach_make_memory_entry_64 call site")

    # Dynamically locate _Xmach_vm_map (MIG #4811) -> `bl _mach_vm_map_kernel` so sub-16K
    # anonymous VM_FLAGS_FIXED|VM_FLAGS_OVERWRITE (WebKit/JSC g_jscConfig) preserves adjacent
    # 4 KiB subpages on the same 16 KiB hardware page.
    xmvm_va = _decode_sub_fn(mach_vm_sub_va + 0x28 + 11 * 0x20)
    mvm_bl_va = None
    mvm_kernel_va = None
    for d in range(0xC0, 0x160, 4):
        va = xmvm_va + d
        if fk.read_u32(va - 4) == 0xAA1003E5 and (fk.read_u32(va) >> 26) == 0x25:  # mov x5, x16 ; bl
            imm = fk.read_u32(va) & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            mvm_bl_va = va
            mvm_kernel_va = va + imm * 4
            break
    if mvm_bl_va is None or mvm_kernel_va is None:
        raise LookupError(f"Could not locate bl _mach_vm_map_kernel in MIG #4811 ({xmvm_va:#x})")

    # Dynamically locate _Xmach_vm_remap (MIG #4813) -> `bl _mach_vm_remap` and
    # _Xmach_vm_remap_new (MIG #4821) -> `bl _mach_vm_remap_new` so sub-16K copy=TRUE
    # remaps (Safari WebCore::SharedMemory::wrapMapWithZeroedEdges) copy at exact 4 KiB
    # boundaries instead of overwriting adjacent writable 4 KiB edge pages.
    def _find_remap_bl(fn_va: int) -> tuple[int, int] | None:
        for d in range(0xC0, 0x150, 4):
            va = fn_va + d
            w_prev = fk.read_u32(va - 4)
            w = fk.read_u32(va)
            if (w >> 26) == 0x25 and (w_prev in (0xAA1503E5, 0xAA0003F3)):  # mov x5, x21 / mov x19, x0 ; bl
                imm = w & 0x3FFFFFF
                if imm & 0x2000000:
                    imm -= 0x4000000
                return (va, va + imm * 4)
        return None

    xmvr13_va = _decode_sub_fn(mach_vm_sub_va + 0x28 + 13 * 0x20)
    mvr13_hit = _find_remap_bl(xmvr13_va)
    if mvr13_hit is None:
        raise LookupError(f"Could not locate bl _mach_vm_remap in MIG #4813 ({xmvr13_va:#x})")
    mvr13_bl_va, mvr13_fn_va = mvr13_hit

    xmvr21_va = _decode_sub_fn(mach_vm_sub_va + 0x28 + 21 * 0x20)
    mvr21_hit = _find_remap_bl(xmvr21_va)
    if mvr21_hit is None:
        raise LookupError(f"Could not locate bl _mach_vm_remap_new in MIG #4821 ({xmvr21_va:#x})")
    mvr21_bl_va, mvr21_fn_va = mvr21_hit

    fdesc_init_va = _install_fdesc_cave(fk, syms, cave_dir, dev_root_ptr_va, devfs_mutex_va, uu_dupfd_off)

    ro_code, ro_syms, ro_bss = compile_cave(
        cave_src,
        code_va=code_va,
        data_va=data_va,
        externals={
            "pmap_create_options": pmap_create_va,
            "pmap_set_jit_entitled": pmap_set_jit_va,
            "vm_map_create_with_page_shift": vm_create_va,
            "pmap_enter_options_addr": syms["_pmap_enter_options_addr"],
            "pmap_remove_options_internal": syms["_pmap_remove_options_internal"],
            "pmap_destroy_internal": pmap_destroy_internal_va,
            "sptm_kvtophys": syms["_sptm_kvtophys"],
            "kalloc_data": syms["_kalloc_data"],
            "kfree_data": syms["_kfree_data"],
            "k_strcmp": strcmp_va,
            "load_dylinker": ld_va,
            "load_segment_orig": load_seg_va,
            "exec_prefault_data": prefault_va,
            "falloc_withinit": syms["_falloc_withinit"],
            "vnop_open": syms["_VNOP_OPEN"],
            "vnode_ref_ext": syms["_vnode_ref_ext"],
            "vnode_lookup": syms["_vnode_lookup"],
            "vnode_put": syms["_vnode_put"],
            "vnode_isreg": syms["_vnode_isreg"],
            "vnode_mount": syms["_vnode_mount"],
            "vfs_flags": syms["_vfs_flags"],
            "vfs_context_current": syms["_vfs_context_current"],
            "vn_rdwr_64": syms["_vn_rdwr_64"],
            "kauth_cred_get": syms["_kauth_cred_get"],
            "fp_getfvp": syms["_fp_getfvp"],
            "file_drop": syms["_file_drop"],
            "current_task": syms["_current_task"],
            "get_task_map": syms["_get_task_map"],
            "mach_vm_allocate": syms["_mach_vm_allocate"],
            "mach_vm_protect": syms["_mach_vm_protect"],
            "vm_map_region_orig": vm_map_region_va,
            "vm_map_region_recurse_64_orig": vm_map_region_recurse_va,
            "mach_make_memory_entry_orig": mme_internal_va,
            "mach_vm_map_kernel_orig": mvm_kernel_va,
            "mach_vm_remap_orig": mvr13_fn_va,
            "mach_vm_remap_new_orig": mvr21_fn_va,
            "vm_map_switch_with_sec_override": syms["_vm_map_switch_with_sec_override"],
            "vm_map_switch_back": syms["_vm_map_switch_back"],
            "cave_auditsdev_init": getattr(fk, "_auditsdev_init_va", syms["_nulldev"]),
            "cave_fdesc_init": fdesc_init_va,
            "current_thread": syms["_current_thread"],
            "orig_mmap": syms["_mmap"],
            "orig_mprotect": syms["_mprotect"],
            "orig_munmap": munmap_va,
            "orig_madvise": syms["_madvise"],
            "orig_bsdthread_terminate": bsdthread_term_va,
            "orig_mach_vm_allocate_trap": syms["__kernelrpc_mach_vm_allocate_trap"],
            "orig_mach_vm_deallocate_trap": syms["__kernelrpc_mach_vm_deallocate_trap"],
            "mach_vm_deallocate_kernel": syms["_mach_vm_deallocate_kernel"],
            "lck_mtx_lock": syms["_lck_mtx_lock"],
            "lck_mtx_unlock": syms["_lck_mtx_unlock"],
            "procfdtbl_releasefd": syms["_procfdtbl_releasefd"],
            "fp_drop": syms["_fp_drop"],
            "copyin": syms["_copyin"],
            "copyout": syms["_copyout"],
            "current_proc": syms["_current_proc"],
            "proc_is_translated": syms["_proc_is_translated"],
            "nanoseconds_to_absolutetime": syms["_nanoseconds_to_absolutetime"],
            "absolutetime_to_nanoseconds": syms["_absolutetime_to_nanoseconds"],
            "sysctl_register_oid": syms["_sysctl_register_oid"],
            "sysctl_register_oid_locked": syms["_sysctl_register_oid_locked"],
            "sysctl_handle_int": syms["_sysctl_handle_int"],
            "sysctl_handle_quad": syms["_sysctl_handle_quad"],
            "sysctl_handle_string": syms["_sysctl_handle_string"],
            "k_printf": syms["_printf"],
            "vm_fault_internal_orig": vm_fault_internal_va,
            "pmap_vtophys_fn": pmap_vtophys_va,
            "k_arm64_commpage_ptr": arm64_commpage_ptr_va,
            "k_vnops": syms["_vnops"],
            "k_sysctl_sysctl_children": syms["_sysctl__sysctl_children"],
            "k_sysctl_kern_children": syms["_sysctl__kern_children"],
            "k_sysctl_hw_children": syms["_sysctl__hw_children"],
            "k_sysctl_hw_opt_children": syms["_sysctl__hw_optional_children"],
            "k_max_mem": syms["_max_mem"],
            "ml_grade_binary": ml_grade_va,
            "ml_grade_binary_resume": ml_grade_va + 4,
            "exec_imgact_cputype_resume": em_cpu_va + 4,
            "load_unixthread_arm_resume": lu_cmp1_va + 4,
            "load_unixthread_next_resume": lu_next_va,
            "load_unixthread_pc_arm_resume": lu_pc_cmp1_va + 4,
            "load_unixthread_pc_next_resume": lu_pc_next_va,
            "amfi_policy_syscall_resume": amfi_pro_va + 4,
            "sysctl_register_oid_early_resume": syms["_sysctl_register_oid_early"] + 4,
            "sr_enter_arm64_resume": sre_cputype_bne_va + 4,
            "sr_enter_x86_64_create": sre_create_va,
            "sr_enter_x86_64_reject": sre_cputype_reject_va,
            "load_segment_align_resume": ls_align_cmp_va + 4,
            "map_segment_resume": map_seg_va + 4,
            "ipc_validate_kmsg_resume": ipc_val_lsr_va + 4,
            "ipc_validate_kmsg_dest_check": ipc_val_tbz_va + 4,
            "vm_map_entry_cs_associate_resume": cs_assoc_va + 4,
            "parse_machfile_hdr_size_resume": pm_hdr_and_va + 4,
            "fatfile_getarch_match_resume": fat_match_va + 4,
            "vm_map_protect_resume": syms["_vm_map_protect"] + 4,
            "mach_vm_behavior_set_resume": syms["_mach_vm_behavior_set"] + 4,
            "mach_wait_until_trap_resume": syms["_mach_wait_until_trap"] + 4,
            "mk_timer_arm_internal_resume": syms["_mk_timer_arm_trap_internal"] + 4,
            "filt_timervalidate_resume": syms["_filt_timervalidate"] + 4,
            "gettimeofday_resume": syms["_gettimeofday"] + 4,
            "convert_port_to_thread": syms["_convert_port_to_thread"],
            "get_threadtask": syms["_get_threadtask"],
            "exception_deliver": syms["_exception_deliver"],
            "thread_resume": syms["_thread_resume"],
            "thread_deallocate": syms["_thread_deallocate"],
            "k_NDR_record": syms["_NDR_record"],
            "k_realhost": syms["_realhost"],
            "k_iosurface_table_page": iosurf_table_page_va,
            "k_iosurface_ext_resume": iosurf_hook_va + 4,
            "k_iogpu_ext_resume": iogpu_hook_va + 4,
            "k_iogpu_nuc_resume": iogpu_nuc_cmp_va + 4,
        },
    )
    if len(ro_code) > code_budget or ro_bss > data_budget:
        raise RuntimeError(f"rosetta_cave exceeded budget: code={len(ro_code):#x}/{code_budget:#x}, bss={ro_bss:#x}/{data_budget:#x}")

    fk.patch_bytes(
        "rosetta.cave_code",
        code_va,
        ro_code,
        expected=(b"\x00" * len(ro_code)) if expected_code is not None else bytes(fk.buf[fk.va_to_off(code_va):fk.va_to_off(code_va) + len(ro_code)]),
        note=f"Compiled rosetta_cave.c ({len(ro_code)} B code @ {code_va:#x}, {ro_bss} B bss @ {data_va:#x})",
    )
    fk.patch_u32(
        "rosetta.ml_grade_binary",
        ml_grade_va,
        fk.encode_b(ml_grade_va, ro_syms["cave_ml_grade_binary"]),
        expected_insn=0x52800188,
        note="Accept CPU_TYPE_X86_64 in _ml_grade_binary (grade 1 natively, grade 100 when parent is translated)",
    )
    grade_calls = [
        va for va in range(em_va, em_va + 0x400, 4)
        if fk.read_u32(va) == fk.encode_b(va, ml_grade_va, link=True)
    ]
    if len(grade_calls) != 1:
        raise LookupError(f"Expected 1 call of _ml_grade_binary in _exec_mach_imgact, got {len(grade_calls)}")
    fk.patch_u32(
        "rosetta.exec_needs_rosetta",
        grade_calls[0],
        fk.encode_b(grade_calls[0], ro_syms["cave_exec_grade_binary"], link=True),
        expected_insn=fk.encode_b(grade_calls[0], ml_grade_va, link=True),
        note="_exec_mach_imgact: refuse Intel programs with EBADARCH while Rosetta is not installed",
    )
    fk.patch_u32(
        "rosetta.fatfile_getarch_match",
        fat_match_va,
        fk.encode_b(fat_match_va, ro_syms["cave_fatfile_getarch_match"]),
        expected_insn=0x0A19014A,
        note="Allow CPU_TYPE_X86_64 slices to reach _ml_grade_binary in unconstrained fatfile_getbestarch",
    )
    # Wire MIG 3629 (thread_raise_exception) into empty thread_act_subsystem[29] slot
    # via DYLD_CHAINED_PTR_ARM64E_KERNEL (preserving chain link from [28] -> [29] -> [30]).
    e28_stub_va = tas_routines_va + 28 * 32 + 8
    e29_va = tas_routines_va + 29 * 32
    e28_raw = fk.read_u64(e28_stub_va)
    e28_next = (e28_raw >> 51) & 0xFFF
    if (e28_raw >> 63) != 1 or e28_next != 16:
        raise AssertionError(f"Unexpected thread_act_subsystem[28] chained fixup: {e28_raw:#018x} (next={e28_next})")
    e28_new = (e28_raw & ~(0xFFF << 51)) | (8 << 51)  # next = 8 * 4 = 32 B -> [29]+8
    # Copy PAC metadata (auth=1, key=IA, addr_div=0, div=0x3a83) from [28], set next=8, target=cave_Xthread_raise_exception
    e29_stub_new = (e28_new & 0xFFFFFFFFC0000000) | ((ro_syms["cave_Xthread_raise_exception"] - fk.base_va) & 0x3FFFFFFF)
    fk.patch_bytes(
        "rosetta.mig_3629_chain_link",
        e28_stub_va,
        struct.pack("<Q", e28_new),
        expected=struct.pack("<Q", e28_raw),
        note="Link thread_act_subsystem[28] chained fixup next=8 -> [29]",
    )
    fk.patch_bytes(
        "rosetta.mig_3629_thread_raise_exception",
        e29_va,
        struct.pack("<QQII", 0, e29_stub_new, 5, 0) + struct.pack("<II", 0, 0x2C),
        expected=b"\x00" * 32,
        note="Implement Mach MIG 3629 (thread_raise_exception) in thread_act_subsystem[29] for Rosetta exceptionserver",
    )
    fk.patch_u32(
        "rosetta.iosurface_ext_method",
        iosurf_hook_va,
        fk.encode_b(iosurf_hook_va, ro_syms["cave_iosurface_ext_method"]),
        expected_insn=iosurf_w0,
        note="Unified in-kernel macOS -> iPadOS IOSurfaceRootUserClient selector translation (arm64e + x86_64)",
    )
    fk.patch_u32(
        "rosetta.iogpu_ext_method",
        iogpu_hook_va,
        fk.encode_b(iogpu_hook_va, ro_syms["cave_iogpu_ext_method"]),
        expected_insn=0x52805848,
        note="Unified in-kernel macOS -> iPadOS IOGPUDeviceUserClient selector translation (arm64e + x86_64)",
    )
    fk.patch_u32(
        "rosetta.iogpu_new_user_client_type",
        iogpu_nuc_cmp_va,
        fk.encode_b(iogpu_nuc_cmp_va, ro_syms["cave_iogpu_new_user_client_type"]),
        expected_insn=0x7100053F,
        note="Accept macOS IOGPUDeviceCreateWithOptions userclient type=5 (bit 2 -> 1) in IOGPU::newUserClient",
    )
    fk.patch_u32(
        "rosetta.exec_imgact_cputype",
        em_cpu_va,
        fk.encode_b(em_cpu_va, ro_syms["cave_exec_imgact_cputype_check"]),
        expected_insn=0x6B14011F,
        note="Treat CPU_TYPE_X86_64 as 64-bit addr/data in _exec_mach_imgact",
    )
    fk.patch_u32(
        "rosetta.exec_vm_map_exec_cputype",
        em_vme_cputype_va,
        0xB9403A64,  # ldr w4, [x19, #0x38] (imgp->ip_origcputype)
        expected_insn=0xB9400504,  # ldr w4, [x8, #4]
        note="Pass imgp->ip_origcputype (CPU_TYPE_X86_64 for Rosetta, CPU_TYPE_ARM64 native) to _vm_map_exec",
    )
    fk.patch_u32(
        "rosetta.load_machfile_pmap_create",
        lm_pmapcreate_bl_va,
        fk.encode_b(lm_pmapcreate_bl_va, ro_syms["cave_load_machfile_pmap_create_tramp"]) | 0x80000000,
        expected_insn=fk.read_u32(lm_pmapcreate_bl_va),
        note="Set PMAP_CREATE_FORCE_4K_PAGES (0x10) on CPU_TYPE_X86_64 exec in _load_machfile",
    )
    # Enable macOS VM_MAP_POLICY_ALLOW_JIT_INHERIT & VM_MAP_POLICY_ALLOW_JIT_COPY so MAP_JIT
    # entries use VM_INHERIT_COPY (COW) and retain used_for_jit + VM_PROT_EXECUTE across fork()
    # (matching XNU_TARGET_OS_OSX; required for Rosetta 2 fork() / subshells).
    vme_impl_va = syms["_vm_map_enter_impl"]
    jit_inh_va = None
    for off in range(0x100, 0x340, 4):
        va = vme_impl_va + off
        if (
            fk.read_u32(va) == 0xAA150115        # orr x21, x8, x21
            and fk.read_u32(va + 4) == 0x52800048  # mov w8, #2 (VM_INHERIT_NONE)
            and fk.read_u32(va + 8) == 0xB90087E8  # str w8, [sp, #132]
        ):
            jit_inh_va = va + 4
            break
    if jit_inh_va is None:
        raise LookupError("Could not locate VM_MAP_POLICY_ALLOW_JIT_INHERIT site in _vm_map_enter_impl")
    fk.patch_u32(
        "rosetta.vm_map_jit_inherit_copy",
        jit_inh_va,
        0x52800028,  # mov w8, #1 (VM_INHERIT_COPY)
        expected_insn=0x52800048,
        note="Set MAP_JIT inheritance to VM_INHERIT_COPY (VM_MAP_POLICY_ALLOW_JIT_INHERIT, matching macOS)",
    )

    # Allow VM_INHERIT_COPY on used_for_jit entries in _vm_map_will_insert_entry_allowed
    wiae_va = syms["_vm_map_will_insert_entry_allowed"]
    jit_allow_va = None
    for off in range(0x180, 0x3c0, 4):
        va = wiae_va + off
        if (
            fk.read_u32(va) == 0x12140508        # and w8, w8, #0x3000
            and fk.read_u32(va + 4) == 0x7140091F  # cmp w8, #2, lsl #12
            and fk.read_u32(va + 8) == 0x1A9403E8  # csel w8, wzr, w20, eq
        ):
            jit_allow_va = va + 8
            break
    if jit_allow_va is None:
        raise LookupError("Could not locate used_for_jit inheritance check in _vm_map_will_insert_entry_allowed")
    fk.patch_u32(
        "rosetta.vm_map_will_insert_allow_jit_copy",
        jit_allow_va,
        0x52800008,  # mov w8, #0
        expected_insn=0x1A9403E8,
        note="Allow VM_INHERIT_COPY on MAP_JIT entries in _vm_map_will_insert_entry_allowed (matching macOS)",
    )

    # Preserve used_for_jit + VM_PROT_EXECUTE in vm_map_entry_copy_code_signing across
    # fork(), copyin, copy_extract, and remap_extract (inlined `mov wR, #0xfbbf ;
    # movk wR, #0xfffb, lsl #16 ; and wD, wN, wR` — enables both Rosetta fork() and
    # cross-process MAP_JIT sharing for CVMServer / OpenGL shaders).
    jit_strip_hits: list[int] = []
    kern_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    for off in range(0, kern_exec.filesize - 12, 4):
        va = kern_exec.vmaddr + off
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0xFFFFFFE0) == 0x529F77E0 and (w1 & 0xFFFFFFE0) == 0x72BFFF60:
            jit_strip_hits.append(va + 8)
    if len(jit_strip_hits) < 3:
        raise LookupError(f"Expected >=3 vm_map_entry_copy_code_signing JIT-strip sites, got {len(jit_strip_hits)}")
    for idx_js, js_va in enumerate(jit_strip_hits):
        fk.patch_u32(
            f"rosetta.vm_map_allow_jit_copy_{idx_js}",
            js_va,
            NOP,
            expected_insn=fk.read_u32(js_va),
            note="Preserve used_for_jit + VM_PROT_EXECUTE across fork()/copy/remap (VM_MAP_POLICY_ALLOW_JIT_COPY/SHARING)",
        )

    fk.patch_u32(
        "rosetta.vm_map_fork_pmap_create",
        vf_pmapcreate_bl_va,
        fk.encode_b(vf_pmapcreate_bl_va, ro_syms["cave_vm_map_fork_pmap_create_tramp"]) | 0x80000000,
        expected_insn=fk.read_u32(vf_pmapcreate_bl_va),
        note="Propagate PMAP_CREATE_FORCE_4K_PAGES and JIT entitlement across fork() in _vm_map_fork",
    )
    fk.patch_u32(
        "rosetta.parse_machfile_hdr_size",
        pm_hdr_and_va,
        fk.encode_b(pm_hdr_and_va, ro_syms["cave_parse_machfile_hdr_size"]),
        expected_insn=0x92724D15,
        note="Clamp _parse_machfile Mach-O header read size to macho_size so <16 KiB thin x86_64 binaries load",
    )
    fk.patch_u32(
        "rosetta.sr_enter_x86_64",
        sre_cputype_bne_va,
        fk.encode_b(sre_cputype_bne_va, ro_syms["cave_sr_enter_x86_64"]),
        expected_insn=fk.read_u32(sre_cputype_bne_va),
        note="Support CPU_TYPE_X86_64 shared region (0x7ff800000000, 32 GiB) in _vm_shared_region_enter",
    )
    for idx_ps, ps_va in enumerate(sre_pshift_vas):
        fk.patch_u32(
            f"rosetta.sr_enter_page_shift_{idx_ps}",
            ps_va,
            0xB85503A3,  # ldur w3, [x29, #-0xb0] (target_page_shift)
            expected_insn=0x528001C3,  # mov w3, #0xe
            note="Pass dynamic target_page_shift (12 for 4 KiB x86_64, 14 for arm64) to shared region submaps",
        )
    fk.patch_u32(
        "rosetta.load_machfile_vm_map",
        lm_vmcreate_bl_va,
        fk.encode_b(lm_vmcreate_bl_va, ro_syms["cave_rosetta_vm_map_create_tramp"]) | 0x80000000,
        expected_insn=fk.read_u32(lm_vmcreate_bl_va),
        note="47-bit 4 KiB x86_64 vm_map + RO x86_64 commpage (0x7fffffe00000) + sysctl.proc_translated",
    )
    fk.patch_u32(
        "rosetta.pmap_destroy_commpage",
        pd_bl_va,
        fk.encode_b(pd_bl_va, ro_syms["cave_pmap_destroy_internal"]) | 0x80000000,
        expected_insn=fk.read_u32(pd_bl_va),
        note="Unmap x86_64 commpage (0x7fffffe00000) before PPL _pmap_destroy_internal",
    )
    fk.patch_u32(
        "rosetta.load_unixthread_x86",
        lu_cmp1_va,
        fk.encode_b(lu_cmp1_va, ro_syms["cave_load_unixthread_x86"]),
        expected_insn=0x7100053F,
        note="Accept x86_THREAD_STATE64 (flavor 4, count 42) SP loop in _load_unixthread",
    )
    fk.patch_u32(
        "rosetta.load_unixthread_x86_pc",
        lu_pc_cmp1_va,
        fk.encode_b(lu_pc_cmp1_va, ro_syms["cave_load_unixthread_x86_pc"]),
        expected_insn=0x710005DF,
        note="Accept x86_THREAD_STATE64 (flavor 4, count 42) PC loop in _load_unixthread",
    )
    fk.patch_u32(
        "rosetta.amfi_oahd_key_hash",
        amfi_pro_va,
        fk.encode_b(amfi_pro_va, ro_syms["cave_amfi_policy_syscall_tramp"]),
        expected_insn=0xD503237F,
        note="Handle AMFI _policy_syscall 0x5c (oahd key hash) & 0x5d (oahd-helper AOT sign) in rosetta_cave",
    )
    for idx_vf, vf_bl_va in enumerate(sleh_vf_bl_vas):
        fk.patch_u32(
            f"rosetta.sleh_4k_vm_fault_diag_{idx_vf}",
            vf_bl_va,
            fk.encode_b(vf_bl_va, ro_syms["cave_rosetta_vm_fault_diag_tramp"]) | 0x80000000,
            expected_insn=fk.read_u32(vf_bl_va),
            note="One-shot 8-fault 4 KiB MMU diagnostic in sleh_synchronous_data_abort (zero overhead for 16K)",
        )
    for idx_ls, ls_bl_va in enumerate(pm_load_seg_bl_vas):
        fk.patch_u32(
            f"rosetta.parse_machfile_load_segment_{idx_ls}",
            ls_bl_va,
            fk.encode_b(ls_bl_va, ro_syms["cave_load_segment_wrap"]) | 0x80000000,
            expected_insn=fk.read_u32(ls_bl_va),
            note="Track (map, vp) for software 4 KiB x86_64 segment loading on 16 KiB-only silicon",
        )
    fk.patch_u32(
        "rosetta.load_segment_4k_align",
        ls_align_cmp_va,
        fk.encode_b(ls_align_cmp_va, ro_syms["cave_load_segment_align_check"]),
        expected_insn=0x7100317F,
        note="Allow 4 KiB segment alignment in _load_segment for x86_64 vm_maps on 16 KiB-only silicon",
    )
    fk.patch_u32(
        "rosetta.map_segment_4k",
        map_seg_va,
        fk.encode_b(map_seg_va, ro_syms["cave_map_segment_tramp"]),
        expected_insn=0xD503237F,
        note="Copy-backed 4 KiB Mach-O segment mapping in _map_segment for x86_64 on 16 KiB-only silicon",
    )
    fk.patch_u32(
        "rosetta.vm_map_entry_cs_associate",
        cs_assoc_va,
        fk.encode_b(cs_assoc_va, ro_syms["cave_vm_map_entry_cs_associate_tramp"]),
        expected_insn=0xF8458C10,
        note="Bypass PPL cs_associate on x86_64 translated vm_maps so dyld/dylib __TEXT retains VM_PROT_EXECUTE",
    )
    fk.patch_u32(
        "rosetta.mach_vm_region",
        mvr_b_va,
        fk.encode_b(mvr_b_va, ro_syms["cave_rosetta_vm_map_region"]),
        expected_insn=fk.read_u32(mvr_b_va),
        note="Report VM_PROT_EXECUTE for shared-16K x86_64 __TEXT+__DATA pages in _mach_vm_region",
    )
    fk.patch_u32(
        "rosetta.xmach_vm_region",
        xmv_bl_va,
        fk.encode_b(xmv_bl_va, ro_syms["cave_rosetta_vm_map_region"]) | 0x80000000,
        expected_insn=fk.read_u32(xmv_bl_va),
        note="Report VM_PROT_EXECUTE for shared-16K x86_64 __TEXT+__DATA pages in __Xmach_vm_region",
    )
    fk.patch_u32(
        "rosetta.mach_vm_region_recurse",
        xmvr_bl_va,
        fk.encode_b(xmvr_bl_va, ro_syms["cave_rosetta_vm_map_region_recurse_64"]) | 0x80000000,
        expected_insn=fk.read_u32(xmvr_bl_va),
        note="Report VM_PROT_EXECUTE for shared-16K x86_64 __TEXT+__DATA pages in __Xmach_vm_region_recurse",
    )
    # Hook sysent[197] (_mmap), sysent[74] (_mprotect), sysent[73] (_munmap), sysent[75] (_madvise),
    # and sysent[361] (_bsdthread_terminate) for 4 KiB Rosetta mappings on 16 KiB-only silicon
    for sc_nr, sym_name in [
        (197, "cave_rosetta_mmap"),
        (74, "cave_rosetta_mprotect"),
        (73, "cave_rosetta_munmap"),
        (75, "cave_rosetta_madvise"),
        (361, "cave_rosetta_bsdthread_terminate"),
    ]:
        ent_va = sysent_va + sc_nr * 24
        raw_q = fk.read_u64(ent_va)
        if (raw_q >> 63) != 1:
            raise AssertionError(f"Expected authenticated chained fixup at sysent[{sc_nr}] ({ent_va:#x})")
        new_rel = ro_syms[sym_name] - fk.base_va
        new_q = (raw_q & ~0x3FFFFFFF) | new_rel
        fk.patch_bytes(
            f"rosetta.sysent_{sc_nr}",
            ent_va,
            struct.pack("<Q", new_q),
            expected=struct.pack("<Q", raw_q),
            note=f"Retarget sysent[{sc_nr}] -> {sym_name} (2-insn bypass for native/hw4k; 4 KiB support on 16 KiB silicon)",
        )
    # Hook _vm_map_protect, _mach_vm_behavior_set, and _mach_vm_deallocate_external / _vm_deallocate
    # so Mach VM guard-page protections, MADV_FREE/REUSABLE discards, RWX transitions, and MIG
    # deallocations never corrupt or revoke adjacent 4 KiB pages sharing a 16 KiB hardware page.
    vmp_va = syms["_vm_map_protect"]
    fk.patch_u32(
        "rosetta.vm_map_protect",
        vmp_va,
        fk.encode_b(vmp_va, ro_syms["cave_rosetta_vm_map_protect_tramp"]),
        expected_insn=0xD503237F,  # pacibsp
        note="Sub-16K guard/RO/RWX preservation in _vm_map_protect for Rosetta on 16 KiB silicon",
    )
    mvbs_va = syms["_mach_vm_behavior_set"]
    fk.patch_u32(
        "rosetta.mach_vm_behavior_set",
        mvbs_va,
        fk.encode_b(mvbs_va, ro_syms["cave_rosetta_mach_vm_behavior_set_tramp"]),
        expected_insn=0x52800088,  # mov w8, #4
        note="Shrink sub-16K destructive _mach_vm_behavior_set inward for Rosetta on 16 KiB silicon",
    )
    for d_name, d_sym in [
        ("rosetta.mach_vm_deallocate_ext", "_mach_vm_deallocate_external"),
        ("rosetta.vm_deallocate_ext", "_vm_deallocate"),
    ]:
        d_va = syms[d_sym]
        fk.patch_u32(
            d_name,
            d_va,
            fk.encode_b(d_va, ro_syms["cave_rosetta_mach_vm_deallocate_ext"]),
            expected_insn=fk.encode_b(d_va, syms["_mach_vm_deallocate_kernel"]),
            note=f"Shrink sub-16K {d_sym} inward for Rosetta on 16 KiB silicon",
        )
    for mme_name, mme_bl_va in mme_bl_sites:
        fk.patch_u32(
            mme_name,
            mme_bl_va,
            fk.encode_b(mme_bl_va, ro_syms["cave_rosetta_mach_make_memory_entry_64"], link=True),
            expected_insn=fk.encode_b(mme_bl_va, mme_internal_va, link=True),
            note="Clamp 16 KiB-inflated *size <= req_size in mach_make_memory_entry_64 for Rosetta",
        )
    fk.patch_u32(
        "rosetta.mach_vm_map_ext",
        mvm_bl_va,
        fk.encode_b(mvm_bl_va, ro_syms["cave_rosetta_mach_vm_map_ext"], link=True),
        expected_insn=fk.encode_b(mvm_bl_va, mvm_kernel_va, link=True),
        note="Preserve neighbor 4 KiB subpages on sub-16K anonymous VM_FLAGS_OVERWRITE in _Xmach_vm_map",
    )
    fk.patch_u32(
        "rosetta.mach_vm_remap",
        mvr13_bl_va,
        fk.encode_b(mvr13_bl_va, ro_syms["cave_rosetta_mach_vm_remap"], link=True),
        expected_insn=fk.encode_b(mvr13_bl_va, mvr13_fn_va, link=True),
        note="4 KiB-exact copy=TRUE mach_vm_remap in MIG #4813 (fixes Safari WebCore::SharedMemory::wrapMapWithZeroedEdges)",
    )
    fk.patch_u32(
        "rosetta.mach_vm_remap_new",
        mvr21_bl_va,
        fk.encode_b(mvr21_bl_va, ro_syms["cave_rosetta_mach_vm_remap_new"], link=True),
        expected_insn=fk.encode_b(mvr21_bl_va, mvr21_fn_va, link=True),
        note="4 KiB-exact copy=TRUE mach_vm_remap_new in MIG #4821 for Rosetta on 16 KiB silicon",
    )

    # Restore macOS XNU_TARGET_OS_OSX MACH64_SEND_ANY (0x8_0000_0000) in ipc_preflight_msg_option64
    # inside _mach_msg2_trap (`mov x8, #0x1600000000` -> `#0x1e00000000`), fixing EXC_GUARD
    # INVALID_OPTIONS on dyld4::RemoteNotificationResponder::sendMessage (vmmap/lldb/sample/GB5).
    send_any_hits: list[int] = []
    for off in range(0, k_texec_ipc.filesize - 16, 4):
        w0, w1, w2, w3 = struct.unpack_from("<4I", fk.buf, ipc_fo + off)
        if w0 == 0xD2C002C8 and w1 == 0x8A080368 and w2 == 0xD1000509 and w3 == 0xCA090108:
            send_any_hits.append(k_texec_ipc.vmaddr + off)
    if len(send_any_hits) != 1:
        raise LookupError(f"Expected 1 _mach_msg2_trap MACH64_SEND_ANY CFI mask site, got {len(send_any_hits)}")
    fk.patch_u32(
        "ipc.mach_msg2_allow_send_any",
        send_any_hits[0],
        0xD2C003C8,  # mov x8, #0x1e00000000 (include MACH64_SEND_ANY = 0x8_0000_0000)
        expected_insn=0xD2C002C8,
        note="Allow macOS MACH64_SEND_ANY in _mach_msg2_trap ipc_preflight_msg_option64 (XNU_TARGET_OS_OSX parity)",
    )
    # Rosetta 2 1/1 ns -> native 24 MHz mach_absolute_time conversion for timer traps & kevent
    for t_name, t_sym, cave_sym in [
        ("rosetta.mach_wait_until_trap", "_mach_wait_until_trap", "cave_rosetta_mach_wait_until_trap"),
        ("rosetta.mk_timer_arm_internal", "_mk_timer_arm_trap_internal", "cave_rosetta_mk_timer_arm_internal"),
        ("rosetta.filt_timervalidate", "_filt_timervalidate", "cave_rosetta_filt_timervalidate"),
        ("rosetta.gettimeofday", "_gettimeofday", "cave_rosetta_gettimeofday"),
    ]:
        t_va = syms[t_sym]
        fk.patch_u32(
            t_name,
            t_va,
            fk.encode_b(t_va, ro_syms[cave_sym]),
            expected_insn=0xD503237F,  # pacibsp
            note=f"Convert Rosetta 1/1 ns deadlines to 24 MHz absolutetime in {t_sym}",
        )
    sro_early_va = syms["_sysctl_register_oid_early"]
    fk.patch_u32(
        "rosetta.sysctl_hw_mutable_anchors",
        sro_early_va,
        fk.encode_b(sro_early_va, ro_syms["cave_sysctl_register_oid_early_tramp"]),
        expected_insn=0xB9401408,  # ldr w8, [x0, #0x14]
        note="Install __anchor__(_hw) & __anchor__(_hw_optional) mutable sysctl lists at STARTUP_RANK_LAST",
    )

    # Retarget hw.machine (CTL_HW=6, HW_MACHINE=1) handler to return "arm64" natively
    # and "x86_64" under Rosetta 2 (matching macOS; iPadOS XNU returns "iPad8,9").
    hw_ch_va = syms["_sysctl__hw_children"]
    k_dc = fk.entries["com.apple.kernel"].segments["__DATA_CONST"]
    hw_machine_oid_va = None
    for off in range(0, k_dc.filesize - 0x58, 8):
        cand_va = k_dc.vmaddr + off
        raw_p = fk.read_u64(cand_va)
        if raw_p == 0:
            continue
        p_va = (fk.base_va + (raw_p & 0x3FFFFFFF)) if ((raw_p >> 63) & 1) else raw_p
        if p_va != hw_ch_va:
            continue
        oid_num = struct.unpack_from("<i", fk.buf, fk.va_to_off(cand_va + 0x10))[0]
        if oid_num != 1:
            continue
        raw_nm = fk.read_u64(cand_va + 0x28)
        nm_va = (fk.base_va + (raw_nm & 0x3FFFFFFF)) if ((raw_nm >> 63) & 1) else (fk.base_va + (raw_nm & 0x3FFFFFFF))
        try:
            nm_off = fk.va_to_off(nm_va)
            if fk.buf[nm_off:nm_off + 8] == b"machine\x00":
                hw_machine_oid_va = cand_va
                break
        except KeyError:
            continue
    if hw_machine_oid_va is None:
        raise LookupError("Could not locate static hw.machine sysctl_oid under _sysctl__hw_children")
    hw_mach_hdl_slot = hw_machine_oid_va + 0x30
    orig_hdl_q = fk.read_u64(hw_mach_hdl_slot)
    if (orig_hdl_q >> 63) != 1:
        raise AssertionError(f"Expected authenticated chained fixup at hw.machine oid_handler ({hw_mach_hdl_slot:#x})")
    new_hdl_rel = ro_syms["cave_sysctl_hw_machine"] - fk.base_va
    if not (0 <= new_hdl_rel < (1 << 30)):
        raise ValueError(f"cave_sysctl_hw_machine offset {new_hdl_rel:#x} exceeds 30-bit fixup range")
    new_hdl_q = (orig_hdl_q & ~0x3FFFFFFF) | new_hdl_rel
    fk.patch_bytes(
        "rosetta.sysctl_hw_machine",
        hw_mach_hdl_slot,
        struct.pack("<Q", new_hdl_q),
        expected=struct.pack("<Q", orig_hdl_q),
        note=f"Retarget hw.machine (uname -m) -> cave_sysctl_hw_machine ({ro_syms['cave_sysctl_hw_machine']:#x}: arm64 / x86_64)",
    )

    # Retarget hw.pagesize & hw.pagesize_compat (HW_PAGESIZE=7, used by getpagesize() and
    # sysconf(_SC_PAGESIZE)) to return 4096 for Rosetta 2 (P_LTRANSLATED) processes and 16384
    # natively — matching real Apple Silicon macOS (fixes Chromium PartitionAlloc PA_CHECK).
    for ps_name, ps_patch_id, ps_sym in (
        (b"pagesize\x00", "rosetta.sysctl_hw_pagesize", "cave_sysctl_hw_pagesize"),
        (b"pagesize_compat\x00", "rosetta.sysctl_hw_pagesize_compat", "cave_sysctl_hw_pagesize_compat"),
    ):
        ps_oid_va = None
        for off in range(0, k_dc.filesize - 0x58, 8):
            cand_va = k_dc.vmaddr + off
            raw_p = fk.read_u64(cand_va)
            if raw_p == 0:
                continue
            p_va = (fk.base_va + (raw_p & 0x3FFFFFFF)) if ((raw_p >> 63) & 1) else raw_p
            if p_va != hw_ch_va:
                continue
            raw_nm = fk.read_u64(cand_va + 0x28)
            nm_va = fk.base_va + (raw_nm & 0x3FFFFFFF)
            try:
                nm_off = fk.va_to_off(nm_va)
                if fk.buf[nm_off:nm_off + len(ps_name)] == ps_name:
                    ps_oid_va = cand_va
                    break
            except KeyError:
                continue
        if ps_oid_va is None:
            raise LookupError(f"Could not locate static hw.{ps_name[:-1].decode()} sysctl_oid")
        ps_hdl_slot = ps_oid_va + 0x30
        ps_orig_q = fk.read_u64(ps_hdl_slot)
        if (ps_orig_q >> 63) != 1:
            raise AssertionError(f"Expected authenticated fixup at {ps_patch_id} ({ps_hdl_slot:#x})")
        ps_rel = ro_syms[ps_sym] - fk.base_va
        if not (0 <= ps_rel < (1 << 30)):
            raise ValueError(f"{ps_sym} offset {ps_rel:#x} exceeds 30-bit fixup range")
        ps_new_q = (ps_orig_q & ~0x3FFFFFFF) | ps_rel
        fk.patch_bytes(
            ps_patch_id,
            ps_hdl_slot,
            struct.pack("<Q", ps_new_q),
            expected=struct.pack("<Q", ps_orig_q),
            note=f"Retarget hw.{ps_name[:-1].decode()} -> {ps_sym} ({ro_syms[ps_sym]:#x}: 4096 Rosetta / 16384 arm64)",
        )
    w_pm_beq = fk.read_u32(pm_cputype_beq_va)
    disp_beq = (w_pm_beq >> 5) & 0x7FFFF
    if disp_beq & (1 << 18):
        disp_beq -= 1 << 19
    fk.patch_u32(
        "rosetta.parse_machfile_cputype",
        pm_cputype_beq_va,
        fk.encode_b(pm_cputype_beq_va, pm_cputype_beq_va + (disp_beq << 2)),
        expected_insn=w_pm_beq,
        note="Delegate _parse_machfile cputype validation to _ml_grade_binary (accepts x86_64 + arm64)",
    )
    fk.patch_u32(
        "rosetta.parse_machfile_static_arm64",
        pm_static_bne_va,
        NOP,
        expected_insn=fk.read_u32(pm_static_bne_va),
        note="Allow static PIE arm64 MH_EXECUTE without MH_DYLDLINK (/usr/libexec/rosetta/runtime)",
    )
    w_pm_bne = fk.read_u32(pm_dylink_bne_va)
    fk.patch_u32(
        "rosetta.parse_machfile_dylinker_depth",
        pm_dylink_bne_va,
        (w_pm_bne & ~0xF) | 0x3,  # b.ne -> b.lo (allow depth == 1 and depth == 2 for Rosetta runtime)
        expected_insn=w_pm_bne,
        note="Allow MH_DYLINKER at depth 1 (/usr/lib/dyld) and depth 2 (/usr/libexec/rosetta/runtime)",
    )
    fk.patch_u32(
        "rosetta.load_dylinker_keep_arch",
        ld_bfxil_va,
        NOP,
        expected_insn=0x33005D1A,
        note="Keep requested arch (x86_64 vs arm64) in _load_dylinker instead of forcing host arm64",
    )
    fk.patch_u32(
        "rosetta.load_dylinker_path",
        ld_strcmp_bl_va,
        fk.encode_b(ld_strcmp_bl_va, ro_syms["cave_load_dylinker_strcmp"]) | 0x80000000,
        expected_insn=fk.read_u32(ld_strcmp_bl_va),
        note="Allow /usr/libexec/rosetta/runtime in _load_dylinker",
    )
    fk.patch_u32(
        "rosetta.parse_machfile_load",
        pm_ld_bl_va,
        fk.encode_b(pm_ld_bl_va, ro_syms["cave_load_dylinker_or_rosetta"]) | 0x80000000,
        expected_insn=fk.read_u32(pm_ld_bl_va),
        note="Load /usr/libexec/rosetta/runtime after x86_64 dyld in _parse_machfile",
    )
    fk.patch_u32(
        "rosetta.exec_post_dyld",
        em_prefault_bl_va,
        fk.encode_b(em_prefault_bl_va, ro_syms["cave_exec_post_dyld_tramp"]) | 0x80000000,
        expected_insn=fk.read_u32(em_prefault_bl_va),
        note="Set P_LTRANSLATED, open main/dyld fds, and push Rosetta stack words in _exec_mach_imgact",
    )

    # 4. Mach trap #-108 (_thread_set_x86_64_compat_trap): KERN_SUCCESS (0) no-op on ARMv8.3-A
    mtt_108 = syms["_mach_trap_table"] + 108 * 24
    orig_hdr = fk.read_u64(mtt_108)
    orig_fn = fk.read_u64(mtt_108 + 8)
    new_fn = (orig_fn & ~0x3FFFFFFF) | ((ro_syms["cave_thread_set_x86_64_compat_trap"] - fk.base_va) & 0x3FFFFFFF)
    fk.patch_bytes(
        "rosetta.mach_trap_108_hdr",
        mtt_108,
        struct.pack("<Q", 0x0000000000010101),  # arg_count=1, u32_words=1, munge_flag=1
        expected=struct.pack("<Q", orig_hdr),
        note="Configure Mach trap #-108 (thread_set_x86_64_compat_trap) arg metadata",
    )
    fk.patch_bytes(
        "rosetta.mach_trap_108_fn",
        mtt_108 + 8,
        struct.pack("<Q", new_fn),
        expected=struct.pack("<Q", orig_fn),
        note=f"Wire Mach trap #-108 -> cave_thread_set_x86_64_compat_trap ({ro_syms['cave_thread_set_x86_64_compat_trap']:#x})",
    )

    # 4b. Mach trap #-10 (__kernelrpc_mach_vm_allocate_trap) & #-12 (__kernelrpc_mach_vm_deallocate_trap):
    #     handle 4 KiB-aligned VM_FLAGS_FIXED allocations and edge-preserving 4 KiB deallocations
    #     for translated tasks on 16 KiB-only silicon.
    mtt_10 = syms["_mach_trap_table"] + 10 * 24
    orig_fn_10 = fk.read_u64(mtt_10 + 8)
    new_fn_10 = (orig_fn_10 & ~0x3FFFFFFF) | ((ro_syms["cave_rosetta_mach_vm_allocate_trap"] - fk.base_va) & 0x3FFFFFFF)
    fk.patch_bytes(
        "rosetta.mach_trap_10_fn",
        mtt_10 + 8,
        struct.pack("<Q", new_fn_10),
        expected=struct.pack("<Q", orig_fn_10),
        note=f"Wire Mach trap #-10 -> cave_rosetta_mach_vm_allocate_trap ({ro_syms['cave_rosetta_mach_vm_allocate_trap']:#x})",
    )
    mtt_12 = syms["_mach_trap_table"] + 12 * 24
    orig_fn_12 = fk.read_u64(mtt_12 + 8)
    new_fn_12 = (orig_fn_12 & ~0x3FFFFFFF) | ((ro_syms["cave_rosetta_mach_vm_deallocate_trap"] - fk.base_va) & 0x3FFFFFFF)
    fk.patch_bytes(
        "rosetta.mach_trap_12_fn",
        mtt_12 + 8,
        struct.pack("<Q", new_fn_12),
        expected=struct.pack("<Q", orig_fn_12),
        note=f"Wire Mach trap #-12 -> cave_rosetta_mach_vm_deallocate_trap ({ro_syms['cave_rosetta_mach_vm_deallocate_trap']:#x})",
    )

    # 4c. Preserve EL0 x18 across syscalls/interrupts/exceptions (matching macOS CONFIG_ROSETTA):
    #     iPadOS exception_return_unint already saves x18 via `stp x18, x19, [x0, #0x98]`,
    #     but restores only `ldr x19, [x0, #0xa0]`. Patch to `ldp x18, x19, [x0, #0x98]` (0xa949cc12).
    k_texec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    x18_hits: list[int] = []
    tex_fo = fk.va_to_off(k_texec.vmaddr)
    for off in range(0, min(k_texec.filesize, 0x20000) - 12, 4):
        w0, w1, w2 = struct.unpack_from("<III", fk.buf, tex_fo + off)
        if w0 == 0xA947BC0E and w1 == 0xF9405013 and w2 == 0xA94AD414:
            x18_hits.append(k_texec.vmaddr + off + 4)
    if len(x18_hits) != 1:
        raise LookupError(f"Expected 1 EL0 exception_return x19 restore site, got {len(x18_hits)}")
    fk.patch_u32(
        "rosetta.preserve_el0_x18",
        x18_hits[0],
        0xA949CC12,  # ldp x18, x19, [x0, #0x98]
        expected_insn=0xF9405013,  # ldr x19, [x0, #0xa0]
        note="Preserve EL0 x18 (Rosetta thread context register) across syscalls/exceptions (matching macOS)",
    )

    # 4d. Handle F_ADDFILESUPPL (104 = 0x68) in _sys_fcntl_nocancel (#406):
    #     iPadOS compiles out CONFIG_SUPPLEMENTAL_SIGNATURES so cmd 0x68 falls through to
    #     VNOP_IOCTL -> APFS ENOTTY (25), aborting Rosetta runtime on every AOT binary.
    #     On 16 KiB-only silicon, AOT images pack 4 KiB-aligned __TEXT + __RUNTIME inside
    #     the same 16 KiB hardware page; returning ESRCH (3) triggers Rosetta runtime's
    #     built-in clean JIT fallback (`cmp x0, #3` after fcntl 0x68) with proper fp/fdlock
    #     cleanup (`mov w0, #3 ; b out`).
    fcntl_va = fk.base_va + (fk.read_u64(sysent_va + 406 * 24) & 0x3FFFFFFF)
    fcntl_tbl_va = None
    fcntl_adr_va = None
    for off in range(0x100, 0x600, 4):
        va = fcntl_va + off
        w0, w1, w2, w3, w4, w5 = (
            fk.read_u32(va), fk.read_u32(va + 4), fk.read_u32(va + 8),
            fk.read_u32(va + 12), fk.read_u32(va + 16), fk.read_u32(va + 20),
        )
        # adrp x17, ... ; add x17, x17, #imm ; ldrsw x16, [x17, x16, lsl #2] ; adr x17, . ; add x16, x17, x16 ; br x16
        if (
            (w0 & 0x9F00001F) == 0x90000011
            and (w1 & 0xFFC003FF) == 0x91000231
            and w2 == 0xB8B07A30
            and w3 == 0x10000011
            and w4 == 0x8B100230
            and w5 == 0xD61F0200
        ):
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            fcntl_tbl_va = ((va & ~0xFFF) + (imm << 12)) + ((w1 >> 10) & 0xFFF)
            fcntl_adr_va = va + 12
            break
    if fcntl_tbl_va is None or fcntl_adr_va is None:
        raise LookupError(f"Could not locate _sys_fcntl_nocancel jump table from {fcntl_va:#x}")
    tbl_fo = fk.va_to_off(fcntl_tbl_va)
    rel_61 = struct.unpack_from("<i", fk.buf, tbl_fo + 0x61 * 4)[0]
    rel_67 = struct.unpack_from("<i", fk.buf, tbl_fo + 0x67 * 4)[0]
    rel_68 = struct.unpack_from("<i", fk.buf, tbl_fo + 0x68 * 4)[0]
    rel_48 = struct.unpack_from("<i", fk.buf, tbl_fo + 0x48 * 4)[0]
    if rel_61 != rel_67 or rel_68 == rel_67:
        raise AssertionError(
            f"Unexpected _sys_fcntl_nocancel table layout: [0x61]={rel_61:#x}, [0x67]={rel_67:#x}, [0x68]={rel_68:#x}"
        )
    fcntl_out_va = fcntl_adr_va + rel_48
    fcntl_esrch_va = None
    for off in range(0x200, 0x5400, 4):
        va = fcntl_va + off
        if fk.read_u32(va) == 0x52800060:  # mov w0, #3 (ESRCH)
            wb = fk.read_u32(va + 4)
            if (wb & 0xFC000000) == 0x14000000:
                imm26 = wb & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                if (va + 4) + (imm26 << 2) == fcntl_out_va:
                    fcntl_esrch_va = va
                    break
    if fcntl_esrch_va is None:
        raise LookupError(f"Could not locate `mov w0, #3 ; b {fcntl_out_va:#x}` in _sys_fcntl_nocancel")
    new_rel_68 = fcntl_esrch_va - fcntl_adr_va
    fk.patch_bytes(
        "rosetta.fcntl_addfilesuppl",
        fcntl_tbl_va + 0x68 * 4,
        struct.pack("<i", new_rel_68),
        expected=struct.pack("<i", rel_68),
        note=f"Handle F_ADDFILESUPPL (0x68) in _sys_fcntl_nocancel -> ESRCH ({fcntl_esrch_va:#x}, clean JIT fallback)",
    )

    # 4e. Match macOS exception_is_identity_protected() SIP-disabled / CONFIG_ROSETTA policy
    #     in _set_exception_ports_validation: on macOS, `#if CONFIG_CSR && SIP_is_enabled()` and
    #     `#if CONFIG_ROSETTA && !task_is_translated()` bypass EXC_GUARD SET_EXCEPTION_BEHAVIOR.
    #     Fixes Rosetta runtime, Chromium Crashpad, Electron, and third-party crash reporters.
    exc_hits: list[tuple[int, int]] = []
    for off in range(0, k_texec.filesize - 28, 4):
        w0, w1, w2, w3, w4, w5, w6 = struct.unpack_from("<7I", fk.buf, tex_fo + off)
        if (
            (w0 & 0xFFFFFC1F) == 0x7100141F       # cmp wN, #5
            and (w1 & 0xFF00001F) == 0x54000008   # b.hi
            and w2 == 0x52800028                  # mov w8, #1
            and (w3 & 0xFFE0FFFF) == 0x1AC02108   # lsl w8, w8, wN
            and w4 == 0x52800689                  # mov w9, #0x34
            and w5 == 0x6A09011F                  # tst w8, w9
            and (w6 & 0xFF00001F) == 0x54000001   # b.ne <allow>
        ):
            bne_va = k_texec.vmaddr + off + 24
            imm19 = (w6 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            exc_hits.append((bne_va, bne_va + (imm19 << 2)))
    if len(exc_hits) != 1:
        raise LookupError(f"Expected 1 exception_is_identity_protected site, got {len(exc_hits)}")
    exc_bne_va, exc_allow_va = exc_hits[0]
    fk.patch_u32(
        "bsd.exception_behavior_sip_disabled",
        exc_bne_va,
        fk.encode_b(exc_bne_va, exc_allow_va),
        expected_insn=fk.read_u32(exc_bne_va),
        note=f"Bypass iOS identity-protected exception guard (matches macOS SIP-disabled / Rosetta) -> {exc_allow_va:#x}",
    )
    fk.patch_u32(
        "rosetta.ipc_validate_kmsg_policy",
        ipc_val_lsr_va,
        fk.encode_b(ipc_val_lsr_va, ro_syms["cave_ipc_validate_kmsg_policy"]),
        expected_insn=0xD368FE97,  # lsr x23, x20, #0x28
        note="Match macOS IPC_POLICY_TRANSLATED (0x40) in _ipc_validate_kmsg_header_from_user (prevents KOBJECT_REPLY_PORT_SEMANTICS EXC_GUARD in Rosetta)",
    )
    fk.patch_u32(
        "ipc.validate_kmsg_allow_send_any",
        ipc_val_tbz_va,
        fk.encode_b(ipc_val_tbz_va, ro_syms["cave_ipc_validate_kmsg_send_any"]),
        expected_insn=fk.read_u32(ipc_val_tbz_va),
        note="Skip dest CFI in _ipc_validate_kmsg_header_from_user when MACH64_SEND_ANY (bit 35) is set (macOS parity; fixes EXC_GUARD INVALID_OPTIONS in Xcode debugged apps)",
    )

    # 4f. Allow F_ADDFILESIGS_RETURN on Apple Rosetta aot_shared_cache.0..6 which carries
    #     CS_EXECSEG_MAIN_BINARY (0x1) in its CodeDirectory execSegFlags (rejected with
    #     EBADEXEC=85 on iPadOS outside execve). Dynamically anchor inside _ubc_cs_blob_add:
    #       ldr x8, [x0, #0x50]; rev x8, x8; orr x21, x8, x21; tbnz w21, #0, EBADEXEC
    cs_add_va = syms.get("_ubc_cs_blob_add")
    if cs_add_va is not None:
        cs_main_hits: list[int] = []
        cs_fo = fk.va_to_off(cs_add_va)
        for off in range(0, 0x1000, 4):
            w0, w1, w2, w3 = struct.unpack_from("<4I", fk.buf, cs_fo + off)
            if (
                w0 == 0xF9402808                    # ldr x8, [x0, #0x50]
                and w1 == 0xDAC00D08                # rev x8, x8
                and w2 == 0xAA150115                # orr x21, x8, x21
                and (w3 & 0xFFF8001F) == 0x37000015  # tbnz w21, #0, EBADEXEC
            ):
                cs_main_hits.append(cs_add_va + off + 12)
        if len(cs_main_hits) != 1:
            raise LookupError(f"Expected 1 CS_EXECSEG_MAIN_BINARY check in _ubc_cs_blob_add, got {len(cs_main_hits)}")
        fk.patch_u32(
            "rosetta.cs_blob_add_allow_main_binary",
            cs_main_hits[0],
            NOP,
            expected_insn=fk.read_u32(cs_main_hits[0]),
            note="Allow F_ADDFILESIGS_RETURN on Rosetta aot_shared_cache with CS_EXECSEG_MAIN_BINARY",
        )

    # 4g. Track minimum mapping offset in sr->sr_first_mapping (+0x38) inside
    #     _vm_shared_region_map_file (matching macOS CONFIG_ROSETTA): dyld passes
    #     aot_shared_cache.0 (higher VA) before dyld_shared_cache_x86_64 (lower VA),
    #     and shared_region_check_np must return dyld_shared_cache_x86_64 (not AotCache).
    #     Replace:
    #       ldr x8, [xR, #0x38]; cmn x8, #1; b.ne +12; ldur x8, [x29, #-off]; str x8, [xR, #0x38]
    #     with:
    #       ldr x8, [xR, #0x38]; ldur x9, [x29, #-off]; cmp x9, x8; b.hs +8; str x9, [xR, #0x38]
    sr_mf_va = syms.get("_vm_shared_region_map_file")
    if sr_mf_va is not None:
        sr_fm_hits: list[tuple[int, int, int]] = []
        sr_fo = fk.va_to_off(sr_mf_va)
        for off in range(0, 0x2000, 4):
            w0, w1, w2, w3, w4 = struct.unpack_from("<5I", fk.buf, sr_fo + off)
            if (
                (w0 & 0xFFFFFC1F) == 0xF9401C08     # ldr x8, [xR, #0x38]
                and w1 == 0xB100051F                # cmn x8, #1
                and w2 == 0x54000061                # b.ne +0xc
                and (w3 & 0xFFE00FFF) == 0xF84003A8 # ldur x8, [x29, #simm9]
                and (w4 & 0xFFFFFC1F) == 0xF9001C08 # str x8, [xR, #0x38]
                and ((w0 >> 5) & 0x1F) == ((w4 >> 5) & 0x1F)
            ):
                sr_fm_hits.append((sr_mf_va + off + 4, w3, w4))
        if len(sr_fm_hits) != 1:
            raise LookupError(f"Expected 1 sr_first_mapping assignment in _vm_shared_region_map_file, got {len(sr_fm_hits)}")
        fm_va, orig_ldur, orig_str = sr_fm_hits[0]
        new_insns = [
            (orig_ldur & ~0x1F) | 9,   # ldur x9, [x29, #simm9]
            0xEB08013F,                # cmp x9, x8
            0x54000042,                # b.hs +0x8
            (orig_str & ~0x1F) | 9,    # str x9, [xR, #0x38]
        ]
        for idx_fm, insn in enumerate(new_insns):
            fk.patch_u32(
                f"rosetta.sr_first_mapping_min_{idx_fm}",
                fm_va + idx_fm * 4,
                insn,
                expected_insn=fk.read_u32(fm_va + idx_fm * 4),
                note="Track minimum mapping offset in sr_first_mapping so shared_region_check_np returns dyld_shared_cache_x86_64",
            )

    # 4h. Enable real per-app Rosetta 2 .aot code-signature supplements (F_ADDFILESUPPL = 0x68):
    #     - Route _sys_fcntl_nocancel jump-table slot 0x68 (F_ADDFILESUPPL, compiled out on iPadOS
    #       XNU to ESRCH) to F_ADDFILESIGS (slot 0x61; first 24 bytes of struct fsupplement match
    #       struct fsignatures identically).
    #     - Allow AMFI & PPL[0x52] to treat oahd's 89-byte OAH supplemental slot[1] blob (non-CMS
    #       CS_ADHOC CodeDirectory v=0x20600) cleanly as ad-hoc instead of rejecting with EPERM.
    #     - Fix iPadOS PPL[0x52] execSegBase alignment check bug (`tst x10, (1 << pageSize)` instead
    #       of `(1 << pageSize) - 1`, which spuriously returns error 0xd -> EPERM whenever
    #       execSegBase == 1 << pageSize, as in every Rosetta .aot binary).
    fcntl_nc_va = syms.get("_sys_fcntl_nocancel")
    if fcntl_nc_va is not None:
        fc_fo = fk.va_to_off(fcntl_nc_va)
        jt_va: int | None = None
        for off in range(0, 0x800, 4):
            w0, w1, w2, w3, w4, w5 = struct.unpack_from("<6I", fk.buf, fc_fo + off)
            if (
                (w0 & 0x9F00001F) == 0x90000011     # adrp x17, ...
                and (w1 & 0xFFC003FF) == 0x91000231 # add x17, x17, #imm12
                and w2 == 0xB8B07A30                # ldrsw x16, [x17, x16, lsl #2]
                and (w3 & 0x9F00001F) == 0x10000011 # adr x17, .
                and w4 == 0x8B100230                # add x16, x17, x16
                and w5 == 0xD61F0200                # br x16
            ):
                pc = fcntl_nc_va + off
                immlo = (w0 >> 29) & 3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (pc & ~0xFFF) + (imm << 12)
                jt_va = page + ((w1 >> 10) & 0xFFF)
                break
        if jt_va is None:
            raise LookupError("Could not locate _sys_fcntl_nocancel jump table")
        slot_61 = fk.read_u32(jt_va + 0x61 * 4)
        slot_67 = fk.read_u32(jt_va + 0x67 * 4)
        slot_68 = fk.read_u32(jt_va + 0x68 * 4)
        if slot_61 != slot_67:
            raise LookupError(f"_sys_fcntl_nocancel tbl[0x61]={slot_61:#x} != tbl[0x67]={slot_67:#x}")
        fk.patch_u32(
            "rosetta.fcntl_addfilesuppl",
            jt_va + 0x68 * 4,
            slot_61,
            expected_insn=slot_68,
            note="Route F_ADDFILESUPPL (0x68) to F_ADDFILESIGS handler for per-app Rosetta .aot supplements",
        )

    # AMFI: accept oahd .aot supplemental blobs (slot[1] 0x10000 non-CMS OAH signature + v20600 linkage)
    amfi_text_e = fk.entries.get("com.apple.driver.AppleMobileFileIntegrity")
    if amfi_text_e is not None:
        amfi_seg = amfi_text_e.segments["__TEXT_EXEC"]
        amfi_fo = fk.va_to_off(amfi_seg.vmaddr)
        amfi_nocms_hits: list[tuple[int, int, int]] = []
        for off in range(0, amfi_seg.filesize - 40, 4):
            w0, w1, w2, w3, w4, w5, w6, w7, w8, w9 = struct.unpack_from("<10I", fk.buf, amfi_fo + off)
            if (
                w0 == 0x52A00022                    # mov w2, #0x10000
                and w1 == 0x52816023                # mov w3, #0xb01
                and w2 == 0x72BF5BC3                # movk w3, #0xfade, lsl #16
                and (w3 & 0xFC000000) == 0x94000000 # bl cs_find_blob
                and (w4 & 0xFF00001F) == 0xB4000000 # cbz x0, no_cms
                and (w6 & 0xFFFFFC00) == 0xB9400400 # ldr w8, [x0, #4]
                and (w7 & 0xFFFFFC00) == 0x5AC00800 # rev w9, w8
                and (w8 & 0xFFFFFC1F) == 0x71001C1F # cmp w9, #7
                and (w9 & 0xFF00001F) == 0x54000008 # b.hi empty_cms_check
            ):
                bhi_va = amfi_seg.vmaddr + off + 36
                bhi_imm = (w9 >> 5) & 0x7FFFF
                if bhi_imm & (1 << 18):
                    bhi_imm -= 1 << 19
                bhi_tgt = bhi_va + (bhi_imm << 2)
                # Empty 8-byte CMS check (`mov w9, #0x8000000; cmp w8, w9; b.ne cms_verify`)
                # is followed immediately (+12 B) by the ad-hoc continuation (`str xzr, [sp, ...]`).
                if fk.read_u32(bhi_tgt) == 0x52A10009:
                    amfi_nocms_hits.append((amfi_seg.vmaddr + off + 16, bhi_tgt + 12, off))
        if len(amfi_nocms_hits) != 1:
            raise LookupError(f"Expected 1 AMFI CMS lookup site for .aot, got {len(amfi_nocms_hits)}")
        cbz_va, adhoc_va, cms_off = amfi_nocms_hits[0]
        cbz_delta = (adhoc_va - cbz_va) >> 2
        fk.patch_u32(
            "rosetta.amfi_aot_nocms",
            cbz_va,
            0xB4000000 | ((cbz_delta & 0x7FFFF) << 5),
            expected_insn=fk.read_u32(cbz_va),
            note="Route AMFI missing-CMS path to ad-hoc check for .aot supplements",
        )
        # Nearby CMS verify error branch: `ubfx w8, w0, #8, #8; cbz w8, ...; cmp w8, #0x3f; b.ne err`
        cms_fail_hits: list[int] = []
        for off in range(cms_off, min(cms_off + 0x400, amfi_seg.filesize - 16), 4):
            w0, w1, w2, w3 = struct.unpack_from("<4I", fk.buf, amfi_fo + off)
            if (
                w0 == 0x53083C08                    # ubfx w8, w0, #8, #8
                and (w1 & 0xFF00001F) == 0x34000008 # cbz w8, ...
                and w2 == 0x7100FD1F                # cmp w8, #0x3f
                and (w3 & 0xFF00001F) == 0x54000001 # b.ne err
            ):
                cms_fail_hits.append(amfi_seg.vmaddr + off + 12)
        if len(cms_fail_hits) != 1:
            raise LookupError(f"Expected 1 AMFI CMS-fail branch for .aot, got {len(cms_fail_hits)}")
        bne_va = cms_fail_hits[0]
        bne_delta = (adhoc_va - bne_va) >> 2
        fk.patch_u32(
            "rosetta.amfi_aot_cms_fail",
            bne_va,
            0x54000001 | ((bne_delta & 0x7FFFF) << 5),
            expected_insn=fk.read_u32(bne_va),
            note="Fall back to ad-hoc check when AMFI encounters non-CMS OAH slot[1] blob in .aot",
        )
        # AMFI CodeDirectory v=0x20600 linkageApplicationType check (`ldrb w8, [x0, #0x61]; cmp w8, #2; cset wR, eq`)
        link_hits: list[tuple[int, int]] = []
        for off in range(cms_off, min(cms_off + 0x800, amfi_seg.filesize - 12), 4):
            w0, w1, w2 = struct.unpack_from("<3I", fk.buf, amfi_fo + off)
            if (
                w0 == 0x39418408                    # ldrb w8, [x0, #0x61]
                and w1 == 0x7100091F                # cmp w8, #2
                and (w2 & 0xFFFFFFE0) == 0x1A9F17E0 # cset wR, eq
            ):
                link_hits.append((amfi_seg.vmaddr + off + 8, w2 & 0x1F))
        if len(link_hits) != 1:
            raise LookupError(f"Expected 1 AMFI v20600 linkage check for .aot, got {len(link_hits)}")
        lk_va, lk_rd = link_hits[0]
        fk.patch_u32(
            "rosetta.amfi_aot_linkage",
            lk_va,
            0x52800000 | lk_rd,  # mov wR, #0
            expected_insn=fk.read_u32(lk_va),
            note="Allow AMFI ad-hoc validation on Rosetta .aot CodeDirectory v=0x20600 linkage",
        )

    # PPL[0x52] (__PPLTEXT): accept non-CMS OAH slot[1] blob + fix execSegBase alignment check bug
    ppl_seg = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]
    ppl_fo = fk.va_to_off(ppl_seg.vmaddr)
    ppl_cms_hits: list[tuple[int, int]] = []
    ppl_exec_hits: list[tuple[int, int]] = []
    for off in range(0, ppl_seg.filesize - 24, 4):
        w0, w1, w2, w3, w4 = struct.unpack_from("<5I", fk.buf, ppl_fo + off)
        if (
            (w0 & 0xFF00001F) == 0x34000000         # cbz w0, cms_ok
            and w1 == 0x528000B4                    # mov w20, #5
            and w2 == 0xA917FE7F                    # stp xzr, xzr, [x19, #0x178]
            and w3 == 0xA916FE7F                    # stp xzr, xzr, [x19, #0x168]
            and (w4 & 0xFC000000) == 0x94000000     # bl unlock
        ):
            # Locate the preceding `mov w8, #1; strb w8, [x19, #0x121]` ad-hoc entry in the same fn
            tgt_va = None
            for back in range(off - 4, max(0, off - 0x200), -4):
                bw0, bw1 = struct.unpack_from("<2I", fk.buf, ppl_fo + back)
                if bw0 == 0x52800028 and bw1 == 0x39048668:  # mov w8, #1 ; strb w8, [x19, #0x121]
                    tgt_va = ppl_seg.vmaddr + back
                    break
            if tgt_va is not None:
                ppl_cms_hits.append((ppl_seg.vmaddr + off + 16, tgt_va))
        if (
            w0 == 0x52800028                        # mov w8, #1
            and w1 == 0x9AC92108                    # lsl x8, x8, x9
            and w2 == 0xEA08015F                    # tst x10, x8
            and (w3 & 0xFF00001F) == 0x54000000     # b.eq ok
            and w4 == 0x528001A0                    # mov w0, #0xd
        ):
            beq_imm = (w3 >> 5) & 0x7FFFF
            if beq_imm & (1 << 18):
                beq_imm -= 1 << 19
            ppl_exec_hits.append((ppl_seg.vmaddr + off + 12, beq_imm))
    if len(ppl_cms_hits) != 1:
        raise LookupError(f"Expected 1 PPL[0x52] CMS-fail site for .aot, got {len(ppl_cms_hits)}")
    if len(ppl_exec_hits) != 1:
        raise LookupError(f"Expected 1 PPL[0x52] execSegBase alignment site for .aot, got {len(ppl_exec_hits)}")
    pcms_va, pcms_tgt = ppl_cms_hits[0]
    fk.patch_u32(
        "rosetta.ppl_aot_cms_adhoc",
        pcms_va,
        0x14000000 | (((pcms_tgt - pcms_va) >> 2) & 0x03FFFFFF),
        expected_insn=fk.read_u32(pcms_va),
        note="Route PPL[0x52] non-CMS OAH slot[1] blob to ad-hoc validation for per-app .aot",
    )
    pexec_va, pexec_imm = ppl_exec_hits[0]
    fk.patch_u32(
        "rosetta.ppl_aot_execseg_align",
        pexec_va,
        0x14000000 | (pexec_imm & 0x03FFFFFF),
        expected_insn=fk.read_u32(pexec_va),
        note="Bypass PPL[0x52] buggy `execSegBase & (1 << pageSize)` check rejecting .aot execSegBase == pageSize",
    )

    # 5. Install real 4 KiB hardware TTBR0_EL1 page tables in __PPLTEXT trailing slack
    patch_pmap_4k(fk, cave_dir, syms, ppl_table_va, arm64_commpage_ptr_va, pmap_vtophys_va)


def patch_pmap_4k(
    fk: FilesetKernel,
    cave_dir: Path,
    syms: dict[str, int],
    ppl_table_va: int,
    arm64_commpage_ptr_va: int,
    pmap_vtophys_va: int,
) -> None:
    """Install 4 KiB hardware TTBR0_EL1 page tables in __PPLTEXT slack for Rosetta 2.

    Compiles `kernel_caves/pmap_4k_cave.c` (0 bytes of .bss) into the trailing zero-padded
    executable slack of `com.apple.kernel.__PPLTEXT` and hooks PPL pmap operations strictly
    when `pmap->is_4k` (`[pmap + 0xca]`) is non-zero.
    """
    ppl = fk.entries["com.apple.kernel"].segments["__PPLTEXT"]

    def ppl_h(idx: int) -> int:
        return fk.base_va + (fk.read_u64(ppl_table_va + idx * 8) & 0xFFFFFFFF)

    def decode_bl(va: int) -> int:
        w = fk.read_u32(va)
        if (w & 0xFC000000) not in (0x94000000, 0x14000000):
            raise AssertionError(f"Expected b/bl at {va:#x}, got {w:#x}")
        imm = w & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        return va + (imm << 2)

    def decode_adrp_ldr_or_add(va: int) -> int:
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F000000) != 0x90000000:
            raise AssertionError(f"Expected adrp at {va:#x}, got {w0:#x}")
        imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        if (w1 & 0xFFC00000) == 0xF9400000:  # ldr xR, [xN, #imm*8]
            return page + (((w1 >> 10) & 0xFFF) * 8)
        if (w1 & 0xFFC00000) == 0x91000000:  # add xR, xN, #imm
            return page + ((w1 >> 10) & 0xFFF)
        raise AssertionError(f"Expected ldr/add after adrp at {va + 4:#x}, got {w1:#x}")

    h_fast_fault = ppl_h(0)
    h_wiring = ppl_h(7)
    h_create = ppl_h(8)
    h_destroy = ppl_h(9)
    h_enter = ppl_h(10)
    h_commpage = ppl_h(13)
    h_is_empty = ppl_h(14)
    h_nest = ppl_h(17)
    h_page_prot = ppl_h(18)
    h_protect = ppl_h(19)
    h_query_info = ppl_h(20)
    h_query_res = ppl_h(21)
    h_remove = ppl_h(23)
    h_switch = ppl_h(28)
    h_unnest = ppl_h(32)

    # 1. Discover internal hooks inside pmap_create_options_internal (PPL[8])
    create_mask_va = None
    create_set4k_va = None
    ppl_write_begin_va = None
    ppl_write_end_va = None
    for off in range(0, 0x160, 4):
        va = h_create + off
        w = fk.read_u32(va)
        if w == 0x128018A8 and fk.read_u32(va + 4) == 0x0A080048:
            create_mask_va = va
        if w == 0x39032668:  # strb w8, [x19, #0xc9]
            create_set4k_va = va
        if w == 0xB9000297:  # str w23, [x20]
            ppl_write_begin_va = decode_bl(va - 4)
            ppl_write_end_va = decode_bl(va + 12)
    if None in (create_mask_va, create_set4k_va, ppl_write_begin_va, ppl_write_end_va):
        raise LookupError(f"pmap_4k: missing pmap_create anchors ({create_mask_va}, {create_set4k_va}, {ppl_write_begin_va}, {ppl_write_end_va})")

    # 2. Discover pmap_switch_user_ttb hook, set_ttbr0, and k_invalid_ttep_ptr in PPL[28]
    switch_hook_va = None
    set_ttbr0_va = None
    invalid_ttep_ptr_va = None
    for off in range(0x200, 0x380, 4):
        va = h_switch + off
        if (
            fk.read_u32(va) == 0xF9400408            # ldr x8, [x0, #8]
            and fk.read_u32(va + 8) == 0x79417809    # ldrh w9, [x0, #0xbc]
            and fk.read_u32(va + 12) == 0xAA09C100   # orr x0, x8, x9, lsl #48
        ):
            switch_hook_va = va
            set_ttbr0_va = decode_bl(va + 16)
            invalid_ttep_ptr_va = decode_adrp_ldr_or_add(va + 24)
            break
    if None in (switch_hook_va, set_ttbr0_va, invalid_ttep_ptr_va):
        raise LookupError("pmap_4k: missing pmap_switch_user_ttb anchors")

    # 3. Discover hooks & globals inside pmap_enter_options_internal (PPL[10])
    enter_offmask_va = None
    enter_walk_va = None
    enter_walk_found_va = None
    enter_walk_miss_va = None
    enter_expand_bl_va = None
    pmap_expand_va = None
    enter_l3idx_va = None
    kvtophys_va = None
    pmap_remove_range_va = None
    vm_first_phys_ptr_va = None
    vm_last_phys_ptr_va = None
    pv_head_table_ptr_va = None
    pp_attr_table_ptr_va = None
    for off in range(0, 0x700, 4):
        va = h_enter + off
        w = fk.read_u32(va)
        if enter_offmask_va is None and w == 0xF9405908 and fk.read_u32(va + 4) == 0xEA13011F:
            enter_offmask_va = va
        if (
            enter_walk_va is None
            and w == 0x39432688                      # ldrb w8, [x20, #0xc9]
            and fk.read_u32(va + 4) == 0x7100051F    # cmp w8, #1
        ):
            enter_walk_va = va
            for s in range(0x20, 0x60, 4):
                w_cb = fk.read_u32(va + s)
                if (w_cb & 0xFF00001F) == 0xB5000000:  # cbnz x0, found
                    disp = (w_cb >> 5) & 0x7FFFF
                    if disp & (1 << 18):
                        disp -= 1 << 19
                    enter_walk_found_va = (va + s) + (disp << 2)
                    enter_walk_miss_va = va + s + 4
                    break
        if enter_expand_bl_va is None and w == 0x52800063 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:
            enter_expand_bl_va = va + 4
            pmap_expand_va = decode_bl(va + 4)
        if enter_l3idx_va is None and w == 0xD34E6268:  # ubfx x8, x19, #0xe, #0xb
            enter_l3idx_va = va
        if kvtophys_va is None and w == 0xAA1B03E0 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:
            kvtophys_va = decode_bl(va + 4)
        if pmap_remove_range_va is None and w == 0x91002363 and fk.read_u32(va + 4) == 0xAA1403E0:
            pmap_remove_range_va = decode_bl(va + 16)
        if (
            vm_first_phys_ptr_va is None
            and off > 0x500
            and (w & 0x9F000000) == 0x90000000
            and (fk.read_u32(va + 4) & 0xFFC00000) == 0xF9400000
            and (fk.read_u32(va + 8) & 0x9F000000) == 0x90000000
            and (fk.read_u32(va + 12) & 0xFFC00000) == 0xF9400000
            and fk.read_u32(va + 16) == 0xEB1602E9   # subs x9, x23, x22
            and fk.read_u32(va + 20) == 0xFA4822E2   # ccmp x23, x8, #2, hs
        ):
            vm_first_phys_ptr_va = decode_adrp_ldr_or_add(va)
            vm_last_phys_ptr_va = decode_adrp_ldr_or_add(va + 8)
        if (
            pp_attr_table_ptr_va is None
            and vm_first_phys_ptr_va is not None
            and (w & 0x9F000000) == 0x90000000
            and (fk.read_u32(va + 4) & 0xFFC00000) == 0xF9400000
            and fk.read_u32(va + 8) == 0xD34DFD08    # lsr x8, x8, #0xd
        ):
            pp_attr_table_ptr_va = decode_adrp_ldr_or_add(va)
        if (
            pv_head_table_ptr_va is None
            and pp_attr_table_ptr_va is not None
            and (w & 0x9F000000) == 0x90000000
            and (fk.read_u32(va + 4) & 0xFFC00000) == 0xF9400000
            and (fk.read_u32(va + 8) & 0xFFFF0000) == 0xD34E0000  # ubfx x*, x*, #0xe, ...
        ):
            pv_head_table_ptr_va = decode_adrp_ldr_or_add(va)
    if None in (
        enter_offmask_va, enter_walk_va, enter_walk_found_va, enter_walk_miss_va,
        enter_expand_bl_va, pmap_expand_va, enter_l3idx_va, kvtophys_va,
        pmap_remove_range_va, vm_first_phys_ptr_va, vm_last_phys_ptr_va,
        pv_head_table_ptr_va, pp_attr_table_ptr_va,
    ):
        raise LookupError(
            f"pmap_4k: missing pmap_enter anchors (offmask={enter_offmask_va}, walk={enter_walk_va}, "
            f"expand={pmap_expand_va}, l3={enter_l3idx_va}, kv={kvtophys_va}, rm={pmap_remove_range_va}, "
            f"phys=({vm_first_phys_ptr_va},{vm_last_phys_ptr_va}), pv={pv_head_table_ptr_va}, pp={pp_attr_table_ptr_va})"
        )

    # 4. Discover pmap_tt_allocate & pmap_tt_init from pmap_expand
    pmap_tt_alloc_va = None
    pmap_tt_init_va = None
    for off in range(0xE0, 0x260, 4):
        va = pmap_expand_va + off
        w = fk.read_u32(va)
        if pmap_tt_alloc_va is None and w == 0xD10163A1 and fk.read_u32(va + 4) == 0xAA1403E0:
            pmap_tt_alloc_va = decode_bl(va + 16)
        if pmap_tt_init_va is None and w == 0x52800004 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:
            pmap_tt_init_va = decode_bl(va + 4)
    if None in (pmap_tt_alloc_va, pmap_tt_init_va):
        raise LookupError(f"pmap_4k: missing pmap_expand helpers ({pmap_tt_alloc_va}, {pmap_tt_init_va})")

    # 5. Discover pmap_remove_range_options & TLBI hook from pmap_remove_range
    pmap_remove_range_opts_va = None
    rm_tlbi_va = None
    rm_tlbi_done_va = None
    for off in range(0, 0xF0, 4):
        va = pmap_remove_range_va + off
        w = fk.read_u32(va)
        if pmap_remove_range_opts_va is None and (w & 0xFC000000) == 0x94000000:
            pmap_remove_range_opts_va = decode_bl(va)
        if rm_tlbi_va is None and w == 0x394326AB:  # ldrb w11, [x21, #0xc9]
            rm_tlbi_va = va
        if rm_tlbi_done_va is None and w == 0xD5033FDF:  # isb
            rm_tlbi_done_va = va + 4
    if None in (pmap_remove_range_opts_va, rm_tlbi_va, rm_tlbi_done_va):
        raise LookupError("pmap_4k: missing pmap_remove_range anchors")

    # 6. Discover pmap_tt_deallocate from PPL[23] (pmap_remove_options_internal)
    pmap_tt_dealloc_va = None
    for off in range(0x200, 0x320, 4):
        va = h_remove + off
        if fk.read_u32(va) == 0x52800045 and (fk.read_u32(va + 4) & 0xFC000000) == 0x94000000:  # mov w5,#2 ; bl
            wrapper_va = decode_bl(va + 4)
            # Find tail `b pmap_tt_deallocate` right after `brk #0xc471` inside wrapper
            for woff in range(0x60, 0xE0, 4):
                wva = wrapper_va + woff
                if fk.read_u32(wva) == 0xD4388E20 and (fk.read_u32(wva + 4) & 0xFC000000) == 0x14000000:
                    pmap_tt_dealloc_va = decode_bl(wva + 4)
                    break
            break
    if pmap_tt_dealloc_va is None:
        raise LookupError("pmap_4k: could not locate pmap_tt_deallocate")

    # 7. Discover pmap_destroy hook (after atomic refcount 1->0) in PPL[9]
    destroy_hook_va = None
    for off in range(0xA0, 0x140, 4):
        va = h_destroy + off
        if fk.read_u32(va) == 0x39431268 and fk.read_u32(va + 4) == 0x7200011F:  # ldrb w8,[x19,#0xc4]; tst w8,#1
            destroy_hook_va = va
            break
    if destroy_hook_va is None:
        raise LookupError("pmap_4k: could not locate pmap_destroy commpage-unmap anchor")

    # 8. Discover pmap_page_protect TLBI hook in PPL[18]
    pp_tlbi_va = None
    pp_tlbi_done_va = None
    for off in range(0x800, 0xD00, 4):
        va = h_page_prot + off
        if fk.read_u32(va) == 0x3943250C and fk.read_u32(va + 4) == 0x7941790D:  # ldrb w12,[x8,#0xc9]; ldrh w13,[x8,#0xbc]
            pp_tlbi_va = va
            for s in range(0x70, 0xC0, 4):
                if (fk.read_u32(va + s) & 0xFFFFFFE0) == 0xD50883A0:  # tlbi vale1is, xR
                    # done is right after the loop's b.lo
                    pp_tlbi_done_va = va + s + 16
                    break
            break
    if None in (pp_tlbi_va, pp_tlbi_done_va):
        raise LookupError("pmap_4k: could not locate pmap_page_protect TLBI anchor")

    # 8b. Locate pmap_cs_authorize_cd_entry legacy CodeDirectory hooks (v=0x20000..0x20300,
    #     e.g. Apple-signed /Library/Apple/usr/libexec/oah/libRosettaRuntime at v=0x20100).
    cd_ver_va = cd_bad_ver_va = cd_ver_gt206_va = cd_too_short_va = cd_ver_ok_va = None
    cd_team_va = cd_team_skip_va = cd_limit64_va = cd_limit64_skip_va = None
    cd_execseg_va = cd_execseg_skip_va = None
    for off in range(0, ppl.filesize - 0x600, 4):
        va = ppl.vmaddr + off
        if fk.read_u32(va) == 0x529BDF4A and fk.read_u32(va + 4) == 0x72A0418A:  # CSMAGIC_CODEDIRECTORY
            for s in range(0x40, 0x180, 4):
                vva = va + s
                if (
                    fk.read_u32(vva) == 0x52809FE8      # mov w8, #0x4ff
                    and fk.read_u32(vva + 4) == 0x72A00048  # movk w8, #2, lsl #16
                    and fk.read_u32(vva + 8) == 0x11040508  # add w8, w8, #0x101
                    and fk.read_u32(vva + 12) == 0x6B08039F  # cmp w28, w8
                ):
                    w_bls = fk.read_u32(vva + 16)
                    disp_bls = (w_bls >> 5) & 0x7FFFF
                    if disp_bls & (1 << 18):
                        disp_bls -= 1 << 19
                    bad_va = (vva + 16) + disp_bls * 4
                    w_blo = fk.read_u32(vva + 28)
                    disp_blo = (w_blo >> 5) & 0x7FFFF
                    if disp_blo & (1 << 18):
                        disp_blo -= 1 << 19
                    short_va = (vva + 28) + disp_blo * 4
                    if (
                        fk.read_u32(bad_va) == 0x52800060       # mov w0, #3
                        and fk.read_u32(short_va) == 0x52800020  # mov w0, #1
                        and fk.read_u32(vva + 32) == 0x39409728  # ldrb w8, [x25, #0x25]
                    ):
                        cd_ver_va = vva
                        cd_bad_ver_va = bad_va
                        cd_ver_gt206_va = vva + 20
                        cd_too_short_va = short_va
                        cd_ver_ok_va = vva + 32
                        for t in range(0x200, 0x600, 4):
                            tva = va + t
                            tw = fk.read_u32(tva)
                            if cd_team_va is None and tw == 0xB9403328:  # ldr w8, [x25, #0x30]
                                w_cbz = fk.read_u32(tva + 4)
                                if (w_cbz & 0xFF00001F) == 0x34000008:  # cbz w8, skip
                                    d_cbz = (w_cbz >> 5) & 0x7FFFF
                                    if d_cbz & (1 << 18):
                                        d_cbz -= 1 << 19
                                    cd_team_va = tva
                                    cd_team_skip_va = (tva + 4) + d_cbz * 4
                            elif cd_limit64_va is None and tw == 0xF9401F29:  # ldr x9, [x25, #0x38]
                                cd_limit64_va = tva
                                for u in range(8, 0x80, 4):
                                    if (fk.read_u32(tva + u) & 0xFF00001F) == 0xB5000009:  # cbnz x9, ...
                                        cd_limit64_skip_va = tva + u
                                        break
                            elif cd_execseg_va is None and tw == 0xA9442F2A:  # ldp x10, x11, [x25, #0x40]
                                cd_execseg_va = tva
                                for u in range(8, 0x60, 4):
                                    if fk.read_u32(tva + u) == 0x390682A8:  # strb w8, [x21, #0x1a0]
                                        cd_execseg_skip_va = tva + u + 4
                                        break
                        break
            if cd_ver_va is not None:
                break
    if None in (
        cd_ver_va, cd_bad_ver_va, cd_ver_gt206_va, cd_too_short_va, cd_ver_ok_va,
        cd_team_va, cd_team_skip_va, cd_limit64_va, cd_limit64_skip_va,
        cd_execseg_va, cd_execseg_skip_va,
    ):
        raise LookupError("pmap_4k: could not locate pmap_cs_authorize_cd_entry legacy CD anchors")

    # 9. Allocate executable cave in __PPLTEXT trailing zero slack (0x3520 B available)
    tail = ppl.filesize
    while tail > 0 and fk.buf[ppl.fileoff + tail - 1] == 0:
        tail -= 1
    ppl_cave_off = (tail + 15) & ~15
    ppl_cave_va = ppl.vmaddr + ppl_cave_off
    ppl_cave_budget = ppl.vmsize - ppl_cave_off
    if ppl_cave_budget < 0x1800:
        raise RuntimeError(f"Insufficient __PPLTEXT slack for pmap_4k_cave: {ppl_cave_budget:#x} B")
    raw_slack = fk.buf[ppl.fileoff + ppl_cave_off : ppl.fileoff + ppl.vmsize]
    if any(b != 0 for b in raw_slack):
        raise RuntimeError(f"__PPLTEXT slack at {ppl_cave_va:#x} is not zero-padded")

    p4k_code, p4k_syms, p4k_bss = compile_cave(
        cave_dir / "pmap_4k_cave.c",
        code_va=ppl_cave_va,
        data_va=ppl_cave_va + ppl_cave_budget,  # must have 0 bss
        externals={
            "ml_static_ptovirt": syms["_ml_static_ptovirt"],
            "kvtophys": kvtophys_va,
            "lck_rw_lock_exclusive": syms["_IORWLockWrite"],
            "lck_rw_lock_shared": syms["_IORWLockRead"],
            "lck_rw_done": syms["_lck_rw_done"],
            "pmap_tt_allocate": pmap_tt_alloc_va,
            "pmap_tt_init": pmap_tt_init_va,
            "pmap_tt_deallocate": pmap_tt_dealloc_va,
            "pmap_remove_range_options": pmap_remove_range_opts_va,
            "pmap_enter_options_internal_orig": h_enter,
            "pmap_expand_orig": pmap_expand_va,
            "ppl_write_begin": ppl_write_begin_va,
            "ppl_write_end": ppl_write_end_va,
            "set_ttbr0": set_ttbr0_va,
            "k_invalid_ttep_ptr": invalid_ttep_ptr_va,
            "k_arm64_commpage_ptr": arm64_commpage_ptr_va,
            "k_vm_first_phys_ptr": vm_first_phys_ptr_va,
            "k_vm_last_phys_ptr": vm_last_phys_ptr_va,
            "k_pp_attr_table_ptr": pp_attr_table_ptr_va,
            "k_pv_head_table_ptr": pv_head_table_ptr_va,
            "pmap_create_set_4k_resume": create_set4k_va + 4,
            "pmap_enter_offmask_resume": enter_offmask_va + 4,
            "pmap_enter_walk_resume": enter_walk_va + 4,
            "pmap_enter_walk_found": enter_walk_found_va,
            "pmap_enter_walk_miss": enter_walk_miss_va,
            "pmap_enter_l3idx_resume": enter_l3idx_va + 4,
            "pmap_remove_range_tlbi_resume": rm_tlbi_va + 4,
            "pmap_remove_range_tlbi_done": rm_tlbi_done_va,
            "pmap_page_protect_tlbi_resume": pp_tlbi_va + 4,
            "pmap_page_protect_tlbi_done": pp_tlbi_done_va,
            "pmap_remove_orig_resume": h_remove + 4,
            "pmap_protect_orig_resume": h_protect + 4,
            "pmap_destroy_orig_resume": destroy_hook_va + 4,
            "pmap_insert_commpage_orig_resume": h_commpage + 4,
            "pmap_is_empty_orig_resume": h_is_empty + 4,
            "pmap_query_page_info_orig_resume": h_query_info + 4,
            "pmap_query_resident_orig_resume": h_query_res + 4,
            "pmap_change_wiring_orig_resume": h_wiring + 4,
            "arm_force_fast_fault_orig_resume": h_fast_fault + 4,
            "pmap_nest_orig_resume": h_nest + 4,
            "pmap_unnest_orig_resume": h_unnest + 4,
            "pmap_cs_cd_ver_ok": cd_ver_ok_va,
            "pmap_cs_cd_ver_gt206": cd_ver_gt206_va,
            "pmap_cs_cd_too_short": cd_too_short_va,
            "pmap_cs_cd_bad_ver": cd_bad_ver_va,
            "pmap_cs_cd_team_resume": cd_team_va + 4,
            "pmap_cs_cd_team_skip": cd_team_skip_va,
            "pmap_cs_cd_limit64_resume": cd_limit64_va + 4,
            "pmap_cs_cd_limit64_skip": cd_limit64_skip_va,
            "pmap_cs_cd_execseg_resume": cd_execseg_va + 4,
            "pmap_cs_cd_execseg_skip": cd_execseg_skip_va,
        },
    )
    if p4k_bss != 0:
        raise RuntimeError(f"pmap_4k_cave.c must be stateless (0 BSS), got {p4k_bss} B")
    if len(p4k_code) > ppl_cave_budget:
        raise RuntimeError(f"pmap_4k_cave exceeded __PPLTEXT slack: {len(p4k_code):#x}/{ppl_cave_budget:#x}")

    fk.patch_bytes(
        "pmap4k.ppl_cave_code",
        ppl_cave_va,
        p4k_code,
        expected=b"\x00" * len(p4k_code),
        note=f"Compiled pmap_4k_cave.c ({len(p4k_code)} B) in __PPLTEXT slack @ {ppl_cave_va:#x}",
    )

    # 10. Install PPL hooks (all strictly gated on pmap->is_4k)
    fk.patch_u32(
        "pmap4k.create_accept_flag",
        create_mask_va,
        0x12801AA8,  # mov w8, #-0xd6 (allow PMAP_CREATE_FORCE_4K_PAGES = 0x10)
        expected_insn=0x128018A8,
        note="Allow PMAP_CREATE_FORCE_4K_PAGES (0x10) in pmap_create_options_internal",
    )
    fk.patch_u32(
        "pmap4k.create_set_is_4k",
        create_set4k_va,
        fk.encode_b(create_set4k_va, p4k_syms["cave_pmap_create_set_4k"]),
        expected_insn=0x39032668,
        note="Set pmap->is_4k at [pmap+0xca] in pmap_create_options_internal",
    )
    fk.patch_u32(
        "pmap4k.switch_user_ttb",
        switch_hook_va,
        fk.encode_b(switch_hook_va, p4k_syms["cave_pmap_switch_user_ttb"]),
        expected_insn=0xF9400408,
        note="Switch TCR_EL1.TG0 (0b00 <-> 0b10) with break-before-make on 4K <-> 16K context switch",
    )
    fk.patch_u32(
        "pmap4k.enter_offmask",
        enter_offmask_va,
        fk.encode_b(enter_offmask_va, p4k_syms["cave_pmap_enter_offmask"]),
        expected_insn=0xF9405908,
        note="Accept 4 KiB-aligned VA & PA in pmap_enter_options_internal when pmap->is_4k",
    )
    fk.patch_u32(
        "pmap4k.enter_walk",
        enter_walk_va,
        fk.encode_b(enter_walk_va, p4k_syms["cave_pmap_enter_walk"]),
        expected_insn=0x39432688,
        note="4-level L0->L1->L2->L3 walk in pmap_enter_options_internal when pmap->is_4k",
    )
    fk.patch_u32(
        "pmap4k.enter_expand",
        enter_expand_bl_va,
        fk.encode_b(enter_expand_bl_va, p4k_syms["cave_pmap_enter_expand"]) | 0x80000000,
        expected_insn=fk.read_u32(enter_expand_bl_va),
        note="4-level L1/L2/L3 table expansion in pmap_enter_options_internal when pmap->is_4k",
    )
    fk.patch_u32(
        "pmap4k.enter_l3idx",
        enter_l3idx_va,
        fk.encode_b(enter_l3idx_va, p4k_syms["cave_pmap_enter_l3idx"]),
        expected_insn=0xD34E6268,
        note="Use 4 KiB L3 index (va>>12)&0x1ff in pmap_enter_options_internal when pmap->is_4k",
    )
    fk.patch_u32(
        "pmap4k.remove_range_tlbi",
        rm_tlbi_va,
        fk.encode_b(rm_tlbi_va, p4k_syms["cave_pmap_remove_range_tlbi"]),
        expected_insn=0x394326AB,
        note="Flush ASID on 4 KiB pmap_remove_range TLB invalidation",
    )
    fk.patch_u32(
        "pmap4k.page_protect_tlbi",
        pp_tlbi_va,
        fk.encode_b(pp_tlbi_va, p4k_syms["cave_pmap_page_protect_tlbi"]),
        expected_insn=0x3943250C,
        note="Flush ASID on 4 KiB pmap_page_protect_options_internal TLB invalidation",
    )
    fk.patch_u32(
        "pmap4k.destroy_pre",
        destroy_hook_va,
        fk.encode_b(destroy_hook_va, p4k_syms["cave_pmap_destroy_tramp"]),
        expected_insn=0x39431268,
        note="Tear down 4-level L1/L2/L3 tables on final pmap_destroy_internal",
    )
    # Locate write_pte() (in com.apple.kernel.__TEXT_EXEC, called by pmap_enter_options_internal)
    # and its 16 KiB-masked TLBI block so we can flush exact 4 KiB subpages for pmap->is_4k.
    write_pte_va = None
    for off in range(0, ppl.filesize - 32, 4):
        va = ppl.vmaddr + off
        if fk.read_u32(va) == 0x92806388 and (fk.read_u32(va + 28) & 0xFC000000) == 0x94000000:
            write_pte_va = decode_bl(va + 28)
            break
    if write_pte_va is None:
        raise LookupError("pmap_4k: could not locate write_pte() call from pmap_enter_options_internal")
    write_pte_tlbi_va = None
    write_pte_dsb_va = None
    for off in range(0x20, 0xA0, 4):
        va = write_pte_va + off
        if fk.read_u32(va) == 0x3943240D and fk.read_u32(va + 4) == 0x7941780E:
            write_pte_tlbi_va = va
            for s in range(0x20, 0x90, 4):
                if fk.read_u32(va + s) == 0xD5033B9F:  # dsb ish
                    write_pte_dsb_va = va + s
                    break
            break
    if None in (write_pte_tlbi_va, write_pte_dsb_va):
        raise LookupError(f"pmap_4k: could not locate write_pte TLBI site ({write_pte_tlbi_va}, {write_pte_dsb_va})")

    # pmap_vtophys & write_pte run in BOTH normal kernel mode and PPL, so their 4 KiB
    # caves MUST live in com.apple.kernel.__TEXT_EXEC (w6=0, dual kernel+PPL RX).
    vtophys_budget = 0x100
    vtophys_cave_va = fk.allocate_exec_cave(vtophys_budget, align=16, near_va=pmap_vtophys_va)
    ke_te = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    if not (ke_te.vmaddr <= vtophys_cave_va < ke_te.vmaddr + ke_te.vmsize):
        raise RuntimeError(f"pmap_vtophys_4k_cave allocated outside com.apple.kernel.__TEXT_EXEC: {vtophys_cave_va:#x}")

    # Allow runtime TCR_EL1.TG0 switching (16 KiB <-> 4 KiB) by clearing bit 2
    # (VMSA_LOCK_EL1_TCR_EL1 = 0x4) in VMSA_LOCK_EL1 (s3_4_c15_c1_2): 0x15 -> 0x11,
    # matching Apple Silicon macOS (which keeps VBAR_EL1 / TTBR1_EL1 / SCTLR_EL1 locked
    # while leaving TCR_EL1 writable for Rosetta 2 4 KiB page-granule switching).
    vmsa_hits: list[tuple[int, int]] = []
    for off in range(0, ke_te.filesize, 4):
        va = ke_te.vmaddr + off
        w = fk.read_u32(va)
        if (w & 0xFFFFFFE0) == 0xD51CF140:  # msr s3_4_c15_c1_2, xR
            reg = w & 0x1F
            for back in range(4, 20, 4):
                pw = fk.read_u32(va - back)
                # movz xR/wR, #imm16 (sf=1 or 0, hw=0) with bit 2 (0x4) set in imm16
                if (pw & 0x7FE0001F) == (0x52800000 | reg):
                    imm16 = (pw >> 5) & 0xFFFF
                    if imm16 & 0x4:
                        vmsa_hits.append((va - back, pw))
                        break
    if len(vmsa_hits) != 1:
        raise LookupError(f"pmap_4k: expected 1 VMSA_LOCK_EL1 TCR lock site, got {len(vmsa_hits)}")
    vmsa_va, vmsa_orig = vmsa_hits[0]
    fk.patch_u32(
        "pmap4k.vmsa_lock_allow_tcr",
        vmsa_va,
        vmsa_orig & ~(0x4 << 5),
        expected_insn=vmsa_orig,
        note="Clear VMSA_LOCK_EL1.TCR_EL1 lock bit (0x15 -> 0x11, matching macOS) for Rosetta 4 KiB TG0 switching",
    )
    vt_code, vt_syms, vt_bss = compile_cave(
        cave_dir / "pmap_vtophys_4k_cave.c",
        code_va=vtophys_cave_va,
        data_va=vtophys_cave_va + vtophys_budget,
        externals={
            "ml_static_ptovirt": syms["_ml_static_ptovirt"],
            "pmap_vtophys_resume": pmap_vtophys_va + 4,
            "write_pte_tlbi_resume": write_pte_tlbi_va + 4,
            "write_pte_tlbi_done": write_pte_dsb_va,
        },
    )
    if vt_bss != 0 or len(vt_code) > vtophys_budget:
        raise RuntimeError(f"pmap_vtophys_4k_cave exceeded budget: code={len(vt_code):#x}, bss={vt_bss:#x}")
    fk.patch_bytes(
        "pmap4k.vtophys_cave_code",
        vtophys_cave_va,
        vt_code,
        expected=b"\x00" * len(vt_code),
        note=f"Compiled pmap_vtophys_4k_cave.c ({len(vt_code)} B) in com.apple.kernel.__TEXT_EXEC @ {vtophys_cave_va:#x}",
    )
    fk.patch_u32(
        "pmap4k.vtophys",
        pmap_vtophys_va,
        fk.encode_b(pmap_vtophys_va, vt_syms["cave_pmap4k_vtophys_tramp"]),
        expected_insn=0xF9400808,
        note="4-level 4 KiB page-table walk in pmap_vtophys (in com.apple.kernel.__TEXT_EXEC for kernel+PPL RX)",
    )
    fk.patch_u32(
        "pmap4k.write_pte_tlbi",
        write_pte_tlbi_va,
        fk.encode_b(write_pte_tlbi_va, vt_syms["cave_write_pte_tlbi_tramp"]),
        expected_insn=0x3943240D,
        note="Flush exact 4 KiB VA+ASID in write_pte() when pmap->is_4k (fixes stale 4 KiB subpage TLB)",
    )
    for pname, hva, sym in [
        ("pmap4k.remove", h_remove, "cave_pmap_remove_tramp"),
        ("pmap4k.protect", h_protect, "cave_pmap_protect_tramp"),
        ("pmap4k.insert_commpage", h_commpage, "cave_pmap_insert_commpage_tramp"),
        ("pmap4k.is_empty", h_is_empty, "cave_pmap_is_empty_tramp"),
        ("pmap4k.query_page_info", h_query_info, "cave_pmap_query_page_info_tramp"),
        ("pmap4k.query_resident", h_query_res, "cave_pmap_query_resident_tramp"),
        ("pmap4k.change_wiring", h_wiring, "cave_pmap_change_wiring_tramp"),
        ("pmap4k.arm_force_fast_fault", h_fast_fault, "cave_arm_force_fast_fault_tramp"),
        ("pmap4k.nest", h_nest, "cave_pmap_nest_tramp"),
        ("pmap4k.unnest", h_unnest, "cave_pmap_unnest_tramp"),
    ]:
        fk.patch_u32(
            pname,
            hva,
            fk.encode_b(hva, p4k_syms[sym]),
            expected_insn=0xD503237F,
            note=f"Dispatch 4 KiB pmap to {sym} (native 16 KiB falls through in 2 insns)",
        )

    # 11. Allow 4 KiB-aligned vaddr/vsize/offset in pmap_cs_associate_internal_options
    #     (matching macOS ARM64_16K_PAGES + Rosetta 4K; avoids PMAP_CS unaligned panic on x86_64 exec).
    assoc_str_va = fk.find_cstring(b"pmap_cs_associate_internal_options\x00", "com.apple.kernel")
    cs_assoc_tst_va = None
    for off in range(0, ppl.filesize - 8, 4):
        va = ppl.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0x91000000:
            rd0 = w0 & 0x1F
            rn1 = (w1 >> 5) & 0x1F
            if rd0 == rn1:
                immlo = (w0 >> 29) & 0x3
                immhi = (w0 >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (va & ~0xFFF) + (imm << 12)
                if page + ((w1 >> 10) & 0xFFF) == assoc_str_va:
                    for scan in range(8, 0x48, 4):
                        tst_va = va + scan
                        tw = fk.read_u32(tst_va)
                        # tst xN, #0x3fff  (ands xzr, xN, #0x3fff -> imms=13, immr=0, N=1)
                        if (tw & 0xFFFFFC1F) == 0xF240341F:
                            cs_assoc_tst_va = tst_va
                            break
                    break
    if cs_assoc_tst_va is None:
        raise LookupError("Could not locate `tst xN, #0x3fff` in pmap_cs_associate_internal_options")
    old_tst = fk.read_u32(cs_assoc_tst_va)
    new_tst = (old_tst & ~0x0000FC00) | (11 << 10)  # tst xN, #0xfff (4 KiB page mask)
    fk.patch_u32(
        "pmap4k.cs_associate_4k_align",
        cs_assoc_tst_va,
        new_tst,
        expected_insn=old_tst,
        note="Accept 4 KiB-aligned vaddr/vsize/offset in pmap_cs_associate_internal_options",
    )

    # 12. Support legacy macOS CodeDirectory versions (v=0x20000..0x20300, e.g. Apple-signed
    #     libRosettaRuntime at v=0x20100) in PPL pmap_cs_authorize_cd_entry.
    for pname, hva, sym, exp, note in [
        ("pmap4k.cs_cd_version", cd_ver_va, "cave_pmap_cs_cd_version", 0x52809FE8,
         "Accept CodeDirectory v=0x20000..0x20300 with exact min header size in pmap_cs_authorize_cd_entry"),
        ("pmap4k.cs_cd_team", cd_team_va, "cave_pmap_cs_cd_team", 0xB9403328,
         "Skip teamOffset [cd+0x30] for CodeDirectory v < 0x20200 in pmap_cs_authorize_cd_entry"),
        ("pmap4k.cs_cd_limit64", cd_limit64_va, "cave_pmap_cs_cd_limit64", 0xF9401F29,
         "Skip codeLimit64 [cd+0x38] for CodeDirectory v < 0x20300 in pmap_cs_authorize_cd_entry"),
        ("pmap4k.cs_cd_execseg", cd_execseg_va, "cave_pmap_cs_cd_execseg", 0xA9442F2A,
         "Skip execSeg [cd+0x40..0x57] for CodeDirectory v < 0x20400 in pmap_cs_authorize_cd_entry"),
    ]:
        fk.patch_u32(pname, hva, fk.encode_b(hva, p4k_syms[sym]), expected_insn=exp, note=note)


def patch_nosys_no_sigsys(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Stop `nosys` from killing callers with SIGSYS (return ENOSYS cleanly instead).

    Prevents macOS-only syscalls (identitysvc #293, sendfile #337, SysV IPC #251..265)
    from raising fatal SIGSYS; libmacos_compat.dylib handles sendfile/SysV in userspace.
    """
    nosys_va = sc_map[293]  # identitysvc -> nosys in iPadOS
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
    #   newer XNU: `ldr w26, [sp, #0x2c] ; add x0, x28, #0x80`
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
    data_budget = 0x1000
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
                    avd_wrap_b_va = wrap_va + 4
                    avd_create_va = (wrap_va + 12) + imm * 4

    # Compile xnu_parity_cave.c first (cave_csrctl, cave_proc_read_task_asid, cave_avd_create_decoder, cave_sendfile,
    # ...) so macos_compat_cave.c stays comfortably inside the 12 KB gap.
    parity_src = cave_src.parent / "xnu_parity_cave.c"
    # Locate _task_policy_set `cmp w1, #1 ; b.ne epilogue` right after `cmp w1, #9 ; b.gt ; sub w9, w1, #8 ; cmp w9, #2 ; b.hs`
    tps_cat_va = None
    tps_epi_va = None
    tx_k = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    for off in range(0, tx_k.filesize - 20, 4):
        va = tx_k.vmaddr + off
        if (
            fk.read_u32(va) == 0x7100243F      # cmp w1, #9
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0x5400000C  # b.gt
            and fk.read_u32(va + 8) == 0x51002029   # sub w9, w1, #8
            and fk.read_u32(va + 12) == 0x7100093F  # cmp w9, #2
            and (fk.read_u32(va + 16) & 0xFF00001F) == 0x54000002  # b.hs
        ):
            w_bhs = fk.read_u32(va + 16)
            disp = (w_bhs >> 5) & 0x7FFFF
            if disp & (1 << 18):
                disp -= 1 << 19
            cat_va = (va + 16) + (disp << 2)
            w_cmp1 = fk.read_u32(cat_va)
            w_bne = fk.read_u32(cat_va + 4)
            if w_cmp1 == 0x7100043F and (w_bne & 0xFF00001F) == 0x54000001:
                edisp = (w_bne >> 5) & 0x7FFFF
                if edisp & (1 << 18):
                    edisp -= 1 << 19
                tps_cat_va = cat_va
                tps_epi_va = (cat_va + 4) + (edisp << 2)
                break
    if tps_cat_va is None or tps_epi_va is None:
        raise LookupError("Could not locate _task_policy_set TASK_SUPPRESSION_POLICY hook site")

    # Locate `ldr x0, [x0, #8] ; bl mac_system_check_settime ; cbnz w0, error` in settimeofday (#122)
    settime_va = next(
        (
            va
            for va in range(sc_map[122], sc_map[122] + 0x100, 4)
            if fk.read_u32(va - 4) == 0xF9400400
            and (fk.read_u32(va) & 0xFC000000) == 0x94000000
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0x35000000
        ),
        None,
    )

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
            "task_policy_set_cat_resume": tps_cat_va + 8,
            "task_policy_set_epilogue": tps_epi_va,
            "k_mac_system_check_settime": (
                _extract_bl_target(fk.read_u32(settime_va), settime_va) if settime_va is not None else sc_map[0]
            ),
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
    fk.patch_u32(
        "mach.task_policy_set_suppression",
        tps_cat_va,
        fk.encode_b(tps_cat_va, parity_syms["cave_task_policy_set_compat"]),
        expected_insn=0x7100043F,
        note=f"Accept macOS TASK_SUPPRESSION/QOS_POLICY flavors (3,4,5,7) -> {parity_syms['cave_task_policy_set_compat']:#x}",
    )
    if settime_va is not None:
        fk.patch_u32(
            "bsd.settimeofday_root_only",
            settime_va,
            fk.encode_b(settime_va, parity_syms["cave_check_settime"], link=True),
            expected_insn=fk.read_u32(settime_va),
            note=f"settimeofday() needs root or the entitlement -> {parity_syms['cave_check_settime']:#x}",
        )
    if avd_sm_va is not None and avd_wrap_b_va is not None:
        fk.patch_bytes(
            "media.avd_create_decoder_sizes",
            avd_sm_va + 8,
            struct.pack("<4I", 0, 0xFFFFFFFF, 0, 0xFFFFFFFF),
            expected=struct.pack("<4I", 0, 456, 0, 192),
            note="Allow both native iPadOS (456/192) and macOS (464/200) AppleAVDUserClient::sMethods[0] sizes",
        )
        fk.patch_u32(
            "media.avd_create_decoder_shim",
            avd_wrap_b_va,
            fk.encode_b(avd_wrap_b_va, parity_syms["cave_avd_create_decoder"]),
            expected_insn=0xF9401841,
            note=f"Dual-ABI AppleAVD createDecoder (456/192 passthrough, 464/200 translate) -> {parity_syms['cave_avd_create_decoder']:#x}",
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

    # Compile auditsessions_cave.c (real in-kernel /dev/auditsessions BSM event device)
    # and resolve kalloc_data/kfree_data for the 1024-entry dynamic audit session table.
    import json
    from .config import resolve_symmap_path
    sdev_sym_p = resolve_symmap_path(fk.source_path)
    if not sdev_sym_p.is_file():
        from .symmap import build_symbol_map
        sm_tmp = build_symbol_map(fk.source_path, verbose=False)
        sdev_sym_p.parent.mkdir(parents=True, exist_ok=True)
        sdev_sym_p.write_text(json.dumps(sm_tmp))
    sdev_k_syms = json.loads(sdev_sym_p.read_text())
    sdev_k_syms = sdev_k_syms.get("symbols", sdev_k_syms)

    sdev_src = cave_src.parent / "auditsessions_cave.c"
    sdev_code_budget = 0x1000
    sdev_data_budget = 0x120
    try:
        sdev_va = fk.allocate_exec_cave(sdev_code_budget, align=16, near_va=code_va)
        sdev_expected_zero = True
    except RuntimeError:
        bb = _cave_donor(fk)
        if bb is None or "__TEXT_EXEC" not in bb.segments:
            raise
        bb_seg = bb.segments["__TEXT_EXEC"]
        sdev_va = None
        for off in range(0x100, bb_seg.vmsize - sdev_code_budget, 0x100):
            cand = (bb_seg.vmaddr + off + 15) & ~15
            if not any(lo < cand + sdev_code_budget and cand < hi for lo, hi in fk._allocated_caves):
                sdev_va = cand
                break
        if sdev_va is None:
            raise RuntimeError(f"No free {sdev_code_budget:#x}-byte slot in the cave donor kext for auditsessions_cave")
        fk._allocated_caves.append((sdev_va, sdev_va + sdev_code_budget))
        sdev_expected_zero = False
    sdev_data_va = fk.allocate_data_cave(sdev_data_budget, align=16)
    sdev_code, sdev_syms, sdev_bss = compile_cave(
        sdev_src,
        code_va=sdev_va,
        data_va=sdev_data_va,
        externals={
            "cdevsw_add": sdev_k_syms["_cdevsw_add"],
            "devfs_make_node": sdev_k_syms["_devfs_make_node"],
            "k_kalloc_data": sdev_k_syms["_kalloc_data"],
            "k_kfree_data": sdev_k_syms["_kfree_data"],
            "k_uiomove": sdev_k_syms["_uiomove"],
            "k_uio_resid": sdev_k_syms["_uio_resid"],
            "k_current_proc": sdev_k_syms["_current_proc"],
            "k_proc_pid": sdev_k_syms["_proc_pid"],
            "k_proc_ucred": sdev_k_syms["_proc_ucred"],
            "k_kauth_cred_getuid": sdev_k_syms["_kauth_cred_getuid"],
            "k_proc_find": proc_find_va,
            "k_proc_rele": proc_rele_va,
            "k_clock_get_calendar_microtime": sdev_k_syms["_clock_get_calendar_microtime"],
            "bsd_tsleep": io_syms["tsleep_va"],
            "bsd_wakeup": io_syms["wakeup_va"],
            "k_selrecord": sdev_k_syms["_selrecord"],
            "k_selwakeup": sdev_k_syms["_selwakeup"],
            "k_random_cdevsw": sdev_k_syms["_random_cdevsw"],
        },
    )
    if len(sdev_code) > sdev_code_budget or sdev_bss > sdev_data_budget:
        raise RuntimeError(
            f"auditsessions_cave exceeded budget: code={len(sdev_code):#x}/{sdev_code_budget:#x}, "
            f"bss={sdev_bss:#x}/{sdev_data_budget:#x}"
        )
    fk.patch_bytes(
        "cave.auditsessions_code",
        sdev_va,
        sdev_code,
        expected=(b"\x00" * len(sdev_code)) if sdev_expected_zero else bytes(fk.buf[fk.va_to_off(sdev_va):fk.va_to_off(sdev_va) + len(sdev_code)]),
        note=f"Compiled {sdev_src.name} ({len(sdev_code)} B code @ {sdev_va:#x}, {sdev_bss} B bss @ {sdev_data_va:#x})",
    )
    fk._auditsdev_init_va = sdev_syms["cave_auditsdev_init"]

    externals = {
        "copyin": copyin_va,
        "copyout": copyout_va,
        "k_kalloc_data": sdev_k_syms["_kalloc_data"],
        "k_kfree_data": sdev_k_syms["_kfree_data"],
        "cave_auditsdev_notify": sdev_syms["cave_auditsdev_notify"],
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
        "pspa_validate_3": pspa["val_3_va"] if pspa else code_va,
        "pspa_validate_next": pspa["val_next_va"] if pspa else code_va,
        "pspa_validate_err": pspa["val_err_va"] if pspa else code_va,
        "pspa_apply_3": pspa["app_3_va"] if pspa else code_va,
        "pspa_apply_next": pspa["app_next_va"] if pspa else code_va,
        "pspa_apply_err": pspa["app_err_va"] if pspa else code_va,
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

    # Dynamically locate _audit_default_se via _posix_cred_create's unique cr_label PACDA
    # + cr_audit.as_aia_p store: `movk x19, #0x8b90, lsl #48 ; adrp x8 ; add x8 ; mov x16, x19 ; pacda x17, x16 ; stp x17, x8, [sp, #0x78]`
    k_texec_aud = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    aud_fo = fk.va_to_off(k_texec_aud.vmaddr)
    audit_default_se_hits: list[int] = []
    for off in range(0, k_texec_aud.filesize - 24, 4):
        if struct.unpack_from("<I", fk.buf, aud_fo + off)[0] == 0xF2F17213:  # movk x19, #0x8b90, lsl #48
            w1, w2, w3, w4, w5 = struct.unpack_from("<5I", fk.buf, aud_fo + off + 4)
            if (
                (w1 & 0x9F00001F) == 0x90000008      # adrp x8, ...
                and (w2 & 0xFFC003FF) == 0x91000108  # add x8, x8, #imm
                and w3 == 0xAA1303F0                 # mov x16, x19
                and w4 == 0xDAC10A11                 # pacda x17, x16
                and w5 == 0xA907A3F1                 # stp x17, x8, [sp, #0x78]
            ):
                adrp_va = k_texec_aud.vmaddr + off + 4
                imm = (((w1 >> 5) & 0x7FFFF) << 2) | ((w1 >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (adrp_va & ~0xFFF) + (imm << 12)
                audit_default_se_hits.append(page + ((w2 >> 10) & 0xFFF))
    if len(audit_default_se_hits) != 1:
        raise LookupError(f"Expected 1 _audit_default_se xref in _posix_cred_create, got {len(audit_default_se_hits)}")
    audit_default_se_va = audit_default_se_hits[0]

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

    # 2. Retarget sysent[] for csrctl (#483) and sendfile (#337)
    _retarget_sysent(fk, tbl_va, 483, parity_syms["cave_csrctl"], 3, 12, "csrctl")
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
    sem_syms = patch_sysv_sem(fk, tbl_va, sdev_k_syms, cave_src.parent, copyin_va, copyout_va, p_pid_off)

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
        kalloc_data_va, kfree_data_va = _find_kalloc_kfree_data(fk)

        msg_src = cave_src.parent / "sysv_msg_cave.c"
        msg_budget = 0xb00
        msg_data_budget = 0xb80
        msg_va = fk.allocate_exec_cave(msg_budget, align=16, near_va=code_va)
        msg_data_va = fk.allocate_data_cave(msg_data_budget, align=16)
        msg_code, msg_syms, msg_bss = compile_cave(
            msg_src,
            code_va=msg_va,
            data_va=msg_data_va,
            externals={
                "copyin": copyin_va,
                "copyout": copyout_va,
                "bsd_wakeup": io_syms["wakeup_va"],
                "k_msleep": sdev_k_syms["_msleep"],
                "k_lck_grp_alloc_init": sdev_k_syms["_lck_grp_alloc_init"],
                "k_lck_mtx_alloc_init": sdev_k_syms["_lck_mtx_alloc_init"],
                "k_lck_mtx_free": sdev_k_syms["_lck_mtx_free"],
                "k_lck_mtx_lock": sdev_k_syms["_lck_mtx_lock"],
                "k_lck_mtx_unlock": sdev_k_syms["_lck_mtx_unlock"],
                "k_clock_get_calendar_microtime": sdev_k_syms["_clock_get_calendar_microtime"],
                "k_kalloc_data": kalloc_data_va,
                "k_kfree_data": kfree_data_va,
                "k_proc_ucred": proc_ucred_va,
                "cave_semctl": sem_syms["cave_semctl"],
                "cave_semget": sem_syms["cave_semget"],
                "cave_semop": sem_syms["cave_semop"],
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
    #    + companion caves (FEAT_FRINTTS, FEAT_SHA512, FEAT_FHM) + rate-limited UART logger
    ext_src = cave_src.parent / "arm64_emu_ext_cave.c"
    ext_budget = 0x1000
    bb = _cave_donor(fk)
    if bb is not None and "__TEXT_EXEC" in bb.segments:
        # Place at +0x4000 of zero-rdep cellular baseband kext AppleConvergedIPCBBControl
        # (416 KiB ROX; +0x100 rosetta, +0x1000 sysv_shm, +0x2000 arm64_emu_fhm + DotProd,
        # +0x3000 volfs, +0x4000 arm64_emu_ext) and register in _allocated_caves so kextport
        # skips these pages cleanly while freeing com.apple.kernel.__TEXT_EXEC slack.
        ext_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x4000 + 15) & ~15
        fk._allocated_caves.append((ext_va, ext_va + ext_budget))
        ext_expected: bytes | None = None
    else:
        ext_va = fk.allocate_exec_cave(ext_budget, align=16, near_va=code_va)
        ext_expected = b"\x00" * ext_budget
    user_atomics = _find_user_atomics(fk)
    ext_code, ext_syms, ext_bss = compile_cave(
        ext_src,
        code_va=ext_va,
        data_va=data_va + bss_sz,
        externals={
            "copyin": copyin_va,
            **user_atomics,
            "ml_sign_thread_state": externals["ml_sign_thread_state"],
            "jit_patch_insn": syms["jit_patch_insn"],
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
        expected=ext_expected[: len(ext_code)] if ext_expected is not None else None,
        note=f"Compiled {ext_src.name} ({len(ext_code)} B code, FEAT_FRINTTS/SHA512/LRCPC2)",
    )
    # 9b. Bare-metal EL0_64_SYNC fast path (FEAT_LRCPC2 + FEAT_FlagM/FlagM2) &
    #     native hardware-NEON acceleration kernels in +0x7000..+0x9FFF gap of AppleConvergedIPCBBControl
    def _decode_adrp_add(va: int) -> int:
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F000000) != 0x90000000 or (w1 & 0xFFC00000) != 0x91000000:
            raise LookupError(f"Expected adrp+add at {va:#x}: {w0:#x} {w1:#x}")
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return ((va & ~0xFFF) + (imm << 12)) + ((w1 >> 10) & 0xFFF)

    def _decode_adrp_ldr64(va: int) -> int:
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (w0 & 0x9F000000) != 0x90000000 or (w1 & 0xFFC00000) != 0xF9400000:
            raise LookupError(f"Expected adrp+ldr64 at {va:#x}: {w0:#x} {w1:#x}")
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return ((va & ~0xFFF) + (imm << 12)) + (((w1 >> 10) & 0xFFF) * 8)

    el0_fast_src = cave_src.parent / "arm64_el0_fast_cave.c"
    el0_fast_budget = 0x800
    el0_sync_va = fleh_sync_va = ptov_table_va = None
    try:
        p_str = fk.find_cstring(b"phystokv", "com.apple.kernel")
        for xr in fk.find_adrp_add_xrefs(p_str, "com.apple.kernel"):
            for va in range(xr - 0x80, xr, 4):
                if (
                    fk.read_u32(va + 8) == 0xEB090009
                    and fk.read_u32(va + 0x24) == 0x8B090100
                    and fk.read_u32(va + 0x28) == 0xD65F03C0
                ):
                    # Scan forward from ml_static_ptovirt entry to hit ptov_table[0] first:
                    #   adrp x8, page ; ldr x10, [x8, #off+16] ; cbz x10, ... ; adrp x8, page ; add x8, x8, #off
                    for back in range(0x200, 0x3C, -4):
                        pv = va - back
                        if (
                            (fk.read_u32(pv) & 0x9F00001F) == 0x90000008
                            and (fk.read_u32(pv + 4) & 0xFFC003FF) == 0xF940010A
                            and (fk.read_u32(pv + 8) & 0xFF00001F) == 0xB400000A
                            and (fk.read_u32(pv + 12) & 0x9F00001F) == 0x90000008
                            and (fk.read_u32(pv + 16) & 0xFFC003FF) == 0x91000108
                        ):
                            cand_len = _decode_adrp_ldr64(pv)
                            cand_tbl = _decode_adrp_add(pv + 12)
                            if cand_len == cand_tbl + 16:
                                ptov_table_va = cand_tbl
                                break
                    if ptov_table_va is not None:
                        break
            if ptov_table_va is not None:
                break
        te_k = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
        te_bytes = bytes(fk.buf[te_k.fileoff : te_k.fileoff + te_k.filesize])
        for off in range(8, len(te_bytes) - 4, 4):
            w_v = int.from_bytes(te_bytes[off : off + 4], "little")
            if (w_v & 0xFFFFFFE0) == 0xD518C000:
                rt = w_v & 31
                va = te_k.vmaddr + off
                for back in range(4, 24, 4):
                    w0 = fk.read_u32(va - back)
                    if (w0 & 0x9F00001F) == (0x90000000 | rt):
                        immlo = (w0 >> 29) & 3
                        immhi = (w0 >> 5) & 0x7FFFF
                        imm = (immhi << 2) | immlo
                        if imm & (1 << 20):
                            imm -= 1 << 21
                        vbar = ((va - back) & ~0xFFF) + (imm << 12)
                        cand = vbar + 0x400
                        bw = fk.read_u32(cand)
                        if (bw & 0xFC000000) == 0x14000000:
                            disp = bw & 0x03FFFFFF
                            if disp & (1 << 25):
                                disp -= 1 << 26
                            tgt = cand + disp * 4
                            if tgt != cand and fk.read_u32(tgt) == 0xA9BF07E0 and fk.read_u32(tgt + 4) == 0xD5381000:
                                el0_sync_va, fleh_sync_va = cand, tgt
                                break
                if el0_sync_va is not None:
                    break
    except LookupError:
        pass

    if (
        el0_fast_src.exists()
        and el0_sync_va is not None
        and fleh_sync_va is not None
        and ptov_table_va is not None
    ):
        if bb is not None and "__TEXT_EXEC" in bb.segments:
            el0_fast_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x7000 + 15) & ~15
            fk._allocated_caves.append((el0_fast_va, el0_fast_va + el0_fast_budget))
            el0_fast_expected: bytes | None = None
        else:
            el0_fast_va = fk.allocate_exec_cave(el0_fast_budget, align=16, near_va=code_va)
            el0_fast_expected = b"\x00" * el0_fast_budget
        el0_fast_code, el0_fast_syms, el0_fast_bss = compile_cave(
            el0_fast_src,
            code_va=el0_fast_va,
            data_va=data_va + bss_sz,
            externals={
                "fleh_synchronous_orig": fleh_sync_va,
                "ptov_table_sym": ptov_table_va,
            },
        )
        if len(el0_fast_code) > el0_fast_budget or el0_fast_bss != 0:
            raise RuntimeError(
                f"EL0 fast cave exceeded budget: code={len(el0_fast_code):#x}, bss={el0_fast_bss:#x}"
            )
        fk.patch_bytes(
            "cave.arm64_el0_fast_code",
            el0_fast_va,
            el0_fast_code,
            expected=el0_fast_expected[: len(el0_fast_code)] if el0_fast_expected is not None else None,
            note=f"Compiled {el0_fast_src.name} ({len(el0_fast_code)} B code, bare-metal EL0_64_SYNC LRCPC2/FlagM)",
        )
        fk.patch_u32(
            "arm64.el0_64_sync_fast_path",
            el0_sync_va,
            fk.encode_b(el0_sync_va, el0_fast_syms["el0_64_sync_fast"]),
            expected_insn=fk.read_u32(el0_sync_va),
            note=f"Bare-metal EL0_64_SYNC fast path (LDAPUR*/STLUR*/FlagM) -> {el0_fast_syms['el0_64_sync_fast']:#x}",
        )

    dbt_src = cave_src.parent / "arm64_dbt_cave.c"
    dbt_budget = 0x2800
    dbt_syms: dict[str, int] = {}
    dbt_req = (
        "_current_task", "_current_proc", "_proc_pid", "_proc_pidversion", "_get_task_map",
        "_mach_vm_allocate", "_mach_vm_deallocate", "_mach_vm_protect",
        "_task_suspend_internal", "_task_resume_internal", "_kalloc_data",
    )
    dbt_sm: dict[str, int] = {}
    if fk.source_path:
        try:
            import json as _json
            _sym_p = resolve_symmap_path(fk.source_path)
            if _sym_p.is_file():
                _sm = _json.loads(_sym_p.read_text())
                dbt_sm = _sm.get("symbols", _sm)
        except Exception:
            dbt_sm = {}
    if dbt_src.exists() and ptov_table_va is not None and all(k in dbt_sm for k in dbt_req):
        if bb is not None and "__TEXT_EXEC" in bb.segments:
            dbt_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x7800 + 15) & ~15
            fk._allocated_caves.append((dbt_va, dbt_va + dbt_budget))
            dbt_expected: bytes | None = None
        else:
            dbt_va = fk.allocate_exec_cave(dbt_budget, align=16, near_va=code_va)
            dbt_expected = b"\x00" * dbt_budget
        dbt_data_va = (data_va + bss_sz + 15) & ~15
        dbt_code, dbt_syms, dbt_bss = compile_cave(
            dbt_src,
            code_va=dbt_va,
            data_va=dbt_data_va,
            externals={
                "current_task": dbt_sm["_current_task"],
                "current_proc": dbt_sm["_current_proc"],
                "proc_pid": dbt_sm["_proc_pid"],
                "proc_pidversion": dbt_sm["_proc_pidversion"],
                "get_task_map": dbt_sm["_get_task_map"],
                "mach_vm_allocate": dbt_sm["_mach_vm_allocate"],
                "mach_vm_deallocate": dbt_sm["_mach_vm_deallocate"],
                "mach_vm_protect": dbt_sm["_mach_vm_protect"],
                "task_suspend_internal": dbt_sm["_task_suspend_internal"],
                "task_resume_internal": dbt_sm["_task_resume_internal"],
                "kalloc_data": dbt_sm["_kalloc_data"],
                "copyin": copyin_va,
                "copyout": copyout_va,
                "ptov_table_sym": ptov_table_va,
            },
            extra_cflags=["-Os"],
        )
        if len(dbt_code) > dbt_budget or (dbt_data_va + dbt_bss) > (data_va + data_budget):
            raise RuntimeError(
                f"ARM64 DBT cave exceeded budget: code={len(dbt_code):#x}/{dbt_budget:#x}, bss={dbt_bss:#x}"
            )
        bss_sz = (dbt_data_va + dbt_bss) - data_va
        fk.patch_bytes(
            "cave.arm64_dbt_code",
            dbt_va,
            dbt_code,
            expected=dbt_expected[: len(dbt_code)] if dbt_expected is not None else None,
            note=f"Compiled {dbt_src.name} ({len(dbt_code)} B code, {dbt_bss} B bss, universal ARMv8.4+->v8.3 DBT)",
        )
    else:
        raise RuntimeError(
            f"ARM64 DBT missing prerequisites: src={dbt_src.exists()}, ptov={ptov_table_va}, "
            f"missing_syms={[k for k in dbt_req if k not in dbt_sm]}"
        )

    fhm_src = cave_src.parent / "arm64_emu_fhm_cave.c"
    fhm_budget = 0x6000
    if bb is not None and "__TEXT_EXEC" in bb.segments:
        # Place at +0xF000 of zero-rdep cellular baseband kext AppleConvergedIPCBBControl
        # (416 KiB ROX; +0x1000 sysv_shm, +0x3000 volfs, +0x4000 arm64_emu_ext,
        # +0x5000 xml_ent, +0x7000 arm64_el0_fast, +0x7800 arm64_dbt,
        # +0xA000 nullfs_nvram, +0xB000 rosetta, +0xF000..+0x14fff arm64_emu_fhm)
        # and register in _allocated_caves so kextport skips these pages cleanly.
        fhm_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0xF000 + 15) & ~15
        fk._allocated_caves.append((fhm_va, fhm_va + fhm_budget))
        fhm_expected: bytes | None = None
    else:
        fhm_va = fk.allocate_exec_cave(fhm_budget, align=16, near_va=code_va)
        fhm_expected = b"\x00" * fhm_budget
    fhm_code, fhm_syms, fhm_bss = compile_cave(
        fhm_src,
        code_va=fhm_va,
        data_va=data_va + bss_sz,
        externals={
            "copyin": copyin_va,
            "copyout": copyout_va,
            **user_atomics,
            "ml_sign_thread_state": externals["ml_sign_thread_state"],
            "sleh_undef_prev_trampoline": ext_syms["arm64_emu_ext_trampoline"],
            "sleh_sync_clean_exit": externals["sleh_sync_clean_exit"],
            "arm64_dbt_try_translate": dbt_syms["arm64_dbt_try_translate"],
            "ptov_table_sym": ptov_table_va,
        },
        extra_cflags=["-O2"],
    )
    if len(fhm_code) > fhm_budget or fhm_bss != 0:
        raise RuntimeError(f"FHM emu cave exceeded budget: code={len(fhm_code):#x}, bss={fhm_bss:#x}")
    fk.patch_bytes(
        "cave.arm64_emu_fhm_code",
        fhm_va,
        fhm_code,
        expected=fhm_expected[: len(fhm_code)] if fhm_expected is not None else None,
        note=f"Compiled {fhm_src.name} ({len(fhm_code)} B code, FEAT_FHM)",
    )
    fk.patch_u32(
        "arm64.emulate_armv84_ec0",
        sleh["undef_bl_va"],
        fk.encode_b(sleh["undef_bl_va"], fhm_syms["arm64_emu_fhm_trampoline"], link=True),
        expected_insn=fk.read_u32(sleh["undef_bl_va"]),
        note=f"Emulate ARMv8.4/v8.5/v8.6 EL0 EC=0x00 traps (fhm -> ext -> main) -> {fhm_syms['arm64_emu_fhm_trampoline']:#x}",
    )
    fk.patch_u32(
        "arm64.emulate_armv84_ec18",
        sleh["msr_el0_va"],
        fk.encode_b(sleh["msr_el0_va"], syms["sleh_msr_trap_trampoline"]),
        expected_insn=0xF9408660,  # ldr x0, [x19, #0x108]
        note=f"Emulate ARMv8.4/v8.5/v8.6 EL0 EC=0x18 MSR/MRS traps + log unhandled SIGILL -> {syms['sleh_msr_trap_trampoline']:#x}",
    )
    import os

    diag_hooks = os.environ.get("MACOSONIPAD_DIAG_HOOKS", "0") == "1"
    if diag_hooks:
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
    # Initialize _audit_default_se with macOS INITIAL_ASID (100000) & AU_SESSION_FLAG_IS_INITIAL (1)
    # so even early kernel/root daemons that never call setaudit_addr have a valid BSM session ID.
    fk.patch_bytes(
        "bsd.audit_default_se_initial_asid",
        audit_default_se_va + 0x24,
        struct.pack("<IQ", 100000, 1),
        expected=struct.pack("<IQ", 0, 0),
        note="Seed _audit_default_se with INITIAL_ASID=100000 & AU_SESSION_FLAG_IS_INITIAL=1 for real CONFIG_AUDIT ucred parity",
    )

    # 14. Support PSPA_AU_SESSION (port_type == 2) in exec_handle_port_actions (launchctl asuser / posix_spawnattr_setauditsessionport_np)
    if pspa is not None:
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

    if diag_hooks and corpse_site is not None:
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

    # Locate the stack slot holding CoreTrust `ct_policy_flags` from the `ldr xR, [sp, #imm];
    # tst xR, xM` sequence right before `unsuitable CT policy` so we can promote genuine
    # Apple-signed macOS platform binaries (`CORETRUST_POLICY_MAC_PLATFORM_G2`, bit 20 = 0x100000,
    # intersection of intermediate OID 1.2.840.113635.100.6.2.20 [0x8000_0010_0000] and leaf OID
    # 1.2.840.113635.100.6.22 [0x0010_0008] — e.g. iOS Simulator Runtime `launchd_sim`,
    # `runningboardd`, `SpringBoard`, `backboardd`, `CoreSimulatorService`, and macOS Cryptex
    # binaries) to `CS_PLATFORM_BINARY` (0x04000000) in-kernel, matching macOS AMFI's `ct-platform`.
    ct_policy_sp_off = None
    for scan_va in range(xr - 0x30, xr - 0x10, 4):
        w_ldr = fk.read_u32(scan_va)
        w_tst = fk.read_u32(scan_va + 4)
        # ldr xR, [sp, #imm] (0xF94003E0) followed by tst xR, xM (0xEA00001F)
        if (w_ldr & 0xFFC003E0) == 0xF94003E0 and (w_tst & 0xFF20FC1F) == 0xEA00001F:
            rt = w_ldr & 0x1F
            rn = (w_tst >> 5) & 0x1F
            rm = (w_tst >> 16) & 0x1F
            if rt in (rn, rm):
                ct_policy_sp_off = ((w_ldr >> 10) & 0xFFF) * 8
                break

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
                # In bail_block (`IOLog(...); mov w23, #0; mov w19, #0; b exit`), set w19 = 1
                # and replace the 5 dead IOLog instructions at bail_block..bail_block+0x10 with
                # an inline `ct-platform` check (`if (ct_policy_flags & 0x8) *cs_flags |= CS_PLATFORM_BINARY`)
                # before falling through to `mov w23, #0; mov w19, #1; b exit`.
                w19_va = None
                for bva in range(bail_block, bail_block + 0x30, 4):
                    if fk.read_u32(bva) == 0x52800013:  # mov w19, #0
                        w19_va = bva
                        break
                if w19_va is not None:
                    target_va = (w19_va - 4) if fk.read_u32(w19_va - 4) == 0x52800017 else bail_block
                    # Extract cs_flags pointer register from preceding `str w8, [xR]` (va - 8)
                    w_str = fk.read_u32(va - 8)
                    csflags_reg = ((w_str >> 5) & 0x1F) if (w_str & 0xFFFFFC1F) == 0xB9000008 else None
                    if ct_policy_sp_off is not None and csflags_reg is not None and target_va - bail_block == 0x14:
                        fk.patch_u32(
                            "amfi.adhoc_skip_amfid",
                            va,
                            fk.encode_b(va, bail_block),
                            expected_insn=w_tbz,
                            note=f"Skip amfid IPC -> inline ct-platform check @ {bail_block:#x}",
                        )
                        fk.patch_u32(
                            "amfi.ct_platform_ldr_policy",
                            bail_block + 0x00,
                            0xF94003E9 | ((ct_policy_sp_off // 8) << 10),  # ldr x9, [sp, #ct_off]
                            expected_insn=fk.read_u32(bail_block + 0x00),
                            note=f"Load CoreTrust policy flags from [sp, #{ct_policy_sp_off:#x}]",
                        )
                        fk.patch_u32(
                            "amfi.ct_platform_tbz",
                            bail_block + 0x04,
                            0x36A00089,  # tbz w9, #20, +0x10 (-> target_va)
                            expected_insn=fk.read_u32(bail_block + 0x04),
                            note="Skip CS_PLATFORM_BINARY unless CORETRUST_POLICY_MAC_PLATFORM_G2 (bit 20, 0x100000) is set",
                        )
                        fk.patch_u32(
                            "amfi.ct_platform_ldr_csflags",
                            bail_block + 0x08,
                            0xB9400008 | (csflags_reg << 5),  # ldr w8, [x<csflags_reg>]
                            expected_insn=fk.read_u32(bail_block + 0x08),
                            note=f"Load *cs_flags from [x{csflags_reg}]",
                        )
                        fk.patch_u32(
                            "amfi.ct_platform_orr",
                            bail_block + 0x0C,
                            0x32060108,  # orr w8, w8, #0x4000000 (CS_PLATFORM_BINARY)
                            expected_insn=fk.read_u32(bail_block + 0x0C),
                            note="Set CS_PLATFORM_BINARY (0x04000000) for Apple macOS Software Signing binaries",
                        )
                        fk.patch_u32(
                            "amfi.ct_platform_str_csflags",
                            bail_block + 0x10,
                            0xB9000008 | (csflags_reg << 5),  # str w8, [x<csflags_reg>]
                            expected_insn=fk.read_u32(bail_block + 0x10),
                            note=f"Store updated *cs_flags to [x{csflags_reg}]",
                        )
                    else:
                        fk.patch_u32(
                            "amfi.adhoc_skip_amfid",
                            va,
                            fk.encode_b(va, target_va),
                            expected_insn=w_tbz,
                            note=f"Skip amfid IPC & misleading bail log for ad-hoc signed binaries -> {target_va:#x}",
                        )
                    fk.patch_u32(
                        "amfi.adhoc_accept_w19",
                        w19_va,
                        0x52800033,  # mov w19, #1
                        expected_insn=0x52800013,
                        note=f"Mark ad-hoc binary valid (w19=1) on kernel-side policy path @ {w19_va:#x}",
                    )
                    adhoc_skip_patched = True
                    break
                # older iPadOS (A12): bail_block branches to a tail-merged IOLog + `mov w24, #1; cbz x27, null_va`
                # where `w24 == 0` takes the CS_VALID accept path (`cbz w24, valid_va`) and `w22 = (x27 == NULL)`.
                tail_b_va = bail_block + 0x10
                w_tail_b = fk.read_u32(tail_b_va)
                if (w_tail_b & 0xFC000000) != 0x14000000:
                    raise LookupError(f"Could not find `mov w19, #0` or tail branch inside AMFI bail_block {bail_block:#x}")
                imm26 = w_tail_b & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                tail_va = tail_b_va + (imm26 << 2)
                done_va = None
                for tva in range(tail_va, tail_va + 0x60, 4):
                    if fk.read_u32(tva) == 0x52800038 and (fk.read_u32(tva + 4) & 0xFF00001F) == 0xB400001B:
                        w_cbz = fk.read_u32(tva + 4)
                        d19 = (w_cbz >> 5) & 0x7FFFF
                        if d19 & (1 << 18):
                            d19 -= 1 << 19
                        null_va = (tva + 4) + (d19 << 2)
                        if fk.read_u32(null_va) == 0x52800036 and (fk.read_u32(null_va + 4) & 0xFC000000) == 0x14000000:
                            w_done_b = fk.read_u32(null_va + 4)
                            d26 = w_done_b & 0x03FFFFFF
                            if d26 & (1 << 25):
                                d26 -= 1 << 26
                            done_va = (null_va + 4) + (d26 << 2)
                            break
                if done_va is None:
                    raise LookupError(f"Could not resolve older XNU AMFI completion block from tail {tail_va:#x}")
                fk.patch_u32(
                    "amfi.adhoc_skip_amfid",
                    va,
                    fk.encode_b(va, bail_block),
                    expected_insn=w_tbz,
                    note=f"Skip amfid IPC for ad-hoc signed binaries (older XNU) -> {bail_block:#x}",
                )
                fk.patch_u32("amfi.adhoc_accept_0", bail_block + 0, 0x52800018, expected_insn=fk.read_u32(bail_block + 0), note="mov w24, #0 (valid)")
                fk.patch_u32("amfi.adhoc_accept_1", bail_block + 4, 0xF100037F, expected_insn=fk.read_u32(bail_block + 4), note="cmp x27, #0")
                fk.patch_u32("amfi.adhoc_accept_2", bail_block + 8, 0x1A9F17F6, expected_insn=fk.read_u32(bail_block + 8), note="cset w22, eq")
                fk.patch_u32("amfi.adhoc_accept_3", bail_block + 12, fk.encode_b(bail_block + 12, done_va), expected_insn=fk.read_u32(bail_block + 12), note=f"b completion {done_va:#x}")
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
    if not guard_hits and fk.read_u32(anchor + 0x24) == 0xD503237F:
        # older iPadOS (A12) predates the split proc_should_panic_on_guard/signal helpers
        # (exit1_internal starts directly at anchor+0x24); proc_exit (#1 above) covers all checks.
        return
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


def patch_iogpu_protected_content(fk: FilesetKernel) -> None:
    """Allow macOS WindowServer and Metal clients to wrap protected IOSurfaces in IOGPUFamily.

    In iPadOS `IOGPUDevice::initWithTask`, bit 1 (`#2`) of `this+0x40` is gated on the
    iPadOS-only `com.apple.private.ggdsw.GPUProcessProtectedContent` entitlement. macOS
    `WindowServer` has `com.apple.QuartzCore.secure-mode` and `com.apple.private.iosurfaceinfo`
    but lacks this iPadOS-only entitlement, causing `IOGPUResource::newResourceWithIOSurface`
    (and the other protected resource constructors) to reject protected `&w4a` (`BGRA10_XR`)
    DolbyVision/HDR surfaces from `TV.app`/`Music.app` and abort `WindowServer` in
    `WSCompositeDestinationCreateWithMetalTexture`.

    In `IOGPUDevice::initWithTask`:
        adrp  x1, "com.apple.private.ggdsw.GPUProcessProtectedContent"
        add   x1, x1, #...
        blraa x8, x9
        ldrb  w8, [x19, #0x40]
        cmp   w0, #0
        mov   w9, #2
        csel  w9, w9, wzr, ne       -> nop (keep w9 = #2)
        and   w8, w8, #0xfffffffd
        orr   w8, w8, w9
        strb  w8, [x19, #0x40]
    """
    bid = "com.apple.iokit.IOGPUFamily"
    if bid not in fk.entries:
        return
    sva = fk.find_cstring(b"com.apple.private.ggdsw.GPUProcessProtectedContent\x00", bid)
    xrefs = fk.find_adrp_add_xrefs(sva, bid)
    if len(xrefs) != 1:
        raise LookupError(f"IOGPUFamily GPUProcessProtectedContent: expected 1 xref, got {len(xrefs)}")
    xref = xrefs[0]
    for off in range(8, 48, 4):
        va = xref + off
        insn = fk.read_u32(va)
        # csel wD, wD, wzr, ne: 0x1a9f1000 | (rd << 5) | rd
        if (insn & 0xFFFFFC00) == 0x1A9F1000:
            rd = insn & 0x1F
            rn = (insn >> 5) & 0x1F
            prev = fk.read_u32(va - 4)
            if rd == rn and prev == (0x52800040 | rd):  # mov wD, #2
                fk.patch_u32(
                    "iokit.iogpu_protected_content",
                    va,
                    0xD503201F,  # nop
                    expected_insn=insn,
                    note="IOGPUDevice::initWithTask: grant protected IOSurface access without iPadOS-only GPUProcessProtectedContent entitlement",
                )
                return
    raise LookupError(f"IOGPUDevice::initWithTask: could not find mov #2 + csel ne after {xref:#x}")


def patch_iogpu_background_priority(fk: FilesetKernel) -> None:
    """Let programs in the background draw with low priority, as on macOS.

    runningboardd marks most helpers as background for the GPU on both systems: the panes of System
    Settings, widgets, com.apple.WebKit.GPU for a page that is not visible. macOS runs their work with
    low priority, iPadOS refuses it ("Insufficient Permission (to submit GPU work from background)"),
    so charts in Settings > Battery and Storage and WebGL in such a page stayed blank.
    The drivers differ in two constants only, the background priority of a new command queue and of a
    query without a queue: 2 (low) on macOS, 3 (not allowed) on iPadOS.

    IOGPUCommandQueue::init:
        ldr   w8, [args, #0x400]
        str   w8, [queue, #0x450]     -> str   x8, [queue, #0x450]  ; clears #0x454 as well
        str   wzr, [queue, #0x454]    -> mov   w8, #2
        mov   wN, #1
        str   wN, [queue, #0x444]
        movi  v0.2s, #3               -> movk  x8, #3, lsl #32
        str   d0, [queue, #0x448]     -> str   x8, [queue, #0x448]  ; background 2, current 3 (unset)
    IOGPUDeviceUserClient::t_check_background_app_role:
        mov   w3, #1
        mov   w4, #3                  -> mov   w4, #2
        bl    IOGPUDevice::checkBackgroundAppRoleAllowed
    """
    bid = "com.apple.iokit.IOGPUFamily"
    if bid not in fk.entries:
        return
    seg = fk.entries[bid].segments["__TEXT_EXEC"]
    inits, checks = [], []
    for va in range(seg.vmaddr + 20, seg.vmaddr + seg.filesize - 8, 4):
        w = fk.read_u32(va)
        if w == 0x0F000460:  # movi v0.2s, #3
            i = [fk.read_u32(va + 4 * k) for k in range(-5, 2)]
            queue, one = i[1] & 0x3E0, i[3] & 0x1F
            if (
                (i[0] & 0xFFFFFC1F) == 0xB9440008
                and i[1] == 0xB9045008 | queue
                and i[2] == 0xB904541F | queue
                and i[3] == 0x52800020 | one
                and i[4] == 0xB9044400 | queue | one
                and i[6] == 0xFD022400 | queue
                and one != 8
            ):
                inits.append((va, queue))
        elif w == 0x52800023 and fk.read_u32(va + 4) == 0x52800064 and fk.read_u32(va + 8) >> 26 == 0x25:
            checks.append(va + 4)
    if len(inits) != 1 or len(checks) != 1:
        raise LookupError(
            f"IOGPUFamily background priority: expected 1 queue init and 1 query, got {len(inits)} and {len(checks)}"
        )
    va, queue = inits[0]
    note = "IOGPUCommandQueue::init: background priority low (2) like macOS instead of not allowed (3)"
    for n, (site, old, insn) in enumerate(
        (
            (va - 16, 0xB9045008 | queue, 0xF9022808 | queue),  # str x8, [queue, #0x450]
            (va - 12, 0xB904541F | queue, 0x52800048),  # mov w8, #2
            (va, 0x0F000460, 0xF2C00068),  # movk x8, #3, lsl #32
            (va + 4, 0xFD022400 | queue, 0xF9022408 | queue),  # str x8, [queue, #0x448]
        )
    ):
        fk.patch_u32(f"iokit.iogpu_background_priority_{n}", site, insn, expected_insn=old, note=note)
    fk.patch_u32(
        "iokit.iogpu_background_query",
        checks[0],
        0x52800044,  # mov w4, #2
        expected_insn=0x52800064,
        note="IOGPUDeviceUserClient::t_check_background_app_role: allow GPU work in the background like macOS",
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


def patch_dext_virtual_devices(fk: FilesetKernel) -> None:
    """Let drivers of other developers run without hardware, as on macOS.

    IOService::startCandidate() of iPadOS ends every third-party DriverKit driver that belongs to IOResources or
    IOUserResources: virtual keyboards and mice, virtual sound and network devices.
    """
    kernel = "com.apple.kernel"
    refusal_va = fk.find_cstring(b"Third party driver may only match real hardware\x00", kernel)
    refs = fk.find_adrp_add_xrefs(refusal_va, kernel)
    if len(refs) != 1:
        raise LookupError(f"Expected 1 refusal of virtual drivers, found {len(refs)}")

    def target(va: int) -> int | None:
        w = fk.read_u32(va)
        if w & 0xFF00001F != 0x54000000:  # b.eq
            return None
        disp = (w >> 5) & 0x7FFFF
        return va + 4 * (disp - (1 << 19) if disp & (1 << 18) else disp)

    hits = [
        (va, t) for va in range(refs[0] - 0x200, refs[0], 4) if (t := target(va)) and refs[0] - 0x40 <= t <= refs[0]
    ]
    if len(hits) != 2 or hits[0][1] != hits[1][1]:
        raise LookupError(f"Expected 2 branches to the refusal of virtual drivers, found {len(hits)}")
    for name, (va, _) in zip(("resources", "user_resources"), hits):
        fk.patch_u32(
            f"iokit.dext_virtual_{name}",
            va,
            NOP,
            expected_insn=fk.read_u32(va),
            note="Third-party drivers may match IOResources and IOUserResources",
        )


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
            if (w_cbz & 0xFF00001F) == 0x34000000 and (fk.read_u32(cbz_va + 4) & 0xFFFFFFE0) == 0x52980140:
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
    try:
        sva = fk.find_cstring(b'"SEP is being asked to sleep, but was never booted." @%s:%d\x00', sep)
    except LookupError:
        return  # older iPadOS (A12) AppleSEPManager does not have this sleep panic assert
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


def _find_iocpu_sleep_sites(fk: FilesetKernel) -> dict[str, int]:
    """Find in IOCPUSleepKernel() what kernel_caves/s2idle_cave.c needs.

    The function logs trace point 0x19 as the last step before the boot CPU goes to sleep and 0x23 as the first one
    after it. The step before 0x19 is console_suspend(), where a second try has to begin.
    """
    te = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    code = bytes(fk.buf[te.fileoff : te.fileoff + te.filesize])

    def bl_target(va: int) -> int | None:
        w = fk.read_u32(va)
        if (w & 0xFC000000) != 0x94000000:
            return None
        imm26 = w & 0x03FFFFFF
        return va + ((imm26 ^ (1 << 25)) - (1 << 25)) * 4

    hits: list[tuple[int, int, int]] = []
    mov_19 = struct.pack("<I", 0x52800321)  # mov w1, #0x19
    pos = code.find(mov_19)
    while pos >= 0:
        va = te.vmaddr + pos
        trace_point = bl_target(va + 4) if pos % 4 == 0 else None
        if trace_point is not None:
            for d in range(8, 0x200, 4):
                if fk.read_u32(va + d) == 0x52800461 and bl_target(va + d + 4) == trace_point:  # mov w1, #0x23
                    hits.append((va, va + d, trace_point))
                    break
        pos = code.find(mov_19, pos + 1)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 IOCPUSleepKernel with trace points 0x19 and 0x23, got {len(hits)}")
    before, after, trace_point = hits[0]

    # adrp xN; mov w8, #1; strb w8, [xN, #imm]; mov w0, #0; bl console_suspend; mov x0, x19; mov w1, #0x19
    lead = [fk.read_u32(before - 0x18 + 4 * i) for i in range(6)]
    if not (
        (lead[0] & 0x9F000000) == 0x90000000
        and lead[1] == 0x52800028
        and (lead[2] & 0xFFC0001F) == 0x39000008
        and ((lead[2] >> 5) & 0x1F) == (lead[0] & 0x1F)
        and lead[3] == 0x52800000
        and (lead[4] & 0xFC000000) == 0x94000000
        and lead[5] == 0xAA1303E0
    ):
        raise LookupError(f"Unexpected code before trace point 0x19 at {before:#x}")

    # A second try jumps back to this place, so everything it needs must still be in registers that calls preserve.
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    for va in range(before + 8, after + 8, 4):
        ins = next(md.disasm(fk.read_bytes(va, 4), va), None)
        written = {ins.reg_name(r) for r in ins.regs_access()[1]} if ins else {"?"}
        if ins is None or written & ({f"{c}{n}" for c in "wx" for n in range(19, 30)} | {"fp", "sp"}):
            raise LookupError(f"IOCPUSleepKernel changes {sorted(written)} at {va:#x} while the boot CPU sleeps")

    # ml_set_is_quiescing(false): adrp xM; str wzr, [xM, #imm]; dmb ish
    is_quiescing = None
    for va in range(after - 0x40, after, 4):
        w0, w1 = fk.read_u32(va), fk.read_u32(va + 4)
        if (
            (w0 & 0x9F000000) == 0x90000000
            and (w1 & 0xFFC0001F) == 0xB900001F
            and ((w1 >> 5) & 0x1F) == (w0 & 0x1F)
            and fk.read_u32(va + 8) == 0xD5033BBF
        ):
            imm21 = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            is_quiescing = (va & ~0xFFF) + (((imm21 ^ (1 << 20)) - (1 << 20)) << 12) + ((w1 >> 10) & 0xFFF) * 4
            break
    if is_quiescing is None:
        raise LookupError(f"Could not locate ml_set_is_quiescing(false) before {after:#x}")

    # IOLog and a text with two numbers. log show knows only the texts that the kernel has already.
    calls = []
    for text in (b"PMRD: component trace point 0x%02x data 0x%08x\n\x00", b"gIOLastWakeAbsTime: %lld\n\x00"):
        text_va = fk.find_cstring(text, "com.apple.kernel")
        xrefs = fk.find_adrp_add_xrefs(text_va, "com.apple.kernel")
        calls.append((text_va, bl_target(xrefs[0] + 8) if xrefs else None))
    if calls[0][1] is None or calls[0][1] != calls[1][1]:
        raise LookupError(f"Could not locate IOLog, got {calls}")

    # In IOLog: os_log_with_args(OS_LOG_DEFAULT, 0, text, values, caller), as
    # adrp x0; add x0, x0, #imm; mov w1, #0; mov x2, x19; bl os_log_with_args
    os_logs = []
    for va in range(calls[0][1], calls[0][1] + 0x100, 4):
        w = [fk.read_u32(va + 4 * i) for i in range(4)]
        if (
            (w[0] & 0x9F00001F) == 0x90000000
            and (w[1] & 0xFFC003FF) == 0x91000000
            and w[2] == 0x52800001
            and w[3] == 0xAA1303E2
            and bl_target(va + 16) is not None
        ):
            imm21 = (((w[0] >> 5) & 0x7FFFF) << 2) | ((w[0] >> 29) & 3)
            page = (va & ~0xFFF) + (((imm21 ^ (1 << 20)) - (1 << 20)) << 12)
            os_logs.append((page + ((w[1] >> 10) & 0xFFF), bl_target(va + 16)))
    if len(os_logs) != 1:
        raise LookupError(f"Expected 1 call of os_log_with_args in IOLog {calls[0][1]:#x}, got {len(os_logs)}")

    return {
        "before_sleep_bl": before + 4,
        "after_sleep_bl": after + 4,
        "k_trace_point": trace_point,
        "k_sleep_boot_cpu": before - 0x18,
        "k_is_quiescing": is_quiescing,
        "k_os_log_default": os_logs[0][0],
        "k_os_log_with_args": os_logs[0][1],
        "k_component_fmt": calls[0][0],
    }


def patch_s2idle_sleep(fk: FilesetKernel, cave_dir: Path) -> None:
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
         - Masks the mailbox IRQs of AOP, whose messages must not end the sleep. The IRQ numbers in the code are
           those of T8027 (A12X, A12Z); for A12 and A13 compare them with the device tree first.
         - Loops in `dsb sy; isb; wfi` until AIC asserts an IRQ/FIQ in `ISR_EL1`
           (Power button / Lid / SMC / Magic Keyboard wake event).
         - Re-arms `sleep_barrier=1`, clears `CPU_SLEEPING` (`0x800`), calls
           `timer_resync_deadlines()`, re-enables `CNTV_CTL_EL0=1`/`CNTP_CTL_EL0=2`,
           and branches to XNU's `Load_context` to resume `cpu_sleep` cleanly.
      2. Symmetrically NOP `bl IOPlatformActiveAction` in `AppleARMCPU::initCPU`.
      3. Around that, in `IOCPUSleepKernel` (kernel_caves/s2idle_cave.c): wait until late interrupts are handled, and
         sleep again if one of them ended the sleep at once. The kernel log names the interrupt that ended a sleep.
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
    if fk.read_u32(ml_stub_va) == 0xD503237F:  # direct tail-branch to ml_arm_sleep (pacibsp)
        ml_arm_sleep_va = ml_stub_va
    else:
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

    # Helpers that keep late interrupts from ending the sleep. A kernel that looks different sleeps without them.
    helpers: dict[str, int] = {}
    try:
        sites = _find_iocpu_sleep_sites(fk)
    except LookupError as e:
        print(f"  WARNING: s2idle without s2idle_cave.c, late interrupts can end the sleep at once: {e}")
    else:
        helper_src = cave_dir / "s2idle_cave.c"
        helper_budget, helper_bss_budget = 0x400, 0x140
        helper_va = fk.allocate_exec_cave(helper_budget, align=16, near_va=quiesce_bl_va)
        helper_code, helpers, helper_bss = compile_cave(
            helper_src,
            code_va=helper_va,
            data_va=fk.allocate_data_cave(helper_bss_budget, align=16),
            externals={
                "k_aic_base": aic_base_slot_va,
                **{k: v for k, v in sites.items() if k.startswith("k_")},
            },
        )
        if len(helper_code) > helper_budget or helper_bss > helper_bss_budget:
            raise RuntimeError(f"s2idle_cave exceeded budget: code={len(helper_code):#x}, bss={helper_bss:#x}")
        fk.patch_bytes(
            "pm.s2idle_helpers",
            helper_va,
            helper_code,
            expected=b"\x00" * len(helper_code),
            note=f"Compiled {helper_src.name} ({len(helper_code)} B code)",
        )
        for name, site, target, note in (
            ("settle", "before_sleep_bl", "s2idle_settle", "let the drivers take late interrupts before the sleep"),
            ("woke", "after_sleep_bl", "s2idle_woke", "log what ended the sleep, sleep again if it ended at once"),
        ):
            fk.patch_u32(
                f"pm.s2idle_{name}_hook",
                sites[site],
                fk.encode_b(sites[site], helpers[target], link=True),
                expected_insn=fk.encode_b(sites[site], sites["k_trace_point"], link=True),
                note=f"IOCPUSleepKernel: {note}",
            )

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

    # Note which interrupt it was and how long the sleep lasted, before the masks change
    if helpers:
        emit(0xAA0B03E0)                 # mov x0, x11
        emit(fk.encode_b(cur_pc(), helpers["s2idle_after"], link=True))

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
        # Scan backward from first xref for `ldrb w8, [x19, #imm]; tbz w8, #0, <fallthrough>`
        # (#0xd6 on iOS newer XNU, #0xd5 on iOS older XNU)
        pmu_sleep_tbz = None
        pmu_flag_ldrb = None
        for d in range(8, 0x90, 4):
            va = smc_sleep_xrefs[0] - d
            w_ld = fk.read_u32(va)
            if (w_ld & 0xFFC003FF) == 0x39400268 and (fk.read_u32(va + 4) & 0xFFF8001F) == 0x36000008:
                pmu_flag_ldrb = w_ld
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
            if fk.read_u32(va) == pmu_flag_ldrb and (fk.read_u32(va + 4) & 0xFFF8001F) == 0x36000008:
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
                and (fk.read_u32(va + 0x28) == 0xF84B8E08 or fk.read_u32(va + 0x2C) == 0xF84B8E08)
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
            # Sleep @ va: `ldr x0, [x19, #imm]; ... mov w1, #1; bl _lockBus; mov w21, #0; str xzr, [x19, #imm]; b ret;`
            # Wake @ va+0x150: `ldr x0, [x19, #imm]` (unlocks bus + unlocks mutex + re-enables IRQ)
            # (ivars are #0x148/#0x170/#0x158 on iOS newer XNU, #0x140/#0x168/#0x150 on iOS older XNU)
            w_slp = fk.read_u32(va)
            w_wak = fk.read_u32(va + 0x150)
            if (
                (w_slp & 0xFFC003FF) == 0xF9400260        # ldr x0, [x19, #imm] (Sleep start)
                and fk.read_u32(va + 0x28) == 0x52800021  # mov w1, #1
                and fk.read_u32(va + 0x30) == 0x52800015  # mov w21, #0
                and (fk.read_u32(va + 0x34) & 0xFFC003FF) == 0xF900027F  # str xzr, [x19, #imm]
                and (w_wak & 0xFFC003FF) == 0xF9400260    # ldr x0, [x19, #imm] (Wake start)
            ):
                sp_hits.append((va, va + 0x30, va + 0x150))
        if len(sp_hits) != 1:
            raise LookupError(f"Expected 1 AppleDialogSPMIPMU Sleep/Wake site, got {len(sp_hits)}")
        sp_sleep, sp_ok, sp_wake = sp_hits[0]
        fk.patch_u32(
            "pm.s2idle_spmipmu_skip_sleep",
            sp_sleep,
            fk.encode_b(sp_sleep, sp_ok),
            expected_insn=fk.read_u32(sp_sleep),
            note=f"AppleDialogSPMIPMU(Sleep): skip PMU IRQ disable & _lockBus(1) -> b {sp_ok:#x}",
        )
        fk.patch_u32(
            "pm.s2idle_spmipmu_skip_wake",
            sp_wake,
            fk.encode_b(sp_wake, sp_ok),
            expected_insn=fk.read_u32(sp_wake),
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
        sc_beq_va = None
        if sc_sleep_va is not None:
            # Scan backward from sc_sleep_va for `b.eq sc_sleep_va` and the Wake `b.ne <super_va>` 20 bytes later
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
        elif smc_id in fk.entries:
            # Fallback (iOS older XNU): match gIOPlatformSleepActionKey GOT xref directly -> b.eq (+16), b.ne (+36)
            sc_sym_hits: list[int] = []
            for off in range(0, sc_te.filesize - 40, 4):
                va = sc_te.vmaddr + off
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
                if (
                    sym == sleep_sym_va
                    and (fk.read_u32(va + 16) & 0xFF00001F) == 0x54000000
                    and (fk.read_u32(va + 36) & 0xFF00001F) == 0x54000001
                ):
                    sc_sym_hits.append(va + 16)
            if len(sc_sym_hits) == 1:
                sc_beq_va = sc_sym_hits[0]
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
    # 1. ACMTRM::waitForSEPEndpoint (iOS 27+; absent on older iPadOS A12)
    try:
        sva = fk.find_cstring(b"waitForSEPEndpoint\x00", acm)
    except LookupError:
        sva = None
    if sva is not None:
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
        # older iPadOS (A12) predates the 30000ms "giving up" retry loop in waitForSEPEndpointOutsideACMCommandGate.
        try:
            fk.find_cstring(b"giving up", acm)
        except LookupError:
            return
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

    # 2. AppleHPM: AppleTCControllerType1::setupDPController (defense-in-depth; USB-C boards only)
    hpm = "com.apple.driver.AppleHPM"
    if hpm not in fk.entries:
        return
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


def patch_fsevent_unmount_no_wait(fk: FilesetKernel) -> None:
    """Unmount a volume at once, as the macOS kernel does.

    Before every unmount the iPadOS kernel tells the listeners of /dev/fsevents to let go of the volume and waits until
    all of them have answered, up to 10 s (fsevent_unmount). The fseventsd of macOS listens to everything, but has no
    answer to this event, so every eject took 10 s.
    """
    kernel = "com.apple.kernel"
    waits = fk.find_adrp_add_xrefs(fk.find_cstring(b"fsevent_unmount_pending\x00", kernel), kernel)
    if not waits:
        raise LookupError("fsevent_unmount does not wait for an answer")
    start = min(waits)
    while fk.read_u32(start) != 0xD503237F:  # pacibsp
        start -= 4
        if min(waits) - start > 0x800:
            raise LookupError("Could not find the start of fsevent_unmount")
    fk.patch_u32(
        "xnu.fsevent_unmount_no_wait",
        start,
        0xD65F03C0,  # ret
        expected_insn=0xD503237F,
        note="Do not ask fseventsd before an unmount, it never answers",
    )


def patch_lifs_no_vfs_setowner(fk: FilesetKernel) -> None:
    """NOP iPadOS-only vfs_setowner(mp, lmp->uid, lmp->gid) in lifs_mount.

    XNU's mount_common() initializes mp->mnt_fsowner = mp->mnt_fsgroup = KAUTH_UID_NONE
    (-101), which vnode_attr_handle_uid_and_gid() translates to UNKNOWNUID (99) for root
    and the caller's uid/gid (e.g. 501:20) when MNT_IGNORE_OWNERSHIP (noowners) is set.
    macOS lifs.kext does not import or call vfs_setowner. iPadOS lifs.kext
    compiles an #if TARGET_OS_IPHONE call to vfs_setowner(mp, uid, gid) using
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
    # Fileset linker on older XNU (A12) can direct-branch straight to vfs_setowner without a stub
    branch_targets = stub_vas | {so_hits[0]}
    call_sites: list[int] = []
    for sva in branch_targets:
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


def patch_lifs_xattr_flag(fk: FilesetKernel) -> None:
    """Keep the "._" files of exFAT and FAT volumes together with their files, as on macOS.

    These volumes cannot store extended attributes (tags, icons, resource forks), so the kernel puts them into a file
    "._name" and has to rename and delete it too. It does that only for file systems without VFS_TBLNATIVEXATTR. The
    lifs driver of iPadOS sets this flag unless vfs.generic.lifs.force_vfs_xattr_emulation is 1, and reads that when it
    is loaded, long before apfs_boot_util switches it on. The driver of macOS never sets the flag.
    """
    seg = fk.entries["com.apple.filesystems.lifs"].segments["__TEXT_EXEC"]
    old = (
        0x7100011F,  # cmp  w8, #0
        0x528C8528,  # mov  w8, #0x6429
        0x528C8D29,  # mov  w9, #0x6469           | VFS_TBLNATIVEXATTR
        0x1A880128,  # csel w8, w9, w8, eq
    )
    data = struct.pack("<4I", *old)
    pos = fk.buf.find(data, seg.fileoff, seg.fileoff + seg.filesize)
    if pos == -1 or fk.buf.find(data, pos + 4, seg.fileoff + seg.filesize) != -1:
        raise LookupError("Expected 1 choice of the flags of lifs")
    fk.patch_u32(
        "lifs.no_native_xattr",
        fk.off_to_va(pos) + 8,
        0x528C8529,  # mov w9, #0x6429
        expected_insn=old[2],
        note="exFAT and FAT have no extended attributes of their own: rename and delete the ._ files",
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
    reclaim_str_insn = 0xB9018BE8  # str w8, [sp, #0x188] on newer XNU (#0x158 on older XNU)
    for off in range(0, te.filesize - 0x20, 4):
        va = te.vmaddr + off
        # Anchor: `ldr x25, [sp, #imm]; cbz x25, ...; str w22, [sp, #0x34]; ldr w8, [x25, #4]; rev w8, w8`
        if (
            (fk.read_u32(va) & 0xFFC003FF) == 0xF94003F9
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0xB4000019
            and fk.read_u32(va + 8) == 0xB90037F6
            and fk.read_u32(va + 12) == 0xB9400728
            and fk.read_u32(va + 16) == 0x5AC00908
        ):
            # Find `ldr w19, [x29, #0x10]; ldrb w26, [x29, #0x20]` ... `mov w8, #1; str w8, [sp, #imm]`
            for d in range(0x600, 0xA00, 4):
                p = va + d
                if (
                    fk.read_u32(p) == 0xB94013B3
                    and fk.read_u32(p + 4) == 0x394083BA
                    and fk.read_u32(p + 0x1C) == 0x52800028
                    and (fk.read_u32(p + 0x20) & 0xFFC003FF) == 0xB90003E8
                ):
                    repack_start = va + 12
                    post_repack = p + 0x24
                    reclaim_str_insn = fk.read_u32(p + 0x20)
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
        reclaim_str_insn,  # +38: str w8, [sp, #0x188/#0x158] (csb_reclaimable = 1)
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


def _find_exec_handle_port_actions(fk: FilesetKernel, posix_spawn_va: int) -> dict[str, int] | None:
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
    # older iPadOS (A12) inlines a single-loop port-action dispatcher directly in posix_spawn
    # (`add x23, x23, #0x18` stride + `cmp w8, #3; b.eq; cmp w8, #4; b.eq; cmp w8, #5`).
    for off in range(0x1000, 0x2200, 4):
        va = posix_spawn_va + off
        if (
            fk.read_u32(va) == 0x71000D1F          # cmp w8, #3
            and (fk.read_u32(va + 4) & 0xFF00001F) == 0x54000000  # b.eq
            and fk.read_u32(va + 8) == 0x7100111F  # cmp w8, #4
            and (fk.read_u32(va + 12) & 0xFF00001F) == 0x54000000  # b.eq
            and fk.read_u32(va + 16) == 0x7100151F  # cmp w8, #5
        ):
            return None
    raise LookupError(f"Could not locate exec_handle_port_actions from posix_spawn ({posix_spawn_va:#x})")


def patch_multitouch_hid_plugin(
    fk: FilesetKernel,
    display_uuid: str = "3392590C-5638-DAF1-9E60-A5D6D0203E8F",
) -> None:
    """Bind AppleMultitouchHIDService (0x0D,0x04) to macOS MultitouchHID.plugin.

    macOS ships the 649 KB MultitouchHID.plugin binary inside the dyld shared cache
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
    # used by 100% of MacBook & Magic Trackpad personalities in macOS KDK) so native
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
    mouse dispatch) and `HIDScrollReportRate = 2341820` (35.7 Hz), whereas macOS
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
    unset on AppleCLCD. macOS's HSTouchHIDService follows `service-display` from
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
    if not disp0_m:
        raise LookupError(f"Could not locate disp0 IONameMatch in {bid.decode()}")
    disp0 = disp0_m.group(1)
    dispext = dispext_m.group(1) if dispext_m else None
    uuid_b = display_uuid.encode("ascii")

    ext_xml = (
        b"<key>AppleADBE0-ext</key><dict>"
        b"<key>CFBundleIdentifier</key><string>" + bid + b"</string>"
        b"<key>IOClass</key><string>AppleCLCD</string>"
        b"<key>IONameMatch</key><string>" + dispext + b"</string>"
        b"<key>IOPersonalityPublisher</key><string>" + bid + b"</string>"
        b"<key>IOProviderClass</key><string>AppleARMIODevice</string>"
        b"</dict>"
        if dispext is not None
        else b""
    )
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
        b"</dict>" + ext_xml + b"</dict>\n"
    )
    orig_span = bytes(fk.buf[dt_s:end_s])
    if len(split_xml) > len(orig_span):
        raise RuntimeError(f"Split {bid.decode()} personality ({len(split_xml)}B) exceeds DT..MinimumOS span ({len(orig_span)}B)")
    repl = split_xml + b" " * (len(orig_span) - len(split_xml))
    note_sfx = f" (split from {dispext.decode()})" if dispext is not None else " (single-pipe)"
    fk.patch_bytes(
        "iokit.display_iomfbuuid",
        fk.off_to_va(dt_s),
        repl,
        expected=orig_span,
        note=f"Set IOMFBUUID={display_uuid} on {disp0.decode()}{note_sfx}",
    )


def patch_iomfb_fatal_irq_log_only(fk: FilesetKernel) -> None:
    """Default `iomfb_fatal_irq_action` to 1 (log) instead of 2 (panic) in `AppleMobileDispH11G`.

    Under macOS `WindowServer`, `IOMFB::UPPipe_H11P::int_handler` occasionally receives transient
    `axi_rd_err` (`0x40000000` / `0x40000600`) interrupts — flashing the display pink and triggering
    a hard panic at `UPPipe_H11P.cpp:2240` because `UPPipe_H11P::init()` defaults `[this + 0x3bc]`
    (`iomfb_fatal_irq_action`) to `2` (panic). The hardware IRQ status is already acknowledged at
    entry to `int_handler`, and value `1` cleanly logs `"IOMFB int_handler: failure: axi_rd_err"`
    and continues without crashing the system.

    Replacing `csel w8, w23, w8, eq` (`0x1A8802E8`) with `csinc w8, w8, wzr, ne` (`0x1A9F1508`)
    changes the default from `2` to `1` while still honoring explicit `iomfb_fatal_irq_action=`
    boot-arg overrides.
    """
    entry = fk.entries.get("com.apple.driver.AppleMobileDispH11G")
    if entry is None:
        return
    tx = entry.segments.get("__TEXT_EXEC")
    if tx is None:
        return

    needle = b"iomfb_fatal_irq_action\x00"
    str_off = fk.buf.find(needle)
    if str_off < 0:
        return
    str_va = fk.off_to_va(str_off)
    str_page = str_va & ~0xFFF
    str_pg_off = str_va & 0xFFF

    hits: list[int] = []
    for off in range(0, tx.filesize - 36, 4):
        va = tx.vmaddr + off
        w0 = fk.read_u32(va)
        if (w0 & 0x9F00001F) != 0x90000000:  # adrp x0, ...
            continue
        imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
        if imm & (1 << 20):
            imm -= 1 << 21
        if ((va & ~0xFFF) + (imm << 12)) != str_page:
            continue
        w1 = fk.read_u32(va + 4)
        if w1 != (0x91000000 | (str_pg_off << 10)):  # add x0, x0, #str_pg_off
            continue
        # Scan up to 10 insns ahead for `cmp w0, #0 ; csel w8, w23, w8, eq ; str w8, [x19, #0x3bc]`
        for d in range(8, 44, 4):
            cva = va + d
            if (
                fk.read_u32(cva) == 0x7100001F       # cmp w0, #0
                and fk.read_u32(cva + 4) == 0x1A8802E8  # csel w8, w23, w8, eq
                and fk.read_u32(cva + 8) == 0xB903BE68  # str w8, [x19, #0x3bc]
            ):
                hits.append(cva + 4)
                break

    if len(hits) != 1:
        raise LookupError(f"Expected 1 iomfb_fatal_irq_action default csel in AppleMobileDispH11G, got {len(hits)}")

    fk.patch_u32(
        "iomfb.fatal_irq_log_only",
        hits[0],
        0x1A9F1508,  # csinc w8, w8, wzr, ne (default 1 = log & continue; still honors boot-arg)
        expected_insn=0x1A8802E8,
        note="Default IOMFB UPPipe_H11P iomfb_fatal_irq_action to 1 (log) instead of 2 (panic on axi_rd_err)",
    )


def _find_kOSBooleanFalse_va(fk: FilesetKernel) -> int:
    """Dynamically locate `_kOSBooleanFalse` (OSBoolean * const) via IOUserClient entitlement check."""
    msg = b"IOUC %s missing IOUserClientEntitlements property\n\x00"
    s_va = fk.find_cstring(msg, "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(s_va, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to IOUC missing entitlement message, got {len(xrefs)}")
    xr = xrefs[0]
    for back in range(0x10, 0x100, 4):
        va = xr - back
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # adrp xR, page ; ldr xR, [xR, #imm*8]
        if (w0 & 0x9F000000) != 0x90000000:
            continue
        reg = w0 & 0x1F
        if (w1 & 0xFFC003FF) != (0xF9400000 | (reg << 5) | reg):
            continue
        # Confirm followed within 16 bytes by `cmp xR, xM ; b.eq`
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)
        w4 = fk.read_u32(va + 16)
        cmp_want = 0xEB00001F | (reg << 5)
        cmp_ok = ((w3 & 0xFFE0FFFF) == cmp_want and (w4 & 0xFF00001F) == 0x54000000) or (
            (w2 & 0xFFE0FFFF) == cmp_want and (w3 & 0xFF00001F) == 0x54000000
        )
        if not cmp_ok:
            continue
        immlo = (w0 >> 29) & 3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        off = ((w1 >> 10) & 0xFFF) * 8
        return page + off
    raise LookupError("Could not locate _kOSBooleanFalse in IOUserClient entitlement check")


def patch_avd_remove_ios_entitlement(fk: FilesetKernel) -> None:
    """Replace the iOS-only `com.apple.videotoolbox.hardwarevideodecoder` gate in AppleAVD with kOSBooleanFalse.

    On iPadOS, `AppleAVDUserClient::start` calls:
        this->setProperty("IOUserClientEntitlements", "com.apple.videotoolbox.hardwarevideodecoder");
    IOUserClient rejects clients if the property is missing (`IOUC AppleAVDUserClient missing
    IOUserClientEntitlements property`), and explicitly allows unentitled opens when the property
    equals `kOSBooleanFalse` (`if (prop == kOSBooleanFalse) return 0;`).

    Rewrites the 4-instruction call sequence in-place from
        setProperty("IOUserClientEntitlements", const char *)   [vtable +0xd0, disc 0x1814]
    to
        setProperty("IOUserClientEntitlements", kOSBooleanFalse) [vtable +0xc8, disc 0xff53]
    so macOS VTDecoderXPCService opens AppleAVDUserClient for real hardware H.264/HEVC decode.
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
    k_false_va = _find_kOSBooleanFalse_va(fk)
    if (k_false_va & 7) != 0:
        raise AssertionError(f"_kOSBooleanFalse VA {k_false_va:#x} not 8-byte aligned")

    # Locate the `blraa x8, x16` (0xD73F0910) and `movk x16, #disc, lsl #48` right after xr
    call_va = None
    movk_va = None
    for off in range(8, 0x28, 4):
        insn = fk.read_u32(xr + off)
        if (insn & 0xFFE0001F) == 0xF2E00010:
            movk_va = xr + off
        if (insn & 0xFFFFFC00) == 0xD73F0800:
            call_va = xr + off
            break
    if call_va is None or movk_va is None:
        raise LookupError(f"Could not locate movk/blraa after {xr:#x} in {bid}")

    # Locate `ldr x8, [x16, #0xd0]!` before xr
    ldr_va = None
    for back in range(4, 0x24, 4):
        insn = fk.read_u32(xr - back)
        if (insn & 0xFFE00FFF) == 0xF8400E08:  # ldr x8, [x16, #imm9]!
            ldr_va = xr - back
            break
    if ldr_va is None:
        raise LookupError(f"Could not locate pre-indexed vtable ldr before {xr:#x} in {bid}")

    # Read exact `setProperty(const char *, OSObject *)` vtable ldr + movk disc from the adjacent call above
    osobj_ldr = None
    osobj_movk = None
    for back in range(4, 0x40, 4):
        insn = fk.read_u32(ldr_va - back)
        if osobj_movk is None and (insn & 0xFFE0001F) == 0xF2E00010:
            osobj_movk = insn
        if osobj_ldr is None and (insn & 0xFFE00FFF) == 0xF8400E08:
            osobj_ldr = insn
            break
    if osobj_ldr is None or osobj_movk is None:
        raise LookupError(f"Could not locate preceding setProperty(const char*, OSObject*) before {ldr_va:#x}")

    # Verify xr..xr+4 is `adrp x2, ... ; add x2, x2, ...`
    orig_adrp = fk.read_u32(xr)
    orig_add = fk.read_u32(xr + 4)
    if (orig_adrp & 0x9F00001F) != 0x90000002 or (orig_add & 0xFFC003FF) != 0x91000042:
        raise AssertionError(f"Unexpected adrp/add x2 pair at {xr:#x}: {orig_adrp:#x}, {orig_add:#x}")

    delta_pages = ((k_false_va & ~0xFFF) - (xr & ~0xFFF)) >> 12
    if not (-(1 << 20) <= delta_pages < (1 << 20)):
        raise ValueError(f"_kOSBooleanFalse {k_false_va:#x} out of ADRP range from {xr:#x}")
    imm21 = delta_pages & 0x1FFFFF
    new_adrp_x2 = 0x90000000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7FFFF) << 5) | 2
    new_ldr_x2 = 0xF9400000 | (((k_false_va & 0xFFF) >> 3) << 10) | (2 << 5) | 2

    fk.patch_u32(
        "media.avd_entitlement_vtable",
        ldr_va,
        osobj_ldr,
        expected_insn=fk.read_u32(ldr_va),
        note="Switch AppleAVDUserClient setProperty vtable slot to (const char*, OSObject*)",
    )
    fk.patch_u32(
        "media.avd_entitlement_false_hi",
        xr,
        new_adrp_x2,
        expected_insn=orig_adrp,
        note=f"ADRP x2 -> _kOSBooleanFalse page ({k_false_va & ~0xFFF:#x})",
    )
    fk.patch_u32(
        "media.avd_entitlement_false_lo",
        xr + 4,
        new_ldr_x2,
        expected_insn=orig_add,
        note=f"LDR x2, [x2, #{k_false_va & 0xFFF:#x}] (_kOSBooleanFalse)",
    )
    fk.patch_u32(
        "media.avd_entitlement_disc",
        movk_va,
        osobj_movk,
        expected_insn=fk.read_u32(movk_va),
        note="Switch AppleAVDUserClient setProperty PAC disc to (const char*, OSObject*)",
    )


def patch_ave2_skip_version_check(fk: FilesetKernel) -> None:
    """Bypass minor-version string mismatch in AppleAVE2 `AVE_UCCmd_CheckParam_Open`.

    macOS's `AppleVideoEncoder` userland sends its own minor version string (e.g. `913.71.1`)
    in `inParam + 0x28`, while iPadOS's `AppleAVE2` kernel driver compares it via
    `strncmp(inParam + 0x28, kExpectedVersion, 0xf)` (e.g. `913.72.1`) and rejects the open
    with `0xe0000001` (`-12903` in VideoToolbox) despite identical ABI/IOCTL layout.

    Dynamically locates `add xRd, xRn, #0x28 ... mov w2, #0xf ; bl _strncmp ; cbz w0, <ok>`
    in `com.apple.driver.AppleAVE2` (zero hardcoded version strings) and rewrites `cbz w0`
    to an unconditional `b <ok>`.
    """
    bid = "com.apple.driver.AppleAVE2"
    if bid not in fk.entries:
        raise LookupError(f"Could not locate {bid} in fileset")
    te = fk.entries[bid].segments["__TEXT_EXEC"]
    hits: list[tuple[int, int, int]] = []
    for off in range(0, te.filesize - 0x28, 4):
        w = struct.unpack_from("<I", fk.buf, te.fileoff + off)[0]
        # add xRd, xRn, #0x28  (sf=1, op=0, S=0, sh=0, imm12=0x28 -> 0x9100A000)
        if (w & 0xFFFFFC00) != 0x9100A000:
            continue
        for delta in range(4, 0x20, 4):
            w_mov = struct.unpack_from("<I", fk.buf, te.fileoff + off + delta)[0]
            if w_mov != 0x528001E2:  # mov w2, #0xf
                continue
            w_bl = struct.unpack_from("<I", fk.buf, te.fileoff + off + delta + 4)[0]
            w_cbz = struct.unpack_from("<I", fk.buf, te.fileoff + off + delta + 8)[0]
            if (w_bl & 0xFC000000) == 0x94000000 and (w_cbz & 0xFF00001F) == 0x34000000:
                cbz_va = te.vmaddr + off + delta + 8
                imm19 = (w_cbz >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                target_va = cbz_va + imm19 * 4
                hits.append((cbz_va, w_cbz, target_va))
                break
    if len(hits) != 1:
        raise LookupError(f"Expected 1 AVE_UCCmd_CheckParam_Open strncmp site in {bid}, got {len(hits)}")
    cbz_va, orig_cbz, target_va = hits[0]
    b_insn = 0x14000000 | (((target_va - cbz_va) >> 2) & 0x03FFFFFF)
    fk.patch_u32(
        "media.ave2_skip_version_check",
        cbz_va,
        b_insn,
        expected_insn=orig_cbz,
        note=f"Bypass AppleAVE2 minor-version strncmp mismatch (cbz w0 -> b {target_va:#x})",
    )


def patch_ave2_disable_444(fk: FilesetKernel) -> None:
    """Omit 4:4:4 chroma format (`"444"`) from AppleAVE2's `HEVCEncoderChromaFormat` property.

    macOS's Apple-signed `VCPRealtimeEncoder.bundle` (validated against Apple Trust Anchors
    by `VTEncoderXPCService`) only supports `xf44`/`x444` 10-bit 4:4:4 compressed hardware DPB
    buffers on M1+ (`device_type >= 13`); on A12Z/A13 (`device_type == 11..12`), its DPB
    format mapper returns `0` (`"Unsupported pixel format: xf44"` -> `-12904` / `-12915`),
    causing AirPlay Mirroring (which negotiates `HEVC_Main44410_AutoLevel` whenever
    `HEVCEncoderChromaFormat` includes `"444"`) to send black frames to Apple TV.

    Dynamically locates the `%sEncoderChromaFormat` OSArray builder loop (`add xR, xR, #1;
    cmp xR, #4; b.ne ...`) over `["400", "420", "422", "444"]` in `com.apple.driver.AppleAVE2`
    and lowers the bound `cmp xR, #4` -> `cmp xR, #3`, so AirPlay Mirroring negotiates
    `HEVC_Main10_AutoLevel` (`x420`/`xf20`), which unmodified Apple-signed `VCPRealtimeEncoder`
    natively encodes on A12Z/A13.
    """
    bid = "com.apple.driver.AppleAVE2"
    if bid not in fk.entries:
        return
    e = fk.entries[bid]
    tx = e.segments["__TEXT"]
    te = e.segments["__TEXT_EXEC"]
    s_off = fk.buf.find(b"%sEncoderChromaFormat\x00", tx.fileoff, tx.fileoff + tx.filesize)
    if s_off < 0:
        return  # Older AppleAVE2 (e.g. 23H) does not publish %sEncoderChromaFormat
    s_va = tx.vmaddr + (s_off - tx.fileoff)
    t_page = s_va & ~0xFFF
    t_off = s_va & 0xFFF
    xrefs: list[int] = []
    for off in range(0, te.filesize - 4, 4):
        va = te.vmaddr + off
        w0 = struct.unpack_from("<I", fk.buf, te.fileoff + off)[0]
        if (w0 & 0x9F000000) != 0x90000000:
            continue
        imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
        if imm & (1 << 20):
            imm -= 1 << 21
        if ((va & ~0xFFF) + (imm << 12)) != t_page:
            continue
        rd = w0 & 31
        for d in range(4, 24, 4):
            if off + d >= te.filesize:
                break
            w1 = struct.unpack_from("<I", fk.buf, te.fileoff + off + d)[0]
            if (w1 & 0xFFC00000) == 0x91000000 and ((w1 >> 5) & 31) == rd and ((w1 >> 10) & 0xFFF) == t_off:
                xrefs.append(va + d)
                break
    matches: set[tuple[int, int, int]] = set()
    for xva in xrefs:
        for d in range(4, 0x100, 4):
            w = struct.unpack_from("<I", fk.buf, fk.va_to_off(xva - d))[0]
            if (w & 0xFC000000) == 0x94000000:
                imm26 = w & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                tgt = (xva - d) + imm26 * 4
                if te.vmaddr <= tgt < te.vmaddr + te.filesize:
                    for off in range(0, 0x140, 4):
                        va = tgt + off
                        w0, w1, w2 = struct.unpack_from("<III", fk.buf, fk.va_to_off(va))
                        if (w0 & 0xFFFFFC00) == 0x91000400 and (w0 & 31) == ((w0 >> 5) & 31):
                            reg = w0 & 31
                            if w1 == (0xF100101F | (reg << 5)) and (w2 & 0xFF00001F) == 0x54000001:
                                matches.add((va + 4, reg, w1))
    if len(matches) != 1:
        raise LookupError(f"Expected 1 AppleAVE2 ChromaFormat loop bound in {bid}, got {len(matches)}")
    cmp_va, reg, orig_cmp = next(iter(matches))
    new_cmp = 0xF1000C1F | (reg << 5)  # cmp x<reg>, #3
    fk.patch_u32(
        "media.ave2_disable_444",
        cmp_va,
        new_cmp,
        expected_insn=orig_cmp,
        note=f"Omit 4:4:4 from AppleAVE2 EncoderChromaFormat (cmp x{reg}, #4 -> #3) for AirPlay Mirroring",
    )


def patch_ane_and_manifest_macos_paths(fk: FilesetKernel) -> None:
    """Align iPadOS ANE trust-verification & XNU MobileAsset manifest paths with macOS.

    1. `com.apple.driver.AppleH11ANEInterface::aneVnodeTrustVerification` dynamically calls
       `strlen()` + `strncmp()` against three hardcoded iOS paths; on macOS those
       paths are `/Library/Caches/com.apple.ane{d,userd}/`, `/System/Library/AssetsV2/`, and
       `/private/var/db/AppleIntelligencePlatform/AppModelAssets/`. Without this patch,
       compiled ANE `.hwx` programs written by macOS `aneuserd` into
       `/Library/Caches/com.apple.aneuserd/` fail kernel trust verification.
    2. `AppleH11ANEInterfaceUserClient` also gates large ANE models behind the iOS-only
       entitlement `com.apple.developer.ane.increased-model-size-limit` (absent on macOS).
       Patching that entitlement check `bl` to `mov w0, #1` matches macOS desktop behavior.
    3. `com.apple.kernel`'s MobileAsset manifest validator dynamically calls `strlen()` +
       `strncmp()` against `/private/var/MobileAsset/AssetsV2/manifests/` instead of macOS's
       `/System/Library/AssetsV2/manifests/`, returning `EINVAL (22)` for macOS manifests.
    """
    ane_bid = "com.apple.driver.AppleH11ANEInterface"
    if ane_bid in fk.entries:
        ane_tx = fk.entries[ane_bid].segments["__TEXT"]
        ane_te = fk.entries[ane_bid].segments["__TEXT_EXEC"]
        for tag, old_s, new_s in [
            (
                "ane.trust_cache_path",
                b"/private/var/mobile/Library/Caches/com.apple.aned/\x00",
                b"/Library/Caches/com.apple.ane\x00",
            ),
            (
                "ane.trust_assets_path",
                b"/private/var/MobileAsset/AssetsV2/\x00",
                b"/System/Library/AssetsV2/\x00",
            ),
            (
                "ane.trust_ai_assets_path",
                b"/private/var/mobile/Library/AppleIntelligencePlatform/AppModelAssets/\x00",
                b"/private/var/db/AppleIntelligencePlatform/AppModelAssets/\x00",
            ),
        ]:
            assert len(new_s) <= len(old_s)
            fo = fk.buf.find(old_s, ane_tx.fileoff, ane_tx.fileoff + ane_tx.filesize)
            if fo < 0:
                continue
            if fk.buf.find(old_s, fo + 1, ane_tx.fileoff + ane_tx.filesize) >= 0:
                raise AssertionError(f"Expected unique {old_s!r} in {ane_bid}")
            va = ane_tx.vmaddr + (fo - ane_tx.fileoff)
            padded = new_s + b"\x00" * (len(old_s) - len(new_s))
            fk.patch_bytes(
                tag,
                va,
                padded,
                expected=old_s,
                note=f"Align {ane_bid} trust path with macOS ({new_s[:-1].decode()})",
            )

        # Bypass iOS-only com.apple.developer.ane.increased-model-size-limit entitlement check
        ent_s = b"com.apple.developer.ane.increased-model-size-limit\x00"
        ent_fo = fk.buf.find(ent_s, ane_tx.fileoff, ane_tx.fileoff + ane_tx.filesize)
        if ent_fo >= 0:
            ent_va = ane_tx.vmaddr + (ent_fo - ane_tx.fileoff)
            ent_page = ent_va & ~0xFFF
            ent_off = ent_va & 0xFFF
            ent_hits: list[tuple[int, int]] = []
            for off in range(0, ane_te.filesize - 24, 4):
                w = struct.unpack_from("<I", fk.buf, ane_te.fileoff + off)[0]
                if (w & 0x9F000000) != 0x90000000:
                    continue
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                pc = ane_te.vmaddr + off
                if ((pc & ~0xFFF) + (imm << 12)) != ent_page:
                    continue
                rd = w & 0x1F
                w1 = struct.unpack_from("<I", fk.buf, ane_te.fileoff + off + 4)[0]
                if (w1 & 0xFFC00000) != 0x91000000 or ((w1 >> 5) & 0x1F) != rd or ((w1 >> 10) & 0xFFF) != ent_off:
                    continue
                # Expect bl within +8..+20 followed immediately by strb w0, [x?, #imm]
                for delta in (8, 12, 16, 20):
                    w_bl = struct.unpack_from("<I", fk.buf, ane_te.fileoff + off + delta)[0]
                    w_st = struct.unpack_from("<I", fk.buf, ane_te.fileoff + off + delta + 4)[0]
                    if (w_bl & 0xFC000000) == 0x94000000 and (w_st & 0xFFC0001F) == 0x39000000:
                        ent_hits.append((pc + delta, w_bl))
                        break
            if len(ent_hits) == 1:
                bl_va, orig_bl = ent_hits[0]
                fk.patch_u32(
                    "ane.allow_increased_model_size",
                    bl_va,
                    0x52800020,  # mov w0, #1
                    expected_insn=orig_bl,
                    note="Grant macOS ANE model size limit without iOS-only entitlement",
                )
            elif len(ent_hits) == 0:
                # older iPadOS (A12) uses copyClientEntitlement() returning an OSObject* that is
                # released on exit; verify that call pattern exists and leave it unpatched safely.
                has_copy_ent = False
                for off in range(0, ane_te.filesize - 24, 4):
                    w = struct.unpack_from("<I", fk.buf, ane_te.fileoff + off)[0]
                    if (w & 0x9F000000) != 0x90000000:
                        continue
                    imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                    if imm & (1 << 20):
                        imm -= 1 << 21
                    pc = ane_te.vmaddr + off
                    if ((pc & ~0xFFF) + (imm << 12)) != ent_page:
                        continue
                    rd = w & 0x1F
                    w1 = struct.unpack_from("<I", fk.buf, ane_te.fileoff + off + 4)[0]
                    if (w1 & 0xFFC00000) == 0x91000000 and ((w1 >> 5) & 0x1F) == rd and ((w1 >> 10) & 0xFFF) == ent_off:
                        if (struct.unpack_from("<I", fk.buf, ane_te.fileoff + off + 12)[0] & 0xFC000000) == 0x94000000:
                            has_copy_ent = True
                            break
                if not has_copy_ent:
                    raise LookupError(f"Expected 1 ANE increased-model-size-limit check in {ane_bid}, got 0")
            else:
                raise LookupError(f"Expected 1 ANE increased-model-size-limit check in {ane_bid}, got {len(ent_hits)}")

    # XNU MobileAsset manifest validator path (/private/var/MobileAsset/AssetsV2/manifests/ -> /System/Library/AssetsV2/manifests/)
    k_tx = fk.entries["com.apple.kernel"].segments["__TEXT"]
    k_old = b"/private/var/MobileAsset/AssetsV2/manifests/\x00"
    k_new = b"/System/Library/AssetsV2/manifests/\x00"
    k_fo = fk.buf.find(k_old, k_tx.fileoff, k_tx.fileoff + k_tx.filesize)
    if k_fo < 0:
        raise LookupError("Could not locate MobileAsset manifests path in com.apple.kernel")
    if fk.buf.find(k_old, k_fo + 1, k_tx.fileoff + k_tx.filesize) >= 0:
        raise AssertionError("Expected unique MobileAsset manifests path in com.apple.kernel")
    k_va = k_tx.vmaddr + (k_fo - k_tx.fileoff)
    fk.patch_bytes(
        "bsd.mobileasset_manifests_path",
        k_va,
        k_new + b"\x00" * (len(k_old) - len(k_new)),
        expected=k_old,
        note="Align XNU MobileAsset manifest prefix with macOS (/System/Library/AssetsV2/manifests/)",
    )


def patch_ios_entitlement_gates_macos(fk: FilesetKernel) -> None:
    """Remove eight iOS/iPadOS-only entitlement gates absent from macOS.

    Verified by systematic diff of all shared kexts & com.apple.kernel between
    iPadOS and macOS:
      1. `AppleMultitouchDriver` (`com.apple.hid.multitouch.user-access`): iOS gates
         `AppleMultitouchDeviceUserClient::initWithTask`; macOS leaves it open for
         `MultitouchSupport.framework`, System Settings Trackpad/Mouse, and 3rd-party
         trackpad/gesture utilities. We skip `copyClientEntitlement`, assign
         `x19 = kOSBooleanTrue` (whose `release()` is a singleton no-op, matching the
         epilogue's unconditional `x19->release()`), and branch to the allow path.
      2. `AppleActuatorDriver` (`com.apple.hid.multitouch.user-access`): identical
         iOS-only gate in `AppleActuatorUserClient::initWithTask`.
      3. `com.apple.kernel` (`com.apple.developer.device-information.user-assigned-device-name`):
         iOS redacts `sysctl kern.hostname` / `gethostname()` to `"localhost"` for
         unentitled 3rd-party apps; macOS always returns the real hostname.
      4. `com.apple.kernel` (`com.apple.private.vfs.unmunged-access-time`): iOS munges
         `stat().st_atime` unless processes hold this entitlement; macOS always gives
         unmunged `st_atime`.
      5. `com.apple.kernel` (`com.apple.private.memoryinfo`): iOS returns `KERN_DENIED`
         (53) from `mach_memory_info()` without this entitlement; macOS allows it.
      6. `com.apple.kernel` (`com.apple.private.ktrace-allow`): iOS requires this
         entitlement instead of macOS's standard `uid == 0` root check for `ktrace` /
         `fs_usage` / `sc_usage` / `latency` / `powermetrics` / Instruments.
      7. `com.apple.kernel` (`com.apple.private.bindfs-allow`): iOS rejects `mount -t bindfs`
         even for `root` without this entitlement (`bindfs_unmount` already falls back to
         `cr_uid == 0`); enforce `cr_uid == 0` in `bindfs_mount` to match macOS.
      8. `com.apple.kernel` (`com.apple.private.cs.debugger`): iOS rejects non-`CS_DEBUGGED`
         `pmap_cs_allow_invalid` (`KERN_DENIED`) and PPL cross-process debugger page access
         (`KERN_CODESIGN_ERROR`) unless the debugger holds this iOS-only entitlement, blocking
         macOS `lldb` / `debugserver` / Instruments software breakpoints while still enforcing
         `pmap->cs_debugged` on the debuggee.
    """
    # 1 & 2: AppleMultitouchDriver & AppleActuatorDriver (com.apple.hid.multitouch.user-access)
    for tag_prefix, bid in [
        ("hid.multitouch_allow_macos_clients", "com.apple.driver.AppleMultitouchDriver"),
        ("hid.actuator_allow_macos_clients", "com.apple.driver.AppleActuatorDriver"),
    ]:
        if bid not in fk.entries:
            continue
        ent_va = fk.find_cstring(b"com.apple.hid.multitouch.user-access\x00", bid)
        xrefs = fk.find_adrp_add_xrefs(ent_va, bid)
        if len(xrefs) != 1:
            raise LookupError(f"Expected 1 xref to com.apple.hid.multitouch.user-access in {bid}, got {len(xrefs)}")
        xr = xrefs[0]
        # Pattern: adrp+add (+0,+4), mov x0, x21 (+8), bl copyClientEntitlement (+12),
        #          cbz x0, <fail> (+16), mov x19, x0 (+20), ... cmp x8, x0 (+40), b.eq <allow> (+44)
        bl_va = xr + 12
        cbz_va = xr + 16
        w_bl = fk.read_u32(bl_va)
        w_cbz = fk.read_u32(cbz_va)
        if (w_bl & 0xFC000000) != 0x94000000 or (w_cbz & 0xFF00001F) != 0xB4000000:
            raise LookupError(f"Unexpected copyClientEntitlement prologue in {bid} @ {xr:#x}")
        cmp_va = None
        beq_va = None
        allow_va = None
        for d in range(28, 56, 4):
            wc = fk.read_u32(xr + d)
            wb = fk.read_u32(xr + d + 4)
            # cmp x8, x0 (0xEB00011F) ; b.eq <allow> (0x54000000 with cond=0)
            if wc == 0xEB00011F and (wb & 0xFF00001F) == 0x54000000:
                cmp_va = xr + d
                beq_va = xr + d + 4
                imm19 = (wb >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                allow_va = beq_va + imm19 * 4
                break
        if cmp_va is None or beq_va is None or allow_va is None:
            raise LookupError(f"Could not locate kOSBooleanTrue cmp/b.eq in {bid} @ {xr:#x}")
        fk.patch_u32(f"{tag_prefix}_0", bl_va, NOP, expected_insn=w_bl, note=f"{bid}: skip copyClientEntitlement")
        fk.patch_u32(f"{tag_prefix}_1", cbz_va, NOP, expected_insn=w_cbz, note=f"{bid}: skip NULL entitlement reject")
        fk.patch_u32(
            f"{tag_prefix}_2",
            cmp_va,
            0xAA0803F3,  # mov x19, x8 (kOSBooleanTrue singleton so epilogue x19->release() is a safe no-op)
            expected_insn=0xEB00011F,
            note=f"{bid}: set x19 = kOSBooleanTrue before allow branch",
        )
        fk.patch_u32(
            f"{tag_prefix}_3",
            beq_va,
            fk.encode_b(beq_va, allow_va),
            expected_insn=fk.read_u32(beq_va),
            note=f"{bid}: unconditionally allow macOS user clients -> {allow_va:#x}",
        )

    # 3: sysctl_hostname (com.apple.developer.device-information.user-assigned-device-name)
    hn_va = fk.find_cstring(b"com.apple.developer.device-information.user-assigned-device-name\x00", "com.apple.kernel")
    hn_xrefs = fk.find_adrp_add_xrefs(hn_va, "com.apple.kernel")
    if len(hn_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to user-assigned-device-name, got {len(hn_xrefs)}")
    xr = hn_xrefs[0]
    cbz_va = None
    real_hn_va = None
    for d in range(8, 24, 4):
        w = fk.read_u32(xr + d)
        if (w & 0xFF00001F) == 0x34000000:  # cbz w0, <real_hostname>
            cbz_va = xr + d
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            real_hn_va = cbz_va + imm19 * 4
            break
    if cbz_va is None or real_hn_va is None:
        raise LookupError(f"Could not locate cbz w0 after user-assigned-device-name @ {xr:#x}")
    fk.patch_u32(
        "bsd.hostname_no_ios_redaction",
        cbz_va,
        fk.encode_b(cbz_va, real_hn_va),
        expected_insn=fk.read_u32(cbz_va),
        note=f"Return real hostname to all macOS apps (skip iOS 'localhost' redaction -> {real_hn_va:#x})",
    )

    # 4: unmunged st_atime (com.apple.private.vfs.unmunged-access-time — iOS 27+)
    try:
        at_va = fk.find_cstring(b"com.apple.private.vfs.unmunged-access-time\x00", "com.apple.kernel")
    except LookupError:
        at_va = None
    if at_va is not None:
        at_xrefs = fk.find_adrp_add_xrefs(at_va, "com.apple.kernel")
        if not at_xrefs:
            raise LookupError("Could not locate com.apple.private.vfs.unmunged-access-time xrefs")
        for idx, xr in enumerate(at_xrefs):
            bl_va = xr + 8
            w_bl = fk.read_u32(bl_va)
            w_cbz = fk.read_u32(bl_va + 4)
            if (w_bl & 0xFC000000) != 0x94000000 or (w_cbz & 0xFF00001F) != 0x34000000:
                raise LookupError(f"Unexpected unmunged-access-time check @ {xr:#x}")
            fk.patch_u32(
                f"bsd.unmunged_atime_macos_{idx}",
                bl_va,
                0x52800020,  # mov w0, #1
                expected_insn=w_bl,
                note="Enable unmunged stat().st_atime for all macOS processes",
            )

    # 5: mach_memory_info (com.apple.private.memoryinfo)
    mi_va = fk.find_cstring(b"com.apple.private.memoryinfo\x00", "com.apple.kernel")
    mi_xrefs = fk.find_adrp_add_xrefs(mi_va, "com.apple.kernel")
    if len(mi_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to com.apple.private.memoryinfo, got {len(mi_xrefs)}")
    xr = mi_xrefs[0]
    bl_va = xr + 8
    w_bl = fk.read_u32(bl_va)
    if (w_bl & 0xFC000000) != 0x94000000:
        raise LookupError(f"Unexpected com.apple.private.memoryinfo check @ {xr:#x}")
    fk.patch_u32(
        "bsd.memoryinfo_allow_macos",
        bl_va,
        0x52800020,  # mov w0, #1
        expected_insn=w_bl,
        note="Allow mach_memory_info without iOS-only com.apple.private.memoryinfo entitlement",
    )

    # 6: ktrace root check (com.apple.private.ktrace-allow — iOS 27+)
    try:
        kt_va = fk.find_cstring(b"com.apple.private.ktrace-allow\x00", "com.apple.kernel")
    except LookupError:
        kt_va = None
    if kt_va is not None:
        kt_xrefs = fk.find_adrp_add_xrefs(kt_va, "com.apple.kernel")
        if len(kt_xrefs) != 2:
            raise LookupError(f"Expected 2 xrefs to com.apple.private.ktrace-allow, got {len(kt_xrefs)}")
        for idx, xr in enumerate(kt_xrefs):
            # 12 bytes before adrp x1, "com.apple.private.ktrace-allow": tbz w8, #0, <uid0_check>
            tbz_va = xr - 12
            w_tbz = fk.read_u32(tbz_va)
            if (w_tbz & 0xFFF8001F) != 0x36000008:  # tbz w8, #0, <imm14>
                raise LookupError(f"Expected tbz w8, #0 before ktrace-allow @ {tbz_va:#x}, got {w_tbz:#x}")
            imm14 = (w_tbz >> 5) & 0x3FFF
            if imm14 & (1 << 13):
                imm14 -= 1 << 14
            uid_va = tbz_va + imm14 * 4
            fk.patch_u32(
                f"bsd.ktrace_root_allow_macos_{idx}",
                tbz_va,
                fk.encode_b(tbz_va, uid_va),
                expected_insn=w_tbz,
                note=f"Enforce macOS root (uid==0) check for ktrace instead of iOS entitlement -> {uid_va:#x}",
            )

    # 7: bindfs_mount root check (com.apple.private.bindfs-allow)
    bf_va = fk.find_cstring(b"com.apple.private.bindfs-allow\x00", "com.apple.kernel")
    bf_xrefs = fk.find_adrp_add_xrefs(bf_va, "com.apple.kernel")
    bindfs_patched = False
    for xr in bf_xrefs:
        # bindfs_mount: adrp+add (+0,+4), mov x17,#0xe4fe (+8), blraa x8,x17 (+12),
        #               cbz w0, <allow> (+16), mov w0, #1 (+20) (no uid==0 fallback unlike bindfs_unmount)
        w_blraa = fk.read_u32(xr + 12)
        w_cbz = fk.read_u32(xr + 16)
        w_eperm = fk.read_u32(xr + 20)
        if w_blraa == 0xD73F0911 and (w_cbz & 0xFF00001F) == 0x34000000 and w_eperm == 0x52800020:
            # Verify `ldr x20, [x3, #8]` (ctx->vc_ucred) sits immediately before the task lookup
            if fk.read_u32(xr - 0x30) != 0xF9400474:
                raise LookupError(f"Expected ldr x20, [x3, #8] at bindfs_mount {xr - 0x30:#x}")
            fk.patch_u32(
                "bsd.bindfs_mount_root_allow_macos",
                xr + 12,
                0xB9401A80,  # ldr w0, [x20, #0x18] (cr_uid == 0 -> cbz w0, allow; else EPERM)
                expected_insn=w_blraa,
                note="Enforce macOS root (uid==0) check in bindfs_mount instead of iOS-only bindfs-allow",
            )
            bindfs_patched = True
            break
    if not bindfs_patched:
        raise LookupError(f"Could not locate bindfs_mount entitlement gate (xrefs={len(bf_xrefs)})")

    # 8: macOS debugger parity (com.apple.private.cs.debugger) — pmap_cs_allow_invalid & PPL
    dbg_va = fk.find_cstring(b"com.apple.private.cs.debugger\x00", "com.apple.kernel")
    dbg_xrefs = fk.find_adrp_add_xrefs(dbg_va, "com.apple.kernel")
    dbg_allow_patched = False
    dbg_ppl_patched = False
    for xr in dbg_xrefs:
        w_m12 = fk.read_u32(xr + 12)
        w_m16 = fk.read_u32(xr + 16)
        w_m20 = fk.read_u32(xr + 20)
        # 8a: pmap_cs_allow_invalid: blraa x8, x17 (+12); cbz w0, <allow> (+16); mov w0, #0x35 (+20)
        if w_m12 == 0xD73F0911 and (w_m16 & 0xFF00001F) == 0x34000000 and w_m20 == 0x528006A0:
            imm19 = (w_m16 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            allow_va = (xr + 16) + imm19 * 4
            fk.patch_u32(
                "bsd.cs_allow_invalid_macos",
                xr + 16,
                fk.encode_b(xr + 16, allow_va),
                expected_insn=w_m16,
                note=f"Remove iOS-only com.apple.private.cs.debugger gate in pmap_cs_allow_invalid -> {allow_va:#x}",
            )
            dbg_allow_patched = True
        # 8b: PPL cross-pmap debugger page check:
        #     +8: mov x0, x19; +12: mov x1, x23; +16: mov x2, #0; +20: mov w3, #0; +24: bl <ent_check>
        #     +28: mov x22, x0; +32: mov x0, x20; +36: mov x1, x23; +40: mov x2, #0; +44: mov w3, #0; +48: bl <ent_check>
        elif (
            fk.read_u32(xr + 8) == 0xAA1303E0
            and fk.read_u32(xr + 12) == 0xAA1703E1
            and (fk.read_u32(xr + 24) & 0xFC000000) == 0x94000000
            and fk.read_u32(xr + 28) == 0xAA0003F6
            and fk.read_u32(xr + 32) == 0xAA1403E0
            and fk.read_u32(xr + 36) == 0xAA1703E1
            and (fk.read_u32(xr + 48) & 0xFC000000) == 0x94000000
        ):
            fk.patch_u32(
                "ppl.cs_debugger_entitlement_macos_0",
                xr + 24,
                0xD2800020,  # mov x0, #1 (still enforces target pmap->cs_debugged bit!)
                expected_insn=fk.read_u32(xr + 24),
                note="Remove iOS-only com.apple.private.cs.debugger check in PPL (caller pmap)",
            )
            fk.patch_u32(
                "ppl.cs_debugger_entitlement_macos_1",
                xr + 48,
                0xD2800020,  # mov x0, #1 (still enforces caller pmap->cs_debugged bit!)
                expected_insn=fk.read_u32(xr + 48),
                note="Remove iOS-only com.apple.private.cs.debugger check in PPL (target pmap)",
            )
            dbg_ppl_patched = True
    if not (dbg_allow_patched and dbg_ppl_patched):
        raise LookupError(
            f"Could not locate com.apple.private.cs.debugger gates "
            f"(allow={dbg_allow_patched}, ppl={dbg_ppl_patched})"
        )


def patch_usb_interface_userclient_macos(fk: FilesetKernel) -> None:
    """Align AppleUSBHostInterfaceUserClient::sMethods[25..33] with macOS.

    iPadOS `IOUSBHostFamily` inserts 2 iOS-only external methods at selectors 25 & 26
    ((2,0,0,0) and (3,0,0,0)), shifting all 9 standard macOS selectors 25..33
    (_GetPipePropertiesV2, _GetPipePropertiesV3, _GetEndpointPropertiesV3,
    _supportsStreams, _createStreams, _getConfiguredStreams, _RegisterDriver,
    _SetDeviceIdlePolicy, _SetPipeIdlePolicy) up to 27..35.

    Every entry uses `auth=1, key=0, addrDiv=0, div=0xbcad` (no address
    diversification), so rotating entries [25..35] left by 2 while strictly
    preserving each slot's DYLD_CHAINED_PTR_64_KERNEL_CACHE `next` delta
    (bits [62:51]) aligns all 34 macOS selectors 0..33 1:1 with zero __TEXT_EXEC
    caves and zero chained-fixup disruption.
    """
    bid = "com.apple.iokit.IOUSBHostFamily"
    ent = fk.entries.get(bid)
    if ent is None or "__DATA_CONST" not in ent.segments:
        return
    seg = ent.segments["__DATA_CONST"]
    blob = fk.buf[seg.fileoff : seg.fileoff + seg.filesize]

    # Locate the 36-entry AppleUSBHostInterfaceUserClient::sMethods table (24 B/entry)
    hits: list[int] = []
    for off in range(0, len(blob) - 36 * 24, 8):
        if (
            struct.unpack_from("<IIII", blob, off + 8) == (1, 0, 0, 0)
            and struct.unpack_from("<IIII", blob, off + 2 * 24 + 8) == (0, 0, 1, 0)
            and struct.unpack_from("<IIII", blob, off + 24 * 24 + 8) == (1, 0, 0, 0xFFFFFFFF)
            and struct.unpack_from("<IIII", blob, off + 25 * 24 + 8) == (2, 0, 0, 0)
            and struct.unpack_from("<IIII", blob, off + 26 * 24 + 8) == (3, 0, 0, 0)
            and struct.unpack_from("<IIII", blob, off + 27 * 24 + 8) == (1, 0, 8, 0)
            and struct.unpack_from("<IIII", blob, off + 28 * 24 + 8) == (2, 0, 0, 15)
            and struct.unpack_from("<IIII", blob, off + 29 * 24 + 8) == (4, 0, 0, 15)
        ):
            hits.append(seg.vmaddr + off)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 AppleUSBHostInterfaceUserClient::sMethods in {bid}, got {len(hits)}")

    tbl_va = hits[0]
    span_va = tbl_va + 25 * 24
    span_fo = fk.va_to_off(span_va)
    old_span = bytes(fk.buf[span_fo : span_fo + 11 * 24])

    # Parse entries [25..35], verify addrDiv == 0 on all 11 chained fixups
    entries: list[tuple[int, bytes]] = []
    next_mask = 0xFFF << 51
    for i in range(11):
        eoff = i * 24
        fn_q = struct.unpack_from("<Q", old_span, eoff)[0]
        auth = (fn_q >> 63) & 1
        adiv = (fn_q >> 48) & 1
        if auth != 1 or adiv != 0:
            raise AssertionError(
                f"AppleUSBHostInterfaceUserClient::sMethods[{25 + i}] unexpected PAC flags "
                f"(auth={auth}, addrDiv={adiv})"
            )
        entries.append((fn_q, old_span[eoff + 8 : eoff + 24]))

    # Rotate left by 2: new[0..8] = old[2..10] (macOS 25..33), new[9..10] = old[0..1] (iOS extra)
    rotated = entries[2:] + entries[:2]
    new_span = bytearray(11 * 24)
    for i in range(11):
        slot_next = entries[i][0] & next_mask
        moved_fn = (rotated[i][0] & ~next_mask) | slot_next
        struct.pack_into("<Q", new_span, i * 24, moved_fn)
        new_span[i * 24 + 8 : i * 24 + 24] = rotated[i][1]

    fk.patch_bytes(
        "usb.interface_userclient_macos_selectors",
        span_va,
        bytes(new_span),
        expected=old_span,
        note="Rotate AppleUSBHostInterfaceUserClient::sMethods[25..35] left by 2 to match macOS selectors 25..33",
    )


def patch_sep_xart_no_timeout(fk: FilesetKernel) -> None:
    """Make AppleSEPManager::xartSEPSlaveEP ('xars') and xartSEPMasterEP ('xarm') fast-fail (1 ms).

    When /arm-io/sep/iop-sep-nub/xART is pruned from the DeviceTree, callers such as
    AppleSEPUserClient::DispatchUserClientLynxGetCPSN (triggered synchronously on the
    main thread by About This Mac / System Information -> AppleDeviceQueryService ->
    libFDR -> MGCopyAnswerWithError, as well as corerepaird/mobilerepaird), _setPowerState,
    and _xartShutdownForVolumeUnmount sleep 15,000 ms waiting for an xART SEP endpoint
    that will never attach.

    IMPORTANT: AppleSEPManager's waitForEndpoint treats timeout_ms == 0 as WAIT_FOREVER
    (`cbz w21 -> mov x22, #-1`), which permanently deadlocks callers in uninterruptible
    sleep (`U`). Switching `mov x2, x1` -> `mov w2, #1` (matching Apple's own 'log '
    endpoint lookup) bounds the wait to 1 ms when xART is absent while still returning
    immediately (0 ms) if xART is present.
    """
    sep = fk.entries.get("com.apple.driver.AppleSEPManager")
    if sep is None or "__TEXT_EXEC" not in sep.segments:
        return
    seg = sep.segments["__TEXT_EXEC"]
    patched = 0
    tags = (
        ("xars", 0x528E4E61, 0x72AF0C21),  # mov w1, #0x7273 ; movk w1, #0x7861, lsl #16
        ("xarm", 0x528E4DA1, 0x72AF0C21),  # mov w1, #0x726d ; movk w1, #0x7861, lsl #16
    )
    for off in range(8, seg.filesize - 8, 4):
        va = seg.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        for tag_name, exp0, exp1 in tags:
            if w0 == exp0 and w1 == exp1 and fk.read_u32(va - 8) == 0xAA0103E2:  # mov x2, x1
                fk.patch_u32(
                    f"sep.xart_{tag_name}_no_timeout",
                    va - 8,
                    0x52800022,  # mov w2, #1 (1 ms; 0 means WAIT_FOREVER/-1 in waitForEndpoint!)
                    expected_insn=0xAA0103E2,
                    note=f"Fast 1ms timeout in AppleSEPManager::xartSEP*EP ('{tag_name}') when xART is absent",
                )
                patched += 1
    if patched != 2:
        raise LookupError(f"Expected 2 AppleSEPManager xART ('xars'/'xarm') timeout sites, patched {patched}")


def patch_agx_opengl_bundle(fk: FilesetKernel, gpu_core_count: int | None = None) -> None:
    """Publish IOGLBundleName=AppleMetalOpenGLRenderer (and gpu-core-count) on AGXAccelerator in PRELINK_INFO.

    iPadOS AGXG* personalities only advertise `IOGLESBundleName=AppleMetalGLRenderer`,
    causing macOS OpenGL/CGL to fall back to `Apple Software Renderer` even though
    `/System/Library/Extensions/AppleMetalOpenGLRenderer.bundle` is present and loads
    cleanly. Also injects `gpu-core-count` when provided so System Information displays
    Total Number of Cores. Reclaims the unused Xcode `DTCompiler..DTXcodeBuild` block
    in-place to preserve exact PRELINK_INFO length (matching `patch_display_iomfbuuid`).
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
    extra = b"<key>IOGLBundleName</key><string>AppleMetalOpenGLRenderer</string>"
    if gpu_core_count is not None and gpu_core_count > 0 and b"<key>gpu-core-count</key>" not in orig_io:
        extra += f"<key>gpu-core-count</key><integer>{int(gpu_core_count)}</integer>".encode("ascii")
    ins = extra + needle
    new_io = orig_io.replace(needle, ins, 1)
    if len(new_io) > len(orig_span):
        raise RuntimeError(f"{bid.decode()} IOGLBundleName patch ({len(new_io)}B) exceeds span ({len(orig_span)}B)")
    repl = new_io + b" " * (len(orig_span) - len(new_io))
    fk.patch_bytes(
        "iokit.agx_opengl_bundle",
        fk.off_to_va(dt_s),
        repl,
        expected=orig_span,
        note=f"Set IOGLBundleName=AppleMetalOpenGLRenderer"
        + (f" + gpu-core-count={gpu_core_count}" if gpu_core_count else "")
        + f" on {bid.decode()}",
    )


def patch_vm_enable_swap(fk: FilesetKernel, use_vm_vol: bool = False) -> None:
    """Switch vm_compressor_mode from 32 (iPadOS no-swap) to 4 (macOS swap-enabled).

    iPadOS XNU already compiles in full encrypted compressed swap
    (`vm_compressor_backing_store`, `vm_swapfile_pager`, ephemeral in-kernel key
    with no SEP dependency), defaulting `vm_compressor_mode` in `__DATA_CONST`
    to 32 (`VM_PAGER_FREEZER_COMPRESSOR_NO_SWAP`) whereas macOS (`mac13g`) sets
    it to 4 (`VM_PAGER_COMPRESSOR_WITH_SWAP`).

    In split-volume layout (`use_vm_vol=True`), also retargets `swapfilename` in
    `__DATA` from `/private/var/vm/swapfile` to `/System/Volumes/VM/swapfile`
    so encrypted swapfiles live directly on the dedicated RW APFS VM volume.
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

    if use_vm_vol:
        old_prefix = b"/private/var/vm/swapfile\x00\x00\x00\x00"
        new_prefix = b"/System/Volumes/VM/swapfile\x00"
        data_seg = fk.entries["com.apple.kernel"].segments["__DATA"]
        d_off = fk.va_to_off(data_seg.vmaddr)
        pos = fk.buf.find(old_prefix, d_off, d_off + data_seg.filesize)
        if pos < 0:
            raise LookupError("Could not locate swapfilename '/private/var/vm/swapfile' in com.apple.kernel __DATA")
        fk.patch_bytes(
            "vm.swapfilename_vm_vol",
            fk.off_to_va(pos),
            new_prefix,
            expected=old_prefix,
            note="Retarget swapfilename to /System/Volumes/VM/swapfile (dedicated APFS VM volume)",
        )


def patch_memorystatus_desktop_swap(fk: FilesetKernel) -> None:
    """Prevent iPadOS CONFIG_JETSAM from killing drivers and panicking under desktop RAM spikes.

    Unlike macOS (!CONFIG_JETSAM), iPadOS XNU compiles in CONFIG_JETSAM:
      1) In vm_compressor (when VM_CONFIG_SWAP_IS_ACTIVE=1), hitting 98% of the in-RAM
         compressor ceiling sets sticky `memorystatus_vm_compressor_space_shortage = 1`
         and wakes `memorystatus_thread` before VM_swapout can flush segments to disk.
         Because macOS launchd does not populate iOS jetsam priority bands,
         memorystatus_thread kills DriverKit dexts (Wi-Fi/HID) and user processes.
      2) Once no jetsam victims remain, `memorystatus_thread` re-checks the sticky flag
         and unconditionally panics (`memorystatus: all %s victims exhausted`), even when
         compressed memory has already dropped back to 0% (OK).

    Matches desktop macOS behavior by bypassing the iPadOS-only compressor-space-shortage
    jetsam trigger (letting VM_swapout spill to /System/Volumes/VM/swapfile0..4) and
    making `memorystatus_thread` yield/sleep instead of panicking when victims are exhausted.
    """
    # 1. Bypass vm_compressor's CONFIG_JETSAM compressor-space-shortage wake when swap is active.
    ks_va = fk.find_cstring(b"memorystatus_kill_on_VM_compressor_space_shortage", "com.apple.kernel")
    ks_xrefs = fk.find_adrp_add_xrefs(ks_va, "com.apple.kernel")
    if len(ks_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to memorystatus_kill_on_VM_compressor_space_shortage, got {len(ks_xrefs)}")
    fn = ks_xrefs[0]
    for _ in range(96):
        if fk.read_u32(fn) == 0xD503237F:  # pacibsp
            break
        fn -= 4
    else:
        raise LookupError(f"Could not find pacibsp before {ks_xrefs[0]:#x}")

    flag_va = None
    for va in range(fn, fn + 0x40, 4):
        w = fk.read_u32(va)
        if (w & 0x9F000000) == 0x90000000:
            w2 = fk.read_u32(va + 4)
            if (w2 & 0xFF800000) == 0x91000000:
                immhi = (w >> 5) & 0x7FFFF
                immlo = (w >> 29) & 3
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                flag_va = ((va & ~0xFFF) + (imm << 12)) + ((w2 >> 10) & 0xFFF)
                break
    if flag_va is None:
        raise LookupError(f"Could not locate compressor_space_shortage flag in {fn:#x}")

    vm_xrefs = [x for x in fk.find_adrp_add_xrefs(flag_va, "com.apple.kernel") if abs(x - fn) > 0x100000]
    if len(vm_xrefs) < 2:
        raise LookupError(f"Expected >=2 vm_compressor xrefs to {flag_va:#x}, got {len(vm_xrefs)}")
    x1, x2 = vm_xrefs[0], vm_xrefs[1]
    tbz_va = None
    skip_va = None
    for va in range(x1 - 0x40, x1, 4):
        w = fk.read_u32(va)
        if (w & 0x7F000000) == 0x36000000:  # tbz
            imm = (w >> 5) & 0x3FFF
            if imm & 0x2000:
                imm -= 0x4000
            tgt = va + imm * 4
            if tgt > x2:
                tbz_va = va
                skip_va = tgt
                break
    if tbz_va is None or skip_va is None:
        raise LookupError(f"Could not locate VM_CONFIG_SWAP_IS_ACTIVE tbz before {x1:#x}")
    fk.patch_u32(
        "vm.compressor_no_jetsam_on_swap",
        tbz_va,
        fk.encode_b(tbz_va, skip_va),
        expected_insn=fk.read_u32(tbz_va),
        note=f"Bypass iPadOS CONFIG_JETSAM compressor-space-shortage wake so swap spills to VM volume ({tbz_va:#x} -> {skip_va:#x})",
    )

    # 2. Never panic in memorystatus_thread when jetsam victims are exhausted; yield/sleep instead.
    ve_va = fk.find_cstring(b"victims exhausted", "com.apple.kernel")
    ve_xrefs = fk.find_adrp_add_xrefs(ve_va, "com.apple.kernel")
    if len(ve_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'victims exhausted', got {len(ve_xrefs)}")
    panic_xr = ve_xrefs[0]
    branches: list[tuple[int, int]] = []
    for va in range(panic_xr - 0x1800, panic_xr, 4):
        w = fk.read_u32(va)
        tgt = None
        if (w & 0xFC000000) == 0x14000000:  # b
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            tgt = va + imm * 4
        elif (w & 0x7E000000) == 0x36000000:  # tbz / tbnz
            imm = (w >> 5) & 0x3FFF
            if imm & 0x2000:
                imm -= 0x4000
            tgt = va + imm * 4
        if tgt is not None and (panic_xr - 0x24) <= tgt <= panic_xr:
            branches.append((va, tgt))
    if len(branches) < 2:
        raise LookupError(f"Could not locate memorystatus_thread victims-exhausted check block before {panic_xr:#x}")
    last_b = branches[-1][0]
    tbz_sleep = last_b - 4
    w_sleep = fk.read_u32(tbz_sleep)
    if (w_sleep & 0x7F000000) != 0x36000000:
        raise LookupError(f"Expected tbz to sleep target before {last_b:#x}, got {w_sleep:#x}")
    imm = (w_sleep >> 5) & 0x3FFF
    if imm & 0x2000:
        imm -= 0x4000
    sleep_va = tbz_sleep + imm * 4
    first_check_va = branches[0][0] - 4
    fk.patch_u32(
        "vm.memorystatus_no_exhausted_panic",
        first_check_va,
        fk.encode_b(first_check_va, sleep_va),
        expected_insn=fk.read_u32(first_check_va),
        note=f"Yield/sleep instead of panicking in memorystatus_thread when jetsam victims exhausted ({first_check_va:#x} -> {sleep_va:#x})",
    )

    # 3. Prevent memorystatus_update_system_health from flagging compressor_exhausted ([x19, #0xf])
    #    purely on the iPadOS in-RAM compressor segment ceiling before VM_swapout flushes to disk.
    #    Real OOM (available_pages_below_critical, swap_exhausted, zone_map_is_exhausted) remains active.
    ce_va = fk.find_cstring(b"compressor_exhausted", "com.apple.kernel")
    ce_xrefs = fk.find_adrp_add_xrefs(ce_va, "com.apple.kernel")
    if len(ce_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'compressor_exhausted', got {len(ce_xrefs)}")
    ce_xr = ce_xrefs[0]
    ce_strb_va = None
    for va in range(ce_xr - 0x600, ce_xr, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # cset wR, hi (csinc wR, wzr, wzr, ls == 0x1A9F97E0 | rd) followed by strb wR, [x19, #0xf] (0x39003E60 | rd)
        if (w0 & 0xFFFFFFE0) == 0x1A9F97E0 and (w1 & 0xFFFFFFE0) == 0x39003E60 and (w0 & 31) == (w1 & 31):
            ce_strb_va = va + 4
            break
    if ce_strb_va is None:
        raise LookupError(f"Could not locate compressor_exhausted store before {ce_xr:#x}")
    fk.patch_u32(
        "vm.memorystatus_no_compressor_exhausted",
        ce_strb_va,
        0x39003E7F,  # strb wzr, [x19, #0xf]
        expected_insn=fk.read_u32(ce_strb_va),
        note=f"Suppress iPadOS in-RAM compressor_exhausted jetsam trigger so VM_swapout spills to VM volume ({ce_strb_va:#x})",
    )

    # 4. Disable iPadOS CONFIG_JETSAM ActiveSoft highwater kills (JETSAM_REASON_MEMORY_HIGHWATER = 2)
    #    inside _memorystatus_thread. On real macOS (!CONFIG_JETSAM), ActiveSoft limits in launchd
    #    plists (e.g. 15 MB for XprotectService / PluginService / com.apple.dock.extra, 70 MB for
    #    secinitd / linkd) are non-fatal hints. On iPadOS XNU, memorystatus_thread's highwater pass
    #    SIGKILLs XprotectService mid-YARA scan (breaking Gatekeeper/notarization for BBEdit &
    #    ad-hoc overrides) and churns secinitd/linkd/dock.extra even with >800 MB free RAM + swap.
    #    Real critical OOM kills (_memstat_kill_top_process) remain untouched.
    hw_str_va = fk.find_cstring(b"killing_highwater_process", "com.apple.kernel")
    hw_xrefs = fk.find_adrp_add_xrefs(hw_str_va, "com.apple.kernel")
    if not hw_xrefs:
        raise LookupError("Could not find xref to 'killing_highwater_process' in com.apple.kernel")
    # Locate the unique `mov w1, #2 ; mov x2, xR ; bl _memorystatus_kill_proc` inside _memorystatus_thread
    # (near the victims-exhausted xref we already resolved inside _memorystatus_thread).
    mt_lo = panic_xr - 0x2000
    mt_hi = panic_xr
    hiwat_bl_va = None
    for va in range(mt_lo, mt_hi, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        # mov w1, #2 (0x52800041) ; mov x2, xR (0xAA..03E2) ; bl <kill_proc>
        if w0 == 0x52800041 and (w1 & 0xFFE0FFFF) == 0xAA0003E2 and (w2 & 0xFC000000) == 0x94000000:
            hiwat_bl_va = va + 8
            break
    if hiwat_bl_va is None:
        raise LookupError("Could not locate JETSAM_REASON_MEMORY_HIGHWATER (2) kill call in _memorystatus_thread")

    # Find the loop-body `cbz x26, done_unlock` preceding hiwat_bl_va (within -0x200 bytes)
    done_unlock_va = None
    for va in range(hiwat_bl_va - 0x200, hiwat_bl_va, 4):
        w = fk.read_u32(va)
        if (w & 0xFF00001F) == 0xB400001A:  # cbz x26, done_unlock
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            cand = va + imm19 * 4
            if cand > hiwat_bl_va and fk.read_u32(cand - 4) == 0x52800018:  # mov w24, #0
                done_unlock_va = cand - 4
                break
    if done_unlock_va is None:
        raise LookupError(f"Could not locate highwater loop unlock epilogue after {hiwat_bl_va:#x}")

    # Walk back from hiwat_bl_va to find the highwater-case entry right after proc_list_lock acquire:
    # `adrp x8, ... ; ldr x21, [x8, ...] ; cbz x21, ... ; mov x25, #0 ; mov w24, #0 ; b <loop>`
    hiwat_entry_va = None
    for va in range(hiwat_bl_va - 0x500, hiwat_bl_va - 0x100, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        w3 = fk.read_u32(va + 12)
        w4 = fk.read_u32(va + 16)
        w5 = fk.read_u32(va + 20)
        if (
            (w0 & 0x9F000000) == 0x90000000  # adrp
            and (w1 & 0xFFC0001F) == 0xF9400015  # ldr x21, [...]
            and (w2 & 0xFF00001F) == 0xB4000015  # cbz x21, ...
            and w3 == 0xD2800019  # mov x25, #0
            and w4 == 0x52800018  # mov w24, #0
            and (w5 & 0xFC000000) == 0x14000000  # b <loop>
        ):
            hiwat_entry_va = va
            break
    if hiwat_entry_va is None:
        raise LookupError(f"Could not locate highwater scan entry before {hiwat_bl_va:#x}")

    fk.patch_u32(
        "vm.memorystatus_no_highwater_kill",
        hiwat_entry_va,
        fk.encode_b(hiwat_entry_va, done_unlock_va),
        expected_insn=fk.read_u32(hiwat_entry_va),
        note=(
            f"Disable iPadOS ActiveSoft highwater jetsam kills (JETSAM_REASON_MEMORY_HIGHWATER) "
            f"to match desktop macOS ({hiwat_entry_va:#x} -> {done_unlock_va:#x})"
        ),
    )

    # 5. Disable iPadOS CONFIG_JETSAM vm-pageshortage & compressor-thrashing mass-kills inside
    #    memorystatus_pick_action while NVMe swap is active. On real macOS (!CONFIG_JETSAM),
    #    transient RAM bursts (e.g. Rosetta oahd-helper AOT compiling Chromium, Geekbench MC,
    #    TV/Music) spill to /System/Volumes/VM/swapfile0..N instead of killing WindowServer,
    #    AppleBCMWLAN, AppleUserHIDDrivers, and desktop apps on iPadOS's low-free-page threshold.
    #    Real OOM kills (swap_exhausted [x1, #5], zone_map_exhausted [x1, #0x10/#0x11]) and
    #    graceful idle-exit cleanup remain 100% active.
    ush_va = ce_strb_va
    for _ in range(128):
        if fk.read_u32(ush_va) == 0xD503237F:  # pacibsp
            break
        ush_va -= 4
    else:
        raise LookupError(f"Could not find memorystatus_update_system_health prologue before {ce_strb_va:#x}")

    pick_va = None
    no_spin_beq_va = None
    no_spin_tgt_va = None
    for va in range(mt_lo, mt_hi, 4):
        w = fk.read_u32(va)
        if (w & 0xFC000000) == 0x94000000:  # bl
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            if va + imm * 4 == ush_va:
                for off in range(8, 32, 4):
                    w2 = fk.read_u32(va + off)
                    w3 = fk.read_u32(va + off + 4)
                    if (w2 & 0xFC000000) == 0x94000000 and w3 == 0x7100301F:  # bl ; cmp w0, #0xc
                        imm2 = w2 & 0x3FFFFFF
                        if imm2 & 0x2000000:
                            imm2 -= 0x4000000
                        pick_va = va + off + imm2 * 4
                        w4 = fk.read_u32(va + off + 8)
                        if (w4 & 0xFF00001F) == 0x54000000:  # b.eq <sleep_va>
                            imm19 = (w4 >> 5) & 0x7FFFF
                            if imm19 & (1 << 18):
                                imm19 -= 1 << 19
                            no_spin_beq_va = va + off + 8
                            no_spin_tgt_va = no_spin_beq_va + imm19 * 4
                        break
                if pick_va is not None:
                    break
    if pick_va is None:
        raise LookupError("Could not locate memorystatus_pick_action call in _memorystatus_thread")
    if no_spin_beq_va is None or no_spin_tgt_va is None:
        raise LookupError("Could not locate `b.eq <sleep>` after `cmp w0, #0xc` in _memorystatus_thread")
    fk.patch_u32(
        "vm.memorystatus_thread_no_spin",
        no_spin_beq_va,
        fk.encode_b(no_spin_beq_va, no_spin_tgt_va),
        expected_insn=fk.read_u32(no_spin_beq_va),
        note=(
            f"Prevent VM_memorystatus_1 priority-95 busy-loop (32-67% kernel_task CPU) when "
            f"soft-limit jetsam has no killable victims ({no_spin_beq_va:#x} -> {no_spin_tgt_va:#x})"
        ),
    )

    # 5b. Skip _memstat_get_system_status / proc_list_lock walk on every VM_memorystatus_1
    #     wakeup and zero `memorystatus_jetsam_threads_active` so _vm_pageout_scan /
    #     _vm_compressor_put / _vm_consider_waking_compactor_swapper do not wake priority-95
    #     VM_memorystatus_1 thousands of times/sec only for vm.memorystatus_thread_no_spin to
    #     immediately go back to sleep (was burning ~83% of a core + stalling proc_list_lock).
    mt_entry_va = None
    for va in range(no_spin_beq_va - 0x400, no_spin_beq_va, 4):
        if fk.read_u32(va) == 0xD503237F:  # pacibsp
            mt_entry_va = va
            break
    if mt_entry_va is None:
        raise LookupError(f"Could not find _memorystatus_thread prologue before {no_spin_beq_va:#x}")

    sched_wait_va = None
    init_tbnz_va = None
    for va in range(mt_entry_va, mt_entry_va + 0x140, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # Early sleep block before init check: `adrp x16, ... ; add x16, x16, ... ; mov x17, #0xd507`
        if (
            sched_wait_va is None
            and (w0 & 0x9F00001F) == 0x90000010  # adrp x16, ...
            and (w1 & 0xFF8003FF) == 0x91000210  # add x16, x16, #imm
            and fk.read_u32(va + 8) == 0xD29AA0F1  # mov x17, #0xd507
        ):
            sched_wait_va = va
        # `ldrb w8, [x19]` (0x39400268) ; `tbnz w8, #0, <loop_body>` (0x3700....)
        if (
            init_tbnz_va is None
            and w0 == 0x39400268
            and (w1 & 0xFFF8001F) == 0x37000008
        ):
            init_tbnz_va = va + 4
    if sched_wait_va is None or init_tbnz_va is None:
        raise LookupError(
            f"Could not locate _memorystatus_thread early sleep target ({sched_wait_va}) / "
            f"init tbnz ({init_tbnz_va}) in {mt_entry_va:#x}"
        )
    delta_insns = (sched_wait_va - init_tbnz_va) // 4
    if not (-0x2000 <= delta_insns < 0x2000):
        raise LookupError(f"tbnz range overflow: {init_tbnz_va:#x} -> {sched_wait_va:#x}")
    tbnz_sleep_insn = 0x37000008 | ((delta_insns & 0x3FFF) << 5)
    fk.patch_u32(
        "vm.memorystatus_thread_early_sleep",
        init_tbnz_va,
        tbnz_sleep_insn,
        expected_insn=fk.read_u32(init_tbnz_va),
        note=(
            f"Skip _memstat_get_system_status/proc_list_lock scan on VM_memorystatus_1 wakeups "
            f"({init_tbnz_va:#x} -> {sched_wait_va:#x})"
        ),
    )

    mjt_str_va = fk.find_cstring(b"max_jetsam_threads\x00", "com.apple.kernel")
    mjt_xrefs = fk.find_adrp_add_xrefs(mjt_str_va, "com.apple.kernel")
    if len(mjt_xrefs) != 1:
        raise LookupError(f"Expected 1 xref to 'max_jetsam_threads', got {len(mjt_xrefs)}")
    max_jt_va = None
    for va in range(mjt_xrefs[0], mjt_xrefs[0] + 0x24, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFF800000) == 0x91000000 and (w0 & 31) == ((w1 >> 5) & 31):
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            cand = ((va & ~0xFFF) + (imm << 12)) + ((w1 >> 10) & 0xFFF)
            if cand != mjt_str_va:
                max_jt_va = cand
                break
    if max_jt_va is None:
        raise LookupError(f"Could not resolve max_jetsam_threads variable near {mjt_xrefs[0]:#x}")
    active_jt_va = max_jt_va - 4
    active_xrefs = fk.find_adrp_add_xrefs(active_jt_va, "com.apple.kernel")
    if len(active_xrefs) < 10 or fk.read_u32(active_jt_va) != 1:
        raise LookupError(
            f"Unexpected memorystatus_jetsam_threads_active @ {active_jt_va:#x}: "
            f"val={fk.read_u32(active_jt_va)}, xrefs={len(active_xrefs)}"
        )
    fk.patch_bytes(
        "vm.memorystatus_no_wake",
        active_jt_va,
        struct.pack("<I", 0),
        expected=struct.pack("<I", 1),
        note=(
            f"Set memorystatus_jetsam_threads_active 1 -> 0 ({active_jt_va:#x}) so VM pageout/"
            f"compressor paths never wake priority-95 VM_memorystatus_1 (matches !CONFIG_JETSAM macOS)"
        ),
    )

    ps_tbz_va = None
    ps_skip_va = None
    th_tbnz_va = None
    for va in range(pick_va, pick_va + 0x60, 4):
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        # ldrb wR, [x1, #2] ; tbz wR, #0, skip
        if ps_tbz_va is None and (w0 & 0xFFFFFFE0) == 0x39400820 and (w1 & 0xFFF8001F) == (0x36000000 | (w0 & 31)):
            imm14 = (w1 >> 5) & 0x3FFF
            if imm14 & 0x2000:
                imm14 -= 0x4000
            ps_tbz_va = va + 4
            ps_skip_va = ps_tbz_va + imm14 * 4
        # ldrb wR, [x1, #0xe] ; tbnz wR, #0, thrash
        if th_tbnz_va is None and (w0 & 0xFFFFFFE0) == 0x39403820 and (w1 & 0xFFF8001F) == (0x37000000 | (w0 & 31)):
            th_tbnz_va = va + 4
    if ps_tbz_va is None or ps_skip_va is None or th_tbnz_va is None:
        raise LookupError(f"Could not locate vm-pageshortage/thrashing checks in memorystatus_pick_action ({pick_va:#x})")

    fk.patch_u32(
        "vm.memorystatus_no_pageshortage_kill",
        ps_tbz_va,
        fk.encode_b(ps_tbz_va, ps_skip_va),
        expected_insn=fk.read_u32(ps_tbz_va),
        note=f"Skip iPadOS vm-pageshortage jetsam mass-kills while NVMe swap is active ({ps_tbz_va:#x} -> {ps_skip_va:#x})",
    )
    fk.patch_u32(
        "vm.memorystatus_no_thrashing_kill",
        th_tbnz_va,
        0xD503201F,  # nop
        expected_insn=fk.read_u32(th_tbnz_va),
        note=f"Skip iPadOS compressor-thrashing jetsam kills while NVMe swap is active ({th_tbnz_va:#x})",
    )

    # 6. Also zero the remaining iPadOS-only thrashing health flags at their source inside
    #    memorystatus_update_system_health so secondary checks in memorystatus_pick_action
    #    (e.g. [x1, #0xe] at +0x1a4, [x1, #5] when memorystatus_swap_all_apps==0, and
    #    [x1, #0x13] fc-thrashing) cannot kill AppleBCMWLAN / AppleUserHIDDrivers / WindowServer
    #    while NVMe swap is active. Real OOM (swap_out_of_space [x19, #0x10], swap_low_on_space
    #    [x19, #0x11], zone_map_exhausted) and graceful idle-exit remain intact.
    ct_strb_va = None   # strb wR, [x19, #0xe]  (0x39003A60 | rd)
    vt_strb_va = None   # strb w0, [x19, #5]    (0x39001660) — after bl _vm_compressor_is_thrashing
    fc_strb_va = None   # strb wR, [x19, #0x13] (0x39004E60 | rd)
    for va in range(ush_va, ush_va + 0x2B0, 4):
        w = fk.read_u32(va)
        if ct_strb_va is None and (w & 0xFFFFFFE0) == 0x39003A60 and (w & 31) != 31:
            ct_strb_va = va
        if fc_strb_va is None and (w & 0xFFFFFFE0) == 0x39004E60 and (w & 31) != 31:
            fc_strb_va = va
        if vt_strb_va is None and w == 0x39001660:
            # Confirm preceded within 8 bytes by bl _vm_compressor_is_thrashing
            if (fk.read_u32(va - 8) & 0xFC000000) == 0x94000000 or (fk.read_u32(va - 4) & 0xFC000000) == 0x94000000:
                vt_strb_va = va
    if ct_strb_va is None or vt_strb_va is None or fc_strb_va is None:
        raise LookupError(
            f"Could not locate all thrashing health stores in memorystatus_update_system_health ({ush_va:#x}): "
            f"ct={ct_strb_va} vt={vt_strb_va} fc={fc_strb_va}"
        )
    fk.patch_u32(
        "vm.memorystatus_health_no_comp_thrash",
        ct_strb_va,
        0x39003A7F,  # strb wzr, [x19, #0xe]
        expected_insn=fk.read_u32(ct_strb_va),
        note=f"Zero iPadOS compressor_thrashing health flag at source ({ct_strb_va:#x})",
    )
    fk.patch_u32(
        "vm.memorystatus_health_no_vm_thrash",
        vt_strb_va,
        0x3900167F,  # strb wzr, [x19, #5]
        expected_insn=fk.read_u32(vt_strb_va),
        note=f"Zero iPadOS non-app-swap vm_compressor_is_thrashing health flag ({vt_strb_va:#x})",
    )
    fk.patch_u32(
        "vm.memorystatus_health_no_fc_thrash",
        fc_strb_va,
        0x39004E7F,  # strb wzr, [x19, #0x13]
        expected_insn=fk.read_u32(fc_strb_va),
        note=f"Zero iPadOS fc_thrashing health flag at source ({fc_strb_va:#x})",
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


def patch_endless_socket_waits(fk: FilesetKernel) -> None:
    """Keep a program that is killed at a bad moment from hanging the whole network.

    Some loops of Apple's socket code wait with msleep(PSOCK | PCATCH) for another thread and ignore the result. While a
    program is being killed, msleep() returns at once and never lets go of the socket's lock: the loop spins forever,
    the other thread waits for that lock, and behind it the input thread of Wi-Fi and every new UDP socket. Without
    PCATCH, as in Apple's newest loop of this kind, it sleeps until the other thread is done.
    """
    kernel = "com.apple.kernel"
    seg = fk.entries[kernel].segments["__TEXT"]
    wait, uninterruptible = 0x52802301, 0x52800301  # mov w1, #(PSOCK | PCATCH); mov w1, #PSOCK
    hits = {}
    for text, count in (
        (b"inp_sndinprog_cnt", 2),
        (b"inp_enter_bind_in_progress", 1),
        (b"so_acquire_accept_list", 2),
        (b"kcb_require_clearing", 8),
        (b"kcb_usecount", 4),
        (b"kctl_tbl_growing", 1),
    ):
        pos = fk.buf.find(b"\x00" + text + b"\x00", seg.fileoff, seg.fileoff + seg.filesize)
        refs = fk.find_adrp_add_xrefs(fk.off_to_va(pos + 1), kernel) if pos != -1 else []
        found = set()
        for ref in refs:
            va = next((v for v in range(ref, ref + 0x80, 4) if fk.read_u32(v) in (wait, uninterruptible)), None)
            if va and fk.read_u32(va) == uninterruptible:
                continue
            call = next((v for v in range(va, va + 0x20, 4) if fk.read_u32(v) >> 26 == 0x25), None) if va else None
            if call is None or not _loops_back(fk, call + 4, va):
                raise LookupError(f"Unknown code around the wait {text.decode()} at {ref:#x}")
            found.add(va)
            hits[va] = text.decode()
        if len(found) != count:
            raise LookupError(f"Expected {count} waits {text.decode()}, found {len(found)}")
    for va, text in sorted(hits.items()):
        fk.patch_u32(
            f"bsd.endless_wait_{text}", va, uninterruptible, expected_insn=wait, note="msleep() without PCATCH"
        )


def _loops_back(fk: FilesetKernel, va: int, top: int) -> bool:
    """True if the code at `va` ignores x0 and a conditional branch near it goes back to `top` or before it."""
    for pc in range(va, va + 0x20, 4):
        w = fk.read_u32(pc)
        if w & 0x7E000000 == 0x34000000 or w & 0xFF000010 == 0x54000000:  # cbz, cbnz, b.cond
            disp = (w >> 5) & 0x7FFFF
            disp -= (disp & 0x40000) << 1
        elif w & 0x7E000000 == 0x36000000:  # tbz, tbnz
            disp = (w >> 5) & 0x3FFF
            disp -= (disp & 0x2000) << 1
        else:
            continue
        return w & 0x1F != 0 and pc + 4 * disp <= top
    return False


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
    if not hits:
        # older iPadOS (A12) AppleSmartBatteryManagerEmbedded reads CHCC/BPEX instead of BPCC.
        has_bpex = any(
            fk.read_u32(te.vmaddr + off) == 0x5288AB01 and fk.read_u32(te.vmaddr + off + 4) == 0x72A84A01
            for off in range(0, te.filesize - 4, 4)
        )
        if has_bpex:
            return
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

    cave_budget = 0x1e0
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


def patch_nullfs_and_nvram_boot_args(fk: FilesetKernel, cave_dir: Path) -> None:
    """Register real macOS nullfs (for App Translocation) and reflect live boot-args in IODTNVRAM.

    1. Registers `"nullfs"` (VT_NULLFS = 22) via `_vfstable_add` right after `_vfsinit` completes,
       reusing the kernel's compiled-in PAC-signed `nullfs_vfsops` (with an idempotent `_nullfs_init`
       guard), accepting `com.apple.private.nullfs_allow` alongside root/bindfs-allow in both
       `nullfs_mount` and `nullfs_unmount`, and transparently skipping macOS's 8-byte
       `struct null_mount_conf` prefix in `nullfs_mount` `user_data`.
    2. Reflects `PE_boot_args()` read-only in `IODTNVRAM::copyPropertyWithGUIDAndName` and
       `IODTNVRAM::dictionaryWithProperties` so `nvram boot-args` and `nvram -p` show the real
       active boot arguments without ever mutating `_nvramDict` or physical NOR.
    """
    import json
    from .config import resolve_symmap_path

    sym_p = resolve_symmap_path(fk.source_path)
    if not sym_p.is_file():
        from .symmap import build_symbol_map
        if not fk.source_path:
            raise FileNotFoundError(f"patch_nullfs_and_nvram_boot_args requires symmap at {sym_p}")
        build_symbol_map(Path(fk.source_path), sym_p, verbose=True)
    syms: dict[str, int] = json.loads(sym_p.read_text())["symbols"]

    req_syms = (
        "_vfsinit",
        "_vfstable_add",
        "_nullfs_init",
        "_copyin",
        "_copyinstr",
        "_IOCurrentTaskHasEntitlement",
        "_PE_boot_args",
        "__ZN8OSString11withCStringEPKc",
        "__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase",
        "__ZNK8OSObject7releaseEv",
        "__ZNK9IODTNVRAM27copyPropertyWithGUIDAndNameEPKhPKc",
        "__ZNK9IODTNVRAM24dictionaryWithPropertiesEv",
    )
    missing = [s for s in req_syms if s not in syms]
    if missing:
        raise LookupError(f"patch_nullfs_and_nvram_boot_args missing symbols: {missing}")

    # 1. Locate `nullfs_vfsops` dynamically from the compiled-in `bindfs` `struct vfstable`.
    k_ent = fk.entries["com.apple.kernel"]
    nullfs_vfsops_va = None
    for sname in ("__DATA", "__DATA_CONST"):
        seg = k_ent.segments.get(sname)
        if seg is None:
            continue
        start = seg.fileoff
        end = start + seg.filesize
        pos = fk.buf.find(b"bindfs\x00\x00", start, end)
        while pos >= 0:
            if pos >= start + 8 and (pos % 8) == 0:
                typenum = struct.unpack_from("<I", fk.buf, pos + 0x10)[0]
                if typenum == 23:  # VT_BINDFS
                    raw_ptr = struct.unpack_from("<Q", fk.buf, pos - 8)[0]
                    if (raw_ptr >> 51) != 0:
                        cand = fk.base_va + (raw_ptr & 0x3FFFFFFF)
                    else:
                        cand = raw_ptr
                    nullfs_vfsops_va = cand
                    break
            pos = fk.buf.find(b"bindfs\x00\x00", pos + 8, end)
        if nullfs_vfsops_va is not None:
            break
    if nullfs_vfsops_va is None:
        raise LookupError("Could not locate bindfs struct vfstable -> nullfs_vfsops")

    # 2. Locate `_vfsinit`'s epilogue `retab` (0xD65F0FFF).
    vfsinit_va = syms["_vfsinit"]
    vfsinit_retab_va = None
    for off in range(0, 0x800, 4):
        va = vfsinit_va + off
        if fk.read_u32(va) == 0xD65F0FFF:
            vfsinit_retab_va = va
            break
    if vfsinit_retab_va is None:
        raise LookupError(f"Could not locate retab in _vfsinit ({vfsinit_va:#x})")

    # 3. Verify `_nullfs_init` entry `pacibsp`.
    nullfs_init_va = syms["_nullfs_init"]
    if fk.read_u32(nullfs_init_va) != 0xD503237F:
        raise LookupError(f"Expected pacibsp at _nullfs_init ({nullfs_init_va:#x})")

    # 4. Locate `nullfs_mount` auth gate, `bl _copyinstr`, and `nullfs_unmount` auth gate.
    bf_va = fk.find_cstring(b"com.apple.private.bindfs-allow\x00", "com.apple.kernel")
    bf_xrefs = fk.find_adrp_add_xrefs(bf_va, "com.apple.kernel")
    mount_auth_va = None
    mount_copyinstr_va = None
    unmount_auth_va = None
    copyinstr_va = syms["_copyinstr"]
    for xr in bf_xrefs:
        w12 = fk.read_u32(xr + 12)
        w16 = fk.read_u32(xr + 16)
        w20 = fk.read_u32(xr + 20)
        if w12 in (0xD73F0911, 0xB9401A80) and (w16 & 0xFF00001F) == 0x34000000 and w20 == 0x52800020:
            mount_auth_va = xr + 12
            for d in range(0x20, 0x160, 4):
                cva = xr + d
                w = fk.read_u32(cva)
                if (w & 0xFC000000) == 0x94000000:
                    imm = w & 0x03FFFFFF
                    if imm & (1 << 25):
                        imm -= 1 << 26
                    if cva + imm * 4 == copyinstr_va:
                        mount_copyinstr_va = cva
                        break
        elif w12 == 0xD73F0911 and (w16 & 0xFF00001F) == 0x34000000 and w20 == 0xF94006A8:
            unmount_auth_va = xr + 12
    if mount_auth_va is None or mount_copyinstr_va is None or unmount_auth_va is None:
        raise LookupError(
            f"Could not locate nullfs hooks (mount_auth={mount_auth_va}, "
            f"copyinstr={mount_copyinstr_va}, unmount_auth={unmount_auth_va})"
        )

    # 4b. Locate `null_lookup` (`mov x22, x16; ldr x8, [x20, #0xe0]`) via the non-mount `bl _null_nodeget` caller.
    null_lookup_va = None
    null_lookup_done_va = None
    null_nodeget_va = syms.get("_null_nodeget")
    if null_nodeget_va is not None:
        kt_seg = k_ent.segments["__TEXT_EXEC"]
        kt_fo = fk.va_to_off(kt_seg.vmaddr)
        for off in range(0, kt_seg.filesize, 4):
            w = struct.unpack_from("<I", fk.buf, kt_fo + off)[0]
            if (w & 0xFC000000) == 0x94000000:
                imm = w & 0x03FFFFFF
                if imm & (1 << 25):
                    imm -= 1 << 26
                cva = kt_seg.vmaddr + off
                if cva + imm * 4 == null_nodeget_va:
                    # Scan backward in null_lookup for `mov x22, x16; ldr x8, [x20, #0xe0]`
                    for back in range(4, 0x180, 4):
                        bva = cva - back
                        if fk.read_u32(bva) == 0xAA1003F6 and fk.read_u32(bva + 4) == 0xF9407288:
                            null_lookup_va = bva
                            # Preceding `b null_lookup_done` right at bva - 4 (end of '.'/'..' return block)
                            bw = fk.read_u32(bva - 4)
                            if (bw & 0xFC000000) == 0x14000000:
                                bimm = bw & 0x03FFFFFF
                                if bimm & (1 << 25):
                                    bimm -= 1 << 26
                                null_lookup_done_va = (bva - 4) + bimm * 4
                            break
        if null_lookup_va is None or null_lookup_done_va is None:
            raise LookupError("Could not locate null_lookup hook site for macOS AppTranslocation /d/ root")

    # 4c. Locate `ldr x8, [x19, #8]` in nullfs_getattr, right after it has set va_fsid64 (vap + 0x188).
    nullfs_getattr_va = None
    if null_nodeget_va is not None:
        getattr_seq = (0xF900C509, 0xF9400A68, 0xF9400109, 0xB2570129, 0xF9000109, 0xF9400668)
        getattr_hits = [
            va + 20
            for va in range(null_nodeget_va, null_nodeget_va + 0x2000, 4)
            if all(fk.read_u32(va + 4 * i) == w for i, w in enumerate(getattr_seq))
        ]
        if len(getattr_hits) != 1:
            raise LookupError(f"Expected 1 nullfs_getattr hook site, got {len(getattr_hits)}")
        nullfs_getattr_va = getattr_hits[0]

    # 5. Locate `IODTNVRAM::copyPropertyWithGUIDAndName` entry & `dictionaryWithProperties` `retab`.
    nv_copy_va = syms["__ZNK9IODTNVRAM27copyPropertyWithGUIDAndNameEPKhPKc"]
    if fk.read_u32(nv_copy_va) != 0xD503237F:
        raise LookupError(f"Expected pacibsp at IODTNVRAM::copyPropertyWithGUIDAndName ({nv_copy_va:#x})")
    nv_dict_va = syms["__ZNK9IODTNVRAM24dictionaryWithPropertiesEv"]
    nv_dict_retab_va = None
    for off in range(0, 0x800, 4):
        va = nv_dict_va + off
        if fk.read_u32(va) == 0xD65F0FFF:
            nv_dict_retab_va = va
            break
    if nv_dict_retab_va is None:
        raise LookupError(f"Could not locate retab in IODTNVRAM::dictionaryWithProperties ({nv_dict_va:#x})")

    # 5b. Locate AppleT8020DART::_handleFatalException `ldr w8, [sp, #0x84]; cbnz w8, panic; ldr d0, [x19, #0x10]; rev64 v0.2s, v0.2s`.
    dart_fault_va = None
    dart_ent = fk.entries.get("com.apple.driver.AppleT8020DART")
    if dart_ent is not None and "__TEXT_EXEC" in dart_ent.segments:
        dtx = dart_ent.segments["__TEXT_EXEC"]
        for off in range(0, dtx.filesize - 16, 4):
            va = dtx.vmaddr + off
            w0 = fk.read_u32(va)
            w1 = fk.read_u32(va + 4)
            w2 = fk.read_u32(va + 8)
            w3 = fk.read_u32(va + 12)
            if (
                w0 == 0xB94087E8  # ldr w8, [sp, #0x84]
                and (w1 & 0xFF00001F) == 0x35000008  # cbnz w8, panic
                and w2 == 0xFD400A60  # ldr d0, [x19, #0x10]
                and w3 == 0x0EA00C00  # rev64 v0.2s, v0.2s
            ):
                dart_fault_va = va
                break

    # 6. Allocate cave slot (at +0xA000 of zero-rdep AppleConvergedIPCBBControl, or kernel slack).
    cave_budget = 0x1000
    bb = _cave_donor(fk)
    if bb is not None and "__TEXT_EXEC" in bb.segments:
        cave_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0xA000 + 15) & ~15
        fk._allocated_caves.append((cave_va, cave_va + cave_budget))
        expected_code: bytes | None = None
    else:
        cave_va = fk.allocate_exec_cave(cave_budget, align=16, near_va=vfsinit_va)
        expected_code = b"\x00" * cave_budget
    data_va = fk.allocate_data_cave(0x20, align=16)

    cave_src = cave_dir / "nullfs_nvram_cave.c"
    code, csyms, bss_sz = compile_cave(
        cave_src,
        code_va=cave_va,
        data_va=data_va,
        externals={
            "copyin": syms["_copyin"],
            "copyinstr": copyinstr_va,
            "vfstable_add": syms["_vfstable_add"],
            "io_current_task_has_entitlement": syms["_IOCurrentTaskHasEntitlement"],
            "pe_boot_args": syms["_PE_boot_args"],
            "os_string_with_cstring": syms["__ZN8OSString11withCStringEPKc"],
            "os_dict_set_object_cstr": syms["__ZN12OSDictionary9setObjectEPKcPK15OSMetaClassBase"],
            "os_object_release": syms["__ZNK8OSObject7releaseEv"],
            "vnode_ref_ext": syms["_vnode_ref_ext"],
            "vnode_rele_ext": syms["_vnode_rele_ext"],
            "vnode_parent": syms["_vnode_parent"],
            "vnode_getname": syms["_vnode_getname"],
            "vnode_putname": syms["_vnode_putname"],
            "null_getnewvnode": syms["_null_getnewvnode"],
            "vnode_mount": syms["_vnode_mount"],
            "nullfs_getattr_resume": (nullfs_getattr_va + 4) if nullfs_getattr_va is not None else (nullfs_init_va + 4),
            "nullfs_vfsops_sym": nullfs_vfsops_va,
            "nullfs_init_resume": nullfs_init_va + 4,
            "null_lookup_done": null_lookup_done_va if null_lookup_done_va is not None else (nullfs_init_va + 4),
            "null_lookup_resume": (null_lookup_va + 4) if null_lookup_va is not None else (nullfs_init_va + 4),
            "nvram_copy_prop_resume": nv_copy_va + 4,
            "dart_fault_resume": (dart_fault_va + 4) if dart_fault_va is not None else (nv_copy_va + 4),
        },
    )
    if len(code) > cave_budget or bss_sz > 0x20:
        raise RuntimeError(f"nullfs_nvram_cave exceeded budget: code={len(code):#x}, bss={bss_sz:#x}")

    fk.patch_bytes(
        "cave.nullfs_nvram_code",
        cave_va,
        code,
        expected=expected_code[: len(code)] if expected_code is not None else None,
        note=f"Compiled {cave_src.name} ({len(code)} B code, {bss_sz} B bss)",
    )
    fk.patch_u32(
        "nullfs.vfsinit_register",
        vfsinit_retab_va,
        fk.encode_b(vfsinit_retab_va, csyms["cave_vfsinit_register_nullfs_tramp"]),
        expected_insn=0xD65F0FFF,
        note="Register real macOS nullfs (VT_NULLFS=22) via _vfstable_add after _vfsinit",
    )
    fk.patch_u32(
        "nullfs.init_idempotent",
        nullfs_init_va,
        fk.encode_b(nullfs_init_va, csyms["cave_nullfs_init_guard_tramp"]),
        expected_insn=0xD503237F,
        note="Guard _nullfs_init so registering nullfs reuses bindfs hash table cleanly",
    )
    fk.patch_u32(
        "nullfs.mount_auth",
        mount_auth_va,
        fk.encode_b(mount_auth_va, csyms["cave_nullfs_mount_auth_tramp"], link=True),
        expected_insn=fk.read_u32(mount_auth_va),
        note="Allow root, com.apple.private.nullfs_allow, or bindfs-allow in nullfs_mount",
    )
    fk.patch_u32(
        "nullfs.mount_copyinstr_conf",
        mount_copyinstr_va,
        fk.encode_b(mount_copyinstr_va, csyms["cave_nullfs_copyinstr"], link=True),
        expected_insn=fk.read_u32(mount_copyinstr_va),
        note="Skip 8-byte macOS struct null_mount_conf prefix in nullfs_mount user_data",
    )
    fk.patch_u32(
        "nullfs.unmount_auth",
        unmount_auth_va,
        fk.encode_b(unmount_auth_va, csyms["cave_nullfs_unmount_auth_tramp"], link=True),
        expected_insn=0xD73F0911,
        note="Allow root, com.apple.private.nullfs_allow, or bindfs-allow in nullfs_unmount",
    )
    fk.patch_u32(
        "nvram.copy_prop_boot_args",
        nv_copy_va,
        fk.encode_b(nv_copy_va, csyms["cave_nvram_copy_prop_tramp"]),
        expected_insn=0xD503237F,
        note="Reflect active PE_boot_args() read-only in IODTNVRAM::copyPropertyWithGUIDAndName",
    )
    fk.patch_u32(
        "nvram.dict_props_boot_args",
        nv_dict_retab_va,
        fk.encode_b(nv_dict_retab_va, csyms["cave_nvram_dict_tramp"]),
        expected_insn=0xD65F0FFF,
        note="Reflect active PE_boot_args() read-only in IODTNVRAM::dictionaryWithProperties",
    )
    if null_lookup_va is not None:
        fk.patch_u32(
            "nullfs.lookup_transloc_root",
            null_lookup_va,
            fk.encode_b(null_lookup_va, csyms["cave_nullfs_lookup_tramp"]),
            expected_insn=0xAA1003F6,
            note="Resolve synthetic /d/<App>.app at nullfs mount root for macOS AppTranslocation",
        )
    if nullfs_getattr_va is not None:
        fk.patch_u32(
            "nullfs.getattr_synthetic",
            nullfs_getattr_va,
            fk.encode_b(nullfs_getattr_va, csyms["cave_nullfs_getattr_tramp"]),
            expected_insn=0xF9400668,
            note="Report the name and file ID of the synthetic /d/, not those of the app, so that realpath() works",
        )
    if dart_fault_va is not None:
        fk.patch_u32(
            "dart.disp_soft_fault_recover",
            dart_fault_va,
            fk.encode_b(dart_fault_va, csyms["cave_dart_disp_soft_fault"]),
            expected_insn=0xB94087E8,
            note="Use AppleT8020DART built-in PPL clear-and-log recovery for transient dart-disp* read faults",
        )


def patch_amfi_ce_linear_scan(fk: FilesetKernel) -> None:
    """Bypass CoreEntitlements accelerated index (CEBuildIndexForContext / CEQueryContext).

    On iPadOS running macOS userland, macOS system apps with 100+ entitlements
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
    build_ok_insn = 0x52800016  # mov w22, #0 (newer XNU epilogue starts with `mov x0, x22`)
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
            # newer XNU epilogue: `stp x20, x23, [x19, #0x30]; mov x0, x22; ldp x29, x30, ...`
            # older XNU epilogue: `mov w0, #0; stp x20, x22, [x19, #0x30]; ldp x29, x30, ...`
            for d in range(0x100, 0x220, 4):
                p = va + d
                wp0 = fk.read_u32(p)
                wp1 = fk.read_u32(p + 4)
                if wp0 == 0xA9035E74 and wp1 == 0xAA1603E0:
                    build_hook = va + 8  # right after `cbz x0, null_err`
                    build_epilogue = p + 4
                    build_ok_insn = 0x52800016  # mov w22, #0
                    bl_w = fk.read_u32(build_hook + 8)
                    if (bl_w & 0xFC000000) == 0x94000000:
                        index_size_va = _extract_bl_target(bl_w, build_hook + 8)
                    break
                if wp0 == 0xA9035A74 and (wp1 & 0xFFC07FFF) == 0xA9407BFD:
                    build_hook = va + 8
                    build_epilogue = p + 4  # ldp x29, x30, [sp, #...]
                    build_ok_insn = 0x52800000  # mov w0, #0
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
        build_ok_insn,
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


def patch_timer_tiers(fk: FilesetKernel) -> None:
    """Let the timers of the two lowest latency tiers fire on time, as on macOS.

    iPadOS allows a delay of 10 s, so that the apps in the background do not wake the CPU. macOS allows 1 ms.
    """
    ms = 1000000
    # Per tier: shift, longest delay in ns, rate limit
    data = struct.pack(
        "<6i6Q6I", 3, 2, 1, -2, -15, -15, ms, 5 * ms, 20 * ms, 75 * ms, 10000 * ms, 10000 * ms, 0, 0, 0, 0, 1, 1
    )
    hits = []
    for name in ("__DATA", "__DATA_CONST"):
        seg = fk.entries["com.apple.kernel"].segments.get(name)
        if seg is None:
            continue
        pos = fk.buf.find(data, seg.fileoff, seg.fileoff + seg.filesize)
        while pos != -1:
            hits.append(fk.off_to_va(pos))
            pos = fk.buf.find(data, pos + 1, seg.fileoff + seg.filesize)
    if len(hits) != 1:
        raise LookupError(f"Expected 1 table of the latency tiers, found {len(hits)}")
    fk.patch_bytes(
        "mach.timer_latency_tiers",
        hits[0],
        struct.pack("<6i6Q6I", 3, 2, 1, -2, 3, 3, ms, 5 * ms, 20 * ms, 75 * ms, ms, ms, 0, 0, 0, 0, 0, 0),
        expected=data,
        note="Latency tiers 4 and 5 of macOS (1 ms instead of 10 s)",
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


def patch_bsd_shared_region_preboot_path(fk: FilesetKernel) -> None:
    """Point shared_region_map_and_slide_2_np's Preboot Cryptex lookup at macOS's `/System/Volumes/Preboot`.

    iPadOS XNU checks `vnode_lookup("/private/preboot/Cryptexes", ...)` to verify that a
    shared cache outside the root volume (such as DriverKit's `dyld_shared_cache_arm64e`
    inside grafted `SystemCryptex` `os.dmg`) resides on the Preboot mount. On macOS, Preboot
    is mounted at `/System/Volumes/Preboot` rather than `/private/preboot`, so DriverKit
    dexts (`AppleBCMWLAN`, `AppleUserHIDDrivers`, `IOUserDockChannelSerial`) fail to map
    their shared cache (`not on process' root volume nor preboot volume`) on fresh installs.

    Replaces the unique 27-byte cstring `/private/preboot/Cryptexes\\0` in-place with
    `/System/Volumes/Preboot\\0\\0\\0\\0` (same length, zero code changes).
    """
    old_s = b"/private/preboot/Cryptexes\x00"
    new_s = b"/System/Volumes/Preboot\x00\x00\x00\x00"
    assert len(new_s) == len(old_s)
    va = fk.find_cstring(old_s, "com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(va, "com.apple.kernel")
    if len(xrefs) != 1:
        raise LookupError(f"Expected 1 xref to /private/preboot/Cryptexes, got {len(xrefs)}")
    fk.patch_bytes(
        "bsd.shared_region_preboot_path",
        va,
        new_s,
        expected=old_s,
        note="Redirect shared_region Preboot Cryptex mount check to /System/Volumes/Preboot",
    )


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

    Dynamically locates all 6 hook sites in com.apple.kernel + com.apple.filesystems.apfs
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
    from .config import resolve_symmap_path

    sym_p = resolve_symmap_path(fk.source_path)
    if not sym_p.is_file():
        from .symmap import build_symbol_map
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

    # 2. Verify `_apfs_vnop_lookup` prologue: `[bti c;] pacibsp; sub sp, sp, #0x130`
    apfs_lookup_va = syms["_apfs_vnop_lookup"]
    apfs_lookup_hook_va = apfs_lookup_va + (4 if fk.read_u32(apfs_lookup_va) == 0xD503245F else 0)
    if (
        fk.read_u32(apfs_lookup_hook_va) != 0xD503237F
        or fk.read_u32(apfs_lookup_hook_va + 4) != 0xD104C3FF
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
    #    and step (`mov x28, x16; tbz w19, #1, ...`; the hook goes to the tbz, which every parent passes)
    bp_va = syms["_build_path_with_parent"]
    bp_start_va = None
    bp_step_va = None
    for off in range(0, 0x600, 4):
        va = bp_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if w0 == 0xAA1903FC and w1 == 0x39415388 and bp_start_va is None:  # mov x28, x25; ldrb w8, [x28, #0x54]
            bp_start_va = va
        if w0 == 0xAA1003FC and (w1 & 0xFFF8001F) == 0x36080013 and bp_step_va is None:
            bp_step_va = va + 4
    if bp_start_va is None or bp_step_va is None:
        raise LookupError(
            f"Could not locate _build_path_with_parent hooks (start={bp_start_va}, step={bp_step_va})"
        )
    bp_step_insn = fk.read_u32(bp_step_va)
    bp_step_nocheck_va = bp_step_va + ((((bp_step_insn >> 5) & 0x3FFF) ^ 0x2000) - 0x2000) * 4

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

    # 6b. Locate `_lookup` (`pacibsp; sub sp, sp, #imm`) and `vget_with_fsid` for CONFIG_VOLFS (`/.vol/<dev>/<ino>`)
    lookup_va = syms["_lookup"]
    if fk.read_u32(lookup_va) != 0xD503237F:
        raise LookupError(f"Expected pacibsp at _lookup ({lookup_va:#x})")
    lookup_sub_insn = fk.read_u32(lookup_va + 4)
    if (lookup_sub_insn & 0xFFC003FF) != 0xD10003FF:
        raise LookupError(f"Expected `sub sp, sp, #imm` at _lookup+4 ({lookup_va + 4:#x}), got {lookup_sub_insn:#x}")
    lookup_stack_imm = (lookup_sub_insn >> 10) & 0xFFF

    ml_va = syms["_mount_lookupby_volfsid"]
    vget_with_fsid_va = None
    for src, _ in fk.find_branches_to_range(ml_va, ml_va + 4, "com.apple.kernel"):
        if fk.read_u32(src - 8) == 0xB9400000 and fk.read_u32(src - 4) == 0x52800021:
            for d in range(12, 0x60, 4):
                if fk.read_u32(src - d) == 0xD503237F:
                    vget_with_fsid_va = src - d
                    break
            if vget_with_fsid_va is not None:
                break
    if vget_with_fsid_va is None:
        raise LookupError("Could not locate vget_with_fsid via _mount_lookupby_volfsid")

    # The path buffer: _nameidone gives its heap and the places in struct nameidata
    nd_va = syms["_nameidone"]
    nd = [fk.read_u32(nd_va + 4 * i) for i in range(11)]
    if (
        nd[0] != 0xB9415C08  # ldr w8, [x0, #0x15c]       cn_flags
        or nd[1] != 0x37500048  # tbnz w8, #10            HASBUF
        or nd[3] != 0xF940B801  # ldr x1, [x0, #0x170]    cn_pnbuf
        or nd[7] != 0xB9817802  # ldrsw x2, [x0, #0x178]  cn_pnlen
        or (nd[8] & 0x9F00001F) != 0x90000000  # adrp x0, _KHEAP_VFS_NAMEI
        or (nd[9] & 0xFFC003FF) != 0x91000000  # add x0, x0, #...
        or nd[10] != fk.encode_b(nd_va + 40, syms["_kfree_ext"])
    ):
        raise LookupError(f"Unexpected _nameidone at {nd_va:#x}: {[hex(w) for w in nd]}")
    pages = ((nd[8] >> 5) & 0x7FFFF) << 2 | ((nd[8] >> 29) & 3)
    namei_heap_va = ((nd_va + 32) & ~0xFFF) + (((pages ^ 0x100000) - 0x100000) << 12) + ((nd[9] >> 10) & 0xFFF)

    # Allocate exec + data caves in com.apple.kernel and compile firmlink_cave.c
    fl_src = cave_dir / "firmlink_cave.c"
    code_budget = 0x900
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
            "k_apfs_vnop_lookup_body": apfs_lookup_hook_va + 8,
            "k_cache_lookup_slow": cache_slow_va,
            "k_cache_dotdot_ret": cache_dotdot_va + 4,
            "k_cache_hit_ret": cache_hit_va + 4,
            "k_buildpath_start_ret": bp_start_va + 4,
            "k_buildpath_step_check": bp_step_va + 4,
            "k_buildpath_step_nocheck": bp_step_nocheck_va,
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
            "FL_RW_SYSTEM": 1 if os.environ.get("MACOSONIPAD_RW_SYSTEM", "1") == "1" else 0,
        },
    )
    if len(fl_code) > code_budget or fl_bss > data_budget:
        raise RuntimeError(f"firmlink_cave exceeded budget: code={len(fl_code):#x}, bss={fl_bss:#x}")

    volfs_src = cave_dir / "volfs_cave.c"
    volfs_budget = 0xC00
    apfs_ioctl_va = syms["_apfs_vnop_ioctl"]
    apfs_ioctl_hook_va = apfs_ioctl_va + 4 if fk.read_u32(apfs_ioctl_va) == 0xD503245F else apfs_ioctl_va
    if fk.read_u32(apfs_ioctl_hook_va) != 0xD503237F:
        raise RuntimeError(f"Expected pacibsp at _apfs_vnop_ioctl ({apfs_ioctl_hook_va:#x})")
    apfs_ioctl_sub = fk.read_u32(apfs_ioctl_hook_va + 4)
    if (apfs_ioctl_sub & 0xFFC003FF) != 0xD10003FF:
        raise RuntimeError(f"Expected sub sp, sp, #imm at {apfs_ioctl_hook_va + 4:#x}, got {apfs_ioctl_sub:#x}")
    apfs_ioctl_stack_imm = (apfs_ioctl_sub >> 10) & 0xFFF
    bb_volfs = _cave_donor(fk)
    if bb_volfs is not None and "__TEXT_EXEC" in bb_volfs.segments:
        # Place at +0x3000 of zero-rdep AppleConvergedIPCBBControl (after
        # arm64_emu_fhm_cave at +0x2000..+0x2b00), freeing com.apple.kernel slack
        # for KEXTPORT=0.
        volfs_va = (bb_volfs.segments["__TEXT_EXEC"].vmaddr + 0x3000 + 15) & ~15
        fk._allocated_caves.append((volfs_va, volfs_va + volfs_budget))
        volfs_expected: bytes | None = None
    else:
        volfs_va = fk.allocate_exec_cave(volfs_budget, align=16, near_va=lookup_va)
        volfs_expected = b"\x00" * volfs_budget
    volfs_kalloc_data_va, volfs_kfree_data_va = _find_kalloc_kfree_data(fk)
    volfs_code, volfs_syms, volfs_bss = compile_cave(
        volfs_src,
        code_va=volfs_va,
        data_va=data_va,
        externals={
            "k_vnode_put": syms["_vnode_put"],
            "k_vnode_getparent": syms["_vnode_getparent"],
            "k_vnode_mount": syms["_vnode_mount"],
            "k_vnode_authorize": syms["_vnode_authorize"],
            "k_vnode_getattr": syms["_vnode_getattr"],
            "k_apfs_vfsop_vget": syms["_apfs_vfsop_vget"],
            "k_vget_with_fsid": vget_with_fsid_va,
            "k_build_path": bp_va,
            "k_kheap_namei": namei_heap_va,
            "k_kalloc_ext": syms["_kalloc_ext"],
            "k_kfree_ext": syms["_kfree_ext"],
            "k_kalloc_data": volfs_kalloc_data_va,
            "k_kfree_data": volfs_kfree_data_va,
            "k_copyin": syms["_copyin"],
            "k_copyout": syms["_copyout"],
            "k_lookup_body": lookup_va + 8,
            "k_apfs_ioctl_body": apfs_ioctl_hook_va + 8,
        },
        defines={
            "LOOKUP_STACK_IMM": lookup_stack_imm,
            "APFS_IOCTL_STACK_IMM": apfs_ioctl_stack_imm,
        },
    )
    if len(volfs_code) > volfs_budget or volfs_bss != 0:
        raise RuntimeError(f"volfs_cave exceeded budget: code={len(volfs_code):#x}, bss={volfs_bss:#x}")

    fk.patch_bytes(
        "vfs.firmlink_cave_code",
        code_va,
        fl_code,
        expected=b"\x00" * len(fl_code),
        note=f"Compiled {fl_src.name} ({len(fl_code)} B code, {fl_bss} B bss @ {data_va:#x})",
    )
    fk.patch_bytes(
        "vfs.volfs_cave_code",
        volfs_va,
        volfs_code,
        expected=volfs_expected[: len(volfs_code)] if volfs_expected is not None else None,
        note=f"Compiled {volfs_src.name} ({len(volfs_code)} B code @ {volfs_va:#x})",
    )
    fk.patch_u32(
        "vfs.apfs_bulk_access_ioctl_hook",
        apfs_ioctl_hook_va,
        fk.encode_b(apfs_ioctl_hook_va, volfs_syms["fl_apfs_ioctl_c"], link=False),
        expected_insn=0xD503237F,
        note="_apfs_vnop_ioctl: implement macOS APFSIOC_BULK_ACCESS (0x80284a0d) for Spotlight mds / mdls / Recents",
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
        apfs_lookup_hook_va,
        fk.encode_b(apfs_lookup_hook_va, fl_syms["fl_apfs_vnop_lookup_c"], link=False),
        expected_insn=0xD503237F,
        note="_apfs_vnop_lookup: wrap forward & dotdot firmlink hops",
    )
    fk.patch_u32(
        "vfs.volfs_lookup_hook",
        lookup_va,
        fk.encode_b(lookup_va, volfs_syms["fl_volfs_lookup_c"], link=False),
        expected_insn=0xD503237F,
        note="_lookup: implement macOS CONFIG_VOLFS (/.vol/<dev>/<ino>) for Spotlight mds / Finder Recents",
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
        expected_insn=bp_step_insn,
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
    apfs_vget_br_va = apfs_vget_va + (4 if fk.read_u32(apfs_vget_va) == 0xD503245F else 0)
    apfs_vget_br_insn = fk.read_u32(apfs_vget_br_va)
    if (apfs_vget_br_insn >> 26) != 0x05:
        raise LookupError(f"Expected unconditional `b` at apfs_vfsop_vget ({apfs_vget_br_va:#x}), got {apfs_vget_br_insn:#x}")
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

    # Locate `cmp x21, #2; b.ne <vfs_vget>` inside `vget_with_fsid` so Volume Group
    # ino==2 lookups (`fsgetpath(DATA_FSID, 2)`, `/.vol/<DATA_FSID>/2`) route through
    # VFS_VGET -> tramp_apfs_vget -> `/` instead of short-circuiting to VFS_ROOT(Data).
    vg_cmp_va = None
    vg_vget_branch_va = None
    for off in range(0x10, 0x70, 4):
        va = vget_with_fsid_va + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if w0 == 0xF1000ABF and (w1 & 0xFF00001F) == 0x54000001:  # cmp x21, #2 ; b.ne target
            imm19 = (w1 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            vg_cmp_va = va
            vg_vget_branch_va = (va + 4) + imm19 * 4
            break
    if vg_cmp_va is None or vg_vget_branch_va is None:
        raise LookupError(f"Could not locate `cmp x21, #2; b.ne` in vget_with_fsid @ {vget_with_fsid_va:#x}")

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
            "k_vget_with_fsid_root": vg_cmp_va + 8,
            "k_vget_with_fsid_vget": vg_vget_branch_va,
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
        "vfs.firmlink_vget_with_fsid_root_hook",
        vg_cmp_va,
        fk.encode_b(vg_cmp_va, vget_syms["tramp_vget_with_fsid_root"], link=False),
        expected_insn=0xF1000ABF,
        note="vget_with_fsid: route Volume Group ino==2 via VFS_VGET -> / while preserving mount_iterdrop refcount",
    )
    fk.patch_u32(
        "apfs.firmlink_vfsop_vget_hook",
        apfs_vget_br_va,
        fk.encode_b(apfs_vget_br_va, vget_syms["tramp_apfs_vget"], link=False),
        expected_insn=apfs_vget_br_insn,
        note="apfs_vfsop_vget: route Volume Group ino==2 & 0x0fffffff_* to /, 0x0fffffff_00000002 & others to Data",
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


def patch_bsd_kern_bootuuid(fk: FilesetKernel) -> None:
    """Point IOBSDGetBootUUID (sysctl kern.bootuuid) at /chosen/macos-boot-uuid.

    Setting /chosen/boot-uuid directly in the DeviceTree causes IOFindBSDRoot to
    override rd=disk1s8 and hang waiting for boot-uuid-media, yet omitting it makes
    sysctlbyname("kern.bootuuid") fail with ENOENT (crashing AppSSODaemon /
    POBaseSystemSupport with "Unable to get system volume len: -1"). Retargeting
    IOBSDGetBootUUID's sole getProperty("boot-uuid") lookup to "macos-boot-uuid"
    populates kern.bootuuid with the real macOS System Volume UUID without affecting
    IOFindBSDRoot.
    """
    bu_va = fk.find_cstring(b"boot-uuid\x00", kext_id="com.apple.kernel")
    xrefs = fk.find_adrp_add_xrefs(bu_va, kext_id="com.apple.kernel")
    matches: list[int] = []
    for xr in xrefs:
        w0 = fk.read_u32(xr)
        w1 = fk.read_u32(xr + 4)
        # Must load x1 (`adrp x1, ...; add x1, x1, #...`) and be followed by `cmp w0, #0x25`
        if (w0 & 0x9F00001F) != 0x90000001 or (w1 & 0xFFC003FF) != 0x91000021:
            continue
        if any(fk.read_u32(va) == 0x7100941F for va in range(xr + 8, xr + 0x50, 4)):
            matches.append(xr)
    if len(matches) != 1:
        raise LookupError(
            f"Expected 1 IOBSDGetBootUUID `boot-uuid` xref with `cmp w0, #0x25`, got {len(matches)} "
            f"(candidates={[hex(x) for x in xrefs]})"
        )
    adrp_va = matches[0]
    add_va = adrp_va + 4
    orig_adrp = fk.read_u32(adrp_va)
    orig_add = fk.read_u32(add_va)

    prop = b"macos-boot-uuid\x00"
    str_va = fk.allocate_data_cave(len(prop), align=16)
    fk.patch_bytes(
        "bsd.kern_bootuuid_prop",
        str_va,
        prop,
        expected=b"\x00" * len(prop),
        note=f"Store DT property name 'macos-boot-uuid' @ {str_va:#x}",
    )

    page_delta = ((str_va & ~0xFFF) - (adrp_va & ~0xFFF)) >> 12
    immlo = page_delta & 0x3
    immhi = (page_delta >> 2) & 0x7FFFF
    new_adrp = 0x90000001 | (immlo << 29) | (immhi << 5)
    new_add = 0x91000021 | ((str_va & 0xFFF) << 10)
    fk.patch_u32(
        "bsd.kern_bootuuid_adrp",
        adrp_va,
        new_adrp,
        expected_insn=orig_adrp,
        note=f"IOBSDGetBootUUID: read /chosen/macos-boot-uuid ({str_va:#x}) for sysctl kern.bootuuid",
    )
    fk.patch_u32(
        "bsd.kern_bootuuid_add",
        add_va,
        new_add,
        expected_insn=orig_add,
        note=f"IOBSDGetBootUUID: lo12 for /chosen/macos-boot-uuid ({str_va:#x})",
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


def patch_exec_argument_size(fk: FilesetKernel) -> None:
    """Let a program get 1 MB of arguments and environment, as on macOS.

    iPadOS stops at 256 KB ("Argument list too long"). The size is a constant (ARG_MAX) in the start of a program, in
    the sysctl that `ps` reads the arguments with, and in kern.argmax. The buffers for all programs that start at the
    same time are taken from a map of a fixed size.
    """
    old, new, page = 0x40000, 0x100000, 0x4000
    ent = fk.entries["com.apple.kernel"]

    def one(segs: tuple[str, ...], data: bytes, what: str) -> int:
        hits = []
        for name in segs:
            seg = ent.segments.get(name)
            pos = -1 if seg is None else fk.buf.find(data, seg.fileoff, seg.fileoff + seg.filesize)
            while pos != -1:
                if pos % 4 == 0:
                    hits.append(fk.off_to_va(pos))
                pos = fk.buf.find(data, pos + 1, seg.fileoff + seg.filesize)
        if len(hits) != 1:
            raise LookupError(f"ARG_MAX: expected 1 {what}, found {len(hits)}")
        return hits[0]

    execs = (33, 33, 65, 65, 129, 129, 257, 257, 513)  # programs starting at the same time, by the size of the machine
    limits = one(("__TEXT", "__DATA_CONST"), struct.pack("<2I", old, old + page), "pair of limits")
    map_sizes = struct.pack("<8I", *(n * (old + 2 * page) for n in execs[:8]))
    table = one(("__TEXT", "__DATA_CONST"), map_sizes, "table of the map sizes")
    code = ("__TEXT_EXEC",)
    # mov w8, #0x8000; movk w8, #0x904, lsl #16; mov w9, #513
    scale = one(code, struct.pack("<3I", 0x52900008, 0x72A12088, 0x52804029), "map size of big machines")
    # mov w2, #0x8000; movk w2, #4, lsl #16; mov w3, #2     mach_vm_allocate_kernel(bsd_pageable_map, .., purgeable)
    alloc = one(code, struct.pack("<3I", 0x52900002, 0x72A00082, 0x52800043), "size of a buffer")
    # add x9, x8, #0x44, lsl #12; str x9, [x19, #0x40]; str x8, [x19, #0x78]     ip_vdata, ip_strendp
    vdata = one(code, struct.pack("<3I", 0x91411109, 0xF9002269, 0xF9003E68), "place of the file header")
    # sub x8, x26, #0x40, lsl #12; sub x8, x8, #1; cmn x8, #0x40, lsl #12     sysctl_procargsx: 0 < buflen <= ARG_MAX
    procargs = one(code, struct.pack("<3I", 0xD1410348, 0xD1000508, 0xB141011F), "check in sysctl_procargsx")

    seg = ent.segments["__TEXT"]
    pos = fk.buf.find(b"\x00argmax\x00", seg.fileoff, seg.fileoff + seg.filesize)
    if pos == -1:
        raise LookupError("ARG_MAX: no name argmax")
    name_ref = fk.off_to_va(pos + 1) - fk.base_va
    oids = []
    for name in ("__DATA", "__DATA_CONST"):
        seg = ent.segments.get(name)
        if seg is None:
            continue
        for off in range(seg.fileoff, seg.fileoff + seg.filesize - 7, 8):
            val = struct.unpack_from("<Q", fk.buf, off)[0]
            if val & 0x3FFFFFFF == name_ref and struct.unpack_from("<2Q", fk.buf, off - 16) == (0, old):
                oids.append(fk.off_to_va(off) - 8)  # oid_arg1 = 0, oid_arg2 = ARG_MAX, oid_name
    if len(oids) != 1:
        raise LookupError(f"ARG_MAX: expected 1 sysctl argmax, found {len(oids)}")

    fk.patch_bytes(
        "bsd.exec_arg_max",
        limits,
        struct.pack("<2I", new, new + page),
        expected=struct.pack("<2I", old, old + page),
        note="Arguments and environment of a program: 1 MB as on macOS, not 256 KB",
    )
    fk.patch_bytes(
        "bsd.exec_arg_map_sizes",
        table,
        struct.pack("<8I", *(n * (new + 2 * page) for n in execs[:8])),
        expected=map_sizes,
        note="Room for the arguments of all programs that start at the same time",
    )
    for name, va, insn, expected, note in (
        ("arg_map_size_big", scale + 4, 0x72A42208, 0x72A12088, "The same for big machines"),
        ("arg_buffer", alloc + 4, 0x72A00202, 0x72A00082, "Size of one buffer: 1 MB and 2 pages"),
        ("arg_header", vdata, 0x91441109, 0x91411109, "The file header lies behind the arguments"),
        ("procargs_size", procargs, 0xD1440348, 0xD1410348, "sysctl kern.procargs2 takes 1 MB"),
        ("procargs_size", procargs + 8, 0xB144011F, 0xB141011F, "sysctl kern.procargs2 takes 1 MB"),
        ("kern_argmax", oids[0], new, old, "sysctl kern.argmax, getconf ARG_MAX, xargs"),
    ):
        fk.patch_u32(f"bsd.exec_{name}", va, insn, expected_insn=expected, note=note)


def patch_bsd_desktop_limits(fk: FilesetKernel) -> None:
    """Raise iPadOS-low desktop FD/TCP ceilings and AMFI 3rd-party constraint sysctl to macOS parity.

    On 6 GB iPads (scale=2), XNU's `bsd_exec_setup()` skips scaling `maxfiles`/`maxfilesperproc`
    (requires `scale >= 3`), leaving macOS desktop apps stuck at 30,720 / 10,240 FDs (vs 122,880 /
    61,440 on real macOS) and `net.inet.tcp.tcbhashsize` at 128 buckets (vs 4,096). Also sets
    `security.mac.amfi.launch_constraints_3rd_party_allowed = 1` to match real macOS.
    Pure `__DATA`/`__DATA_CONST` sysctl_oid backing-variable updates (0 bytes of `__TEXT_EXEC`).
    """
    specs = [
        ("com.apple.kernel", b"maxfiles", 122880, "min", "bsd.desktop_maxfiles"),
        ("com.apple.kernel", b"maxfilesperproc", 61440, "min", "bsd.desktop_maxfilesperproc"),
        ("com.apple.kernel", b"tcbhashsize", 4096, "min", "bsd.desktop_tcbhashsize"),
        ("com.apple.kernel", b"num_tasks", 1024, "min", "bsd.desktop_num_tasks"),
        ("com.apple.kernel", b"preheat_max_bytes", 1048576, "min", "bsd.desktop_preheat_max_bytes"),
        ("com.apple.kernel", b"speculative_prefetch_max", 67108864, "min", "bsd.desktop_speculative_prefetch_max"),
        ("com.apple.kernel", b"statistics_privcheck", 0, "exact", "bsd.net_statistics_privcheck"),
        ("com.apple.kernel", b"secure_kernel", 0, "exact", "bsd.desktop_secure_kernel"),
        ("com.apple.driver.AppleMobileFileIntegrity", b"launch_constraints_3rd_party_allowed", 1, "min", "amfi.lc_3p_allowed"),
    ]
    quad_specs = [
        # Desktop macOS swapper sizing (128 MiB -> 1 GiB max, 64 MiB -> 256 MiB min) so
        # 5-file default swap capacity grows from 640 MiB to 5 GiB matching real macOS.
        ("com.apple.kernel", b"swapfile_size_max", 1073741824, "min", "vm.desktop_swapfile_size_max"),
        ("com.apple.kernel", b"swapfile_size_min", 268435456, "min", "vm.desktop_swapfile_size_min"),
    ]
    swapfile_size_min_va = None
    for width, spec_list in ((4, specs), (8, quad_specs)):
        for kext_id, name_bytes, target_val, mode, patch_name in spec_list:
            if kext_id not in fk.entries:
                continue
            ke = fk.entries[kext_id]
            try:
                nva = fk.find_cstring(name_bytes + b"\x00", kext_id)
            except LookupError:
                if width == 8:
                    continue
                raise
            rel = nva - fk.base_va
            arg1_vas: list[int] = []
            for seg_name, seg in ke.segments.items():
                if "DATA" not in seg_name and "CONST" not in seg_name:
                    continue
                blob = fk.buf[seg.fileoff : seg.fileoff + seg.filesize]
                for off in range(0x28, len(blob) - 0x28, 8):
                    q = struct.unpack_from("<Q", blob, off)[0]
                    if (q & 0x3FFFFFFF) == rel:
                        # Verify oid_version == 1 and oid_refcnt == 0 at +0x48 from oid start (+0x20 from oid_name)
                        if struct.unpack_from("<ii", blob, off + 0x20) != (1, 0):
                            continue
                        arg1_raw = struct.unpack_from("<Q", blob, off - 0x10)[0]
                        if arg1_raw & 0x3FFFFFFF:
                            arg1_vas.append(fk.base_va + (arg1_raw & 0x3FFFFFFF))
            if len(arg1_vas) != 1:
                if width == 8 and len(arg1_vas) == 0:
                    continue
                raise LookupError(
                    f"Expected 1 sysctl_oid backing slot for {name_bytes.decode()} in {kext_id}, got {len(arg1_vas)}"
                )
            slot_va = arg1_vas[0]
            if name_bytes == b"swapfile_size_min":
                swapfile_size_min_va = slot_va
            cur = fk.read_u64(slot_va) if width == 8 else fk.read_u32(slot_va)
            should_patch = (cur < target_val) if mode == "min" else (cur != target_val)
            if should_patch:
                fmt_ch = "<Q" if width == 8 else "<I"
                fk.patch_bytes(
                    patch_name,
                    slot_va,
                    struct.pack(fmt_ch, target_val),
                    expected=struct.pack(fmt_ch, cur),
                    note=f"{name_bytes.decode()}: {cur} -> {target_val} (macOS desktop parity)",
                )

    # Also scale `_vm_compressor_swap_init`'s hardcoded `MAX_SWAP_FILE_SIZE` (128 MiB -> 1 GiB)
    # used to compute `reclaim_threshold_bytes` (1.7x) and `reclaim_min_bytes` (1.3x).
    # Without this, raising `swapfile_size_max` to 1 GiB leaves `reclaim_threshold_bytes` at
    # 217.5 MiB (< 1 GiB!), causing `_vm_swap_reclaim` to immediately thrash/reclaim/truncate
    # every newly created 1 GiB swapfile in a tight NVMe I/O loop.
    if swapfile_size_min_va is not None:
        ke = fk.entries["com.apple.kernel"]
        tseg = ke.segments["__TEXT_EXEC"]
        tdata = fk.buf[tseg.fileoff : tseg.fileoff + tseg.filesize]
        target_page = swapfile_size_min_va & ~0xFFF
        target_off_q = (swapfile_size_min_va & 0xFFF) >> 3
        reclaim_mov_va = None
        for off in range(0, len(tdata) - 0x30, 4):
            w0 = struct.unpack_from("<I", tdata, off)[0]
            if (w0 & 0x9F000000) != 0x90000000:
                continue
            va = tseg.vmaddr + off
            imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
            if imm & (1 << 20):
                imm -= 1 << 21
            if ((va & ~0xFFF) + (imm << 12)) != target_page:
                continue
            w1 = struct.unpack_from("<I", tdata, off + 4)[0]
            # ldr xRt, [xRn, #swapfile_size_min_off]
            if (w1 & 0xFFC00000) != 0xF9400000 or ((w1 >> 5) & 31) != (w0 & 31) or ((w1 >> 10) & 0xFFF) != target_off_q:
                continue
            # Within +0x24 bytes, look for `mov wR, #0x8000000` (0x52A10000 | rd) followed by udiv + `mov w_, #0xcccd`
            for d in range(8, 0x24, 4):
                wm = struct.unpack_from("<I", tdata, off + d)[0]
                if (wm & 0xFFFFFFE0) == 0x52A10000:  # movz wR, #0x800, lsl #16 (128 MiB)
                    w_div = struct.unpack_from("<I", tdata, off + d + 4)[0]
                    w_cc = struct.unpack_from("<I", tdata, off + d + 12)[0]
                    if (w_div & 0xFFE0FC00) == 0x1AC00800 and (w_cc & 0xFFFFFFE0) == 0x529999A0:
                        reclaim_mov_va = va + d
                        break
            if reclaim_mov_va is not None:
                break
        if reclaim_mov_va is None:
            raise LookupError("Could not locate hardcoded 128 MiB MAX_SWAP_FILE_SIZE in _vm_compressor_swap_init")
        orig_mov = fk.read_u32(reclaim_mov_va)
        new_mov = 0x52A80000 | (orig_mov & 31)  # movz wR, #0x4000, lsl #16 (1 GiB -> 1.70 GiB / 1.30 GiB reclaim)
        fk.patch_u32(
            "vm.desktop_swap_reclaim_thresholds",
            reclaim_mov_va,
            new_mov,
            expected_insn=orig_mov,
            note=(
                f"Scale _vm_compressor_swap_init MAX_SWAP_FILE_SIZE 128 MiB -> 1 GiB ({reclaim_mov_va:#x}) "
                f"so reclaim_threshold=1.70 GiB / reclaim_min=1.30 GiB match 1 GiB swapfiles and real macOS"
            ),
        )

    # Also raise POSIX AIO, TCP/UDP buffer, and process table ceilings whose sysctl_oids
    # either use custom handlers (arg1=0) or share a leaf name across multiple protocols
    # (e.g. tcp.autorcvbufmax vs mptcp.autorcvbufmax, udp.recvspace vs raw.recvspace):
    #   - kern.aiomax:                256     -> 1024    (macOS desktop parity)
    #   - kern.aioprocmax:            64      -> 256     (macOS desktop parity)
    #   - kern.aiothreads:            2       -> 4       (macOS desktop parity)
    #   - kern.maxproc:               1000    -> 2000    (x scale=2 -> 4000 maxproc / 2666 maxprocperuid)
    #   - net.inet.tcp.autosndbufmax: 2 MiB   -> 4 MiB   (macOS desktop parity)
    #   - net.inet.tcp.autorcvbufmax: 2 MiB   -> 4 MiB   (macOS desktop parity)
    #   - net.inet.udp.recvspace:     192 KiB -> 768 KiB (macOS desktop parity, QUIC/HTTP3/AirDrop)
    import json
    from .config import resolve_symmap_path

    sym_p = resolve_symmap_path(fk.source_path)
    if sym_p.is_file():
        syms = json.loads(sym_p.read_text())["symbols"]
        for sym_name, target_val, patch_name in (
            ("_aio_max_requests", 1024, "bsd.desktop_aiomax"),
            ("_aio_max_requests_per_process", 256, "bsd.desktop_aioprocmax"),
            ("_aio_worker_threads", 4, "bsd.desktop_aiothreads"),
            ("_maxproc", 2000, "bsd.desktop_maxproc"),
            ("_tcp_autosndbuf_max", 4194304, "bsd.desktop_tcp_autosndbufmax"),
            ("_tcp_autorcvbuf_max", 4194304, "bsd.desktop_tcp_autorcvbufmax"),
            ("_udp_recvspace", 786896, "bsd.desktop_udp_recvspace"),
        ):
            va = syms.get(sym_name)
            if not va:
                continue
            cur = fk.read_u32(va)
            if cur < target_val:
                fk.patch_bytes(
                    patch_name,
                    va,
                    struct.pack("<I", target_val),
                    expected=struct.pack("<I", cur),
                    note=f"{sym_name}: {cur} -> {target_val} (macOS desktop parity)",
                )


def patch_sysv_sem(
    fk: FilesetKernel,
    tbl_va: int,
    syms: dict[str, int],
    cave_dir: Path,
    copyin_va: int,
    copyout_va: int,
    p_pid_off: int,
) -> dict[str, int]:
    """Install in-kernel System V semaphores (#254 semctl, #255 semget, #256 semop), see sysv_sem_cave.c.

    proc_exit() is hooked for SEM_UNDO, at its call of workq_exit(p), where bsd/kern/kern_exit.c of macOS calls
    semexit(p).
    """
    names = {
        "bsd_wakeup": "_wakeup",
        "k_msleep": "_msleep",
        "k_lck_grp_alloc_init": "_lck_grp_alloc_init",
        "k_lck_mtx_alloc_init": "_lck_mtx_alloc_init",
        "k_lck_mtx_free": "_lck_mtx_free",
        "k_lck_mtx_lock": "_lck_mtx_lock",
        "k_lck_mtx_unlock": "_lck_mtx_unlock",
        "k_kalloc_data": "_kalloc_data",
        "k_kfree_data": "_kfree_data",
        "k_clock_get_calendar_microtime": "_clock_get_calendar_microtime",
        "k_kauth_cred_get": "_kauth_cred_get",
        "k_kauth_cred_ismember_gid": "_kauth_cred_ismember_gid",
        "k_exit_resume": "_workq_exit",
    }
    missing = [n for n in (*names.values(), "_proc_exit") if n not in syms]
    if missing:
        raise LookupError(f"patch_sysv_sem missing symbols in symmap: {missing}")
    exit_va = syms["_proc_exit"]
    hooks = [
        va
        for va in range(exit_va, exit_va + 0x800, 4)
        if fk.read_u32(va) == fk.encode_b(va, syms["_workq_exit"], link=True)
        and (fk.read_u32(va - 4) & 0xFFE0FFFF) == 0xAA0003E0  # mov x0, xN    p
    ]
    if len(hooks) != 1:
        raise LookupError(f"Expected 1 call of workq_exit in proc_exit, found {len(hooks)}")

    sem_src = cave_dir / "sysv_sem_cave.c"
    code_budget = 0xD00
    data_budget = 0x20
    bb = _cave_donor(fk)
    if bb is not None and "__TEXT_EXEC" in bb.segments:
        # Place at +0x2000 of zero-rdep AppleConvergedIPCBBControl (between sysv_shm_cave and volfs_cave)
        # and register in _allocated_caves so kextport skips these pages cleanly.
        code_va = (bb.segments["__TEXT_EXEC"].vmaddr + 0x2000 + 15) & ~15
        fk._allocated_caves.append((code_va, code_va + code_budget))
        expected_zero = False
    else:
        code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=exit_va)
        expected_zero = True
    data_va = fk.allocate_data_cave(data_budget, align=16)
    code, sem_syms, bss = compile_cave(
        sem_src,
        code_va=code_va,
        data_va=data_va,
        externals={"copyin": copyin_va, "copyout": copyout_va, **{k: syms[v] for k, v in names.items()}},
        defines={"P_PID_OFF": f"{p_pid_off:#x}u"},
    )
    if len(code) > code_budget or bss > data_budget:
        raise RuntimeError(
            f"sysv_sem_cave exceeded budget: code={len(code):#x}/{code_budget:#x}, bss={bss:#x}/{data_budget:#x}"
        )
    fk.patch_bytes(
        "cave.sysv_sem_code",
        code_va,
        code,
        expected=(b"\x00" * len(code)) if expected_zero else None,
        note=f"Compiled {sem_src.name} ({len(code)} B code @ {code_va:#x}, {bss} B bss @ {data_va:#x})",
    )
    _retarget_sysent(fk, tbl_va, 254, sem_syms["cave_semctl"], 4, 16, "semctl")
    _retarget_sysent(fk, tbl_va, 255, sem_syms["cave_semget"], 3, 12, "semget")
    _retarget_sysent(fk, tbl_va, 256, sem_syms["cave_semop"], 3, 12, "semop")
    fk.patch_u32(
        "bsd.proc_exit_sysv_sem_undo",
        hooks[0],
        fk.encode_b(hooks[0], sem_syms["cave_sem_proc_exit"], link=True),
        expected_insn=fk.read_u32(hooks[0]),
        note=f"Take back SEM_UNDO operations when a process ends -> {sem_syms['cave_sem_proc_exit']:#x}",
    )
    return sem_syms


def patch_sysv_shm(fk: FilesetKernel, tbl_va: int, sc_map: dict[int, int], cave_dir: Path) -> None:
    """Install in-kernel System V Shared Memory (#253 shmsys, #262 shmat, #263 shmctl, #264 shmdt, #265 shmget).

    iPadOS compiles out SYSV_SHM (leaving #253 and #262-#265 as nosys —
    the last non-NFS desktop BSD syscalls missing from XNU parity). Backs segments
    with real XNU VM memory entries (`mach_make_memory_entry_64` + `mach_vm_map`
    with `VM_INHERIT_SHARE` + `mach_vm_deallocate`) so PostgreSQL, Qt QSharedMemory,
    XQuartz/MIT-SHM, GIMP, OBS, Java, Electron, and DAW plugins share physical pages
    natively across App Sandbox and Hardened Runtime.
    """
    import json
    from .config import resolve_symmap_path

    sym_p = resolve_symmap_path(fk.source_path)
    if not sym_p.is_file():
        return
    syms = json.loads(sym_p.read_text())["symbols"]
    need = (
        "_copyin",
        "_copyout",
        "__current_map",
        "_mach_make_memory_entry_64",
        "_mach_vm_map",
        "_mach_vm_deallocate",
        "_mach_vm_region",
        "_ipc_port_release_send",
        "_lck_grp_alloc_init",
        "_lck_mtx_alloc_init",
        "_lck_mtx_free",
        "_lck_mtx_lock",
        "_lck_mtx_unlock",
        "_clock_get_calendar_microtime",
        "_kauth_cred_get",
        "_kauth_cred_ismember_gid",
    )
    missing = [s for s in need if s not in syms]
    if missing:
        raise LookupError(f"patch_sysv_shm missing symbols in symmap: {missing}")

    # Verify target syscalls are still nosys before retargeting
    nosys_va = sc_map[0]
    for sc in (253, 262, 263, 264, 265):
        if sc_map[sc] != nosys_va:
            return

    shm_src = cave_dir / "sysv_shm_cave.c"
    code_budget = 0xA00
    data_budget = 0x780
    try:
        code_va = fk.allocate_exec_cave(code_budget, align=16, near_va=syms["_mach_vm_map"])
        expected_code: bytes | None = b"\x00" * code_budget
    except RuntimeError:
        # Place at +0x2000 of zero-rdep cellular baseband kext AppleConvergedIPCBBControl
        # (416 KiB ROX; +0x100..+0x1fff holds rosetta_cave) and register in _allocated_caves
        # so kextport skips these pages cleanly.
        bb = _cave_donor(fk)
        if bb is None or "__TEXT_EXEC" not in bb.segments:
            raise
        bb_seg = bb.segments["__TEXT_EXEC"]
        code_va = None
        for off in range(0x1000, bb_seg.vmsize - code_budget, 0x100):
            cand = (bb_seg.vmaddr + off + 15) & ~15
            if not any(lo < cand + code_budget and cand < hi for lo, hi in fk._allocated_caves):
                code_va = cand
                break
        if code_va is None:
            raise RuntimeError(f"No free {code_budget:#x}-byte slot in the cave donor kext for sysv_shm_cave")
        fk._allocated_caves.append((code_va, code_va + code_budget))
        expected_code = None

    data_va = fk.allocate_data_cave(data_budget, align=16)
    shm_code, shm_syms, shm_bss = compile_cave(
        shm_src,
        code_va=code_va,
        data_va=data_va,
        externals={
            "copyin": syms["_copyin"],
            "copyout": syms["_copyout"],
            "k_current_map": syms["__current_map"],
            "k_mach_make_memory_entry_64": syms["_mach_make_memory_entry_64"],
            "k_mach_vm_map": syms["_mach_vm_map"],
            "k_mach_vm_deallocate": syms["_mach_vm_deallocate"],
            "k_mach_vm_region": syms["_mach_vm_region"],
            "k_ipc_port_release_send": syms["_ipc_port_release_send"],
            "k_lck_grp_alloc_init": syms["_lck_grp_alloc_init"],
            "k_lck_mtx_alloc_init": syms["_lck_mtx_alloc_init"],
            "k_lck_mtx_free": syms["_lck_mtx_free"],
            "k_lck_mtx_lock": syms["_lck_mtx_lock"],
            "k_lck_mtx_unlock": syms["_lck_mtx_unlock"],
            "k_clock_get_calendar_microtime": syms["_clock_get_calendar_microtime"],
            "k_kauth_cred_get": syms["_kauth_cred_get"],
            "k_kauth_cred_ismember_gid": syms["_kauth_cred_ismember_gid"],
        },
        defines={"P_PID_OFF": "0x60u"},
    )
    if len(shm_code) > code_budget or shm_bss > data_budget:
        raise RuntimeError(
            f"sysv_shm_cave exceeded budget: code={len(shm_code):#x}/{code_budget:#x}, bss={shm_bss:#x}/{data_budget:#x}"
        )

    fk.patch_bytes(
        "cave.sysv_shm_code",
        code_va,
        shm_code,
        expected=(b"\x00" * len(shm_code)) if expected_code is not None else None,
        note=f"Compiled {shm_src.name} ({len(shm_code)} B code @ {code_va:#x}, {shm_bss} B bss @ {data_va:#x})",
    )
    _retarget_sysent(fk, tbl_va, 253, shm_syms["cave_shmsys"], 4, 16, "shmsys", rtype=1)
    _retarget_sysent(fk, tbl_va, 262, shm_syms["cave_shmat"], 3, 12, "shmat", rtype=4)
    _retarget_sysent(fk, tbl_va, 263, shm_syms["cave_shmctl"], 3, 12, "shmctl", rtype=1)
    _retarget_sysent(fk, tbl_va, 264, shm_syms["cave_shmdt"], 1, 4, "shmdt", rtype=1)
    _retarget_sysent(fk, tbl_va, 265, shm_syms["cave_shmget"], 3, 12, "shmget", rtype=1)


def patch_named_semaphores_any_team(fk: FilesetKernel, sc_map: dict[int, int]) -> None:
    """Let programs of different developers use the same named semaphore, as on macOS.

    The iPadOS kernel keeps the semaphores of every team apart (psem_get_teamid), so sem_open() does not find the one
    that a program of another team, or one without a team, has created.
    """
    calls = []
    for number in (268, 270):  # sem_open, sem_unlink
        start = sc_map[number]
        hits = [
            va
            for va in range(start, start + 0x100, 4)
            if fk.read_u32(va) >> 26 == 0x25  # bl   csproc_get_teamid
            and fk.read_u32(va + 4) & 0xFF00001F == 0xB4000000  # cbz  x0, no team
            and fk.read_u32(va + 8) & 0xFFFFFFE0 == 0xAA0003E0  # mov  xN, x0
            and fk.read_u32(va + 12) >> 26 == 0x25  # bl   strlen
            and fk.read_u32(va + 16) == 0xF1007C1F  # cmp  x0, #31              PSEMTEAMIDLEN
        ]
        if len(hits) != 1:
            raise LookupError(f"Expected 1 use of the team in syscall {number}, found {len(hits)}")
        calls += hits
    for name, va in zip(("open", "unlink"), calls):
        fk.patch_u32(
            f"xnu.sem_{name}_any_team",
            va,
            0xD2800000,  # mov x0, #0
            expected_insn=fk.read_u32(va),
            note="Named semaphores are shared by the programs of all teams",
        )


def patch_cs_validation_category_fallback(fk: FilesetKernel) -> None:
    """Synthesize macOS CS_OPS_VALIDATION_CATEGORY when iPadOS AMFI leaves it INVALID (0).

    iPadOS AMFI does not classify macOS Developer ID / ad-hoc binaries into macOS
    validation categories, leaving `csblob->csb_validation_category == 0` (INVALID).
    Chromium / Electron (`base/mac/process_requirement.cc`) and macOS XPC peer
    validation call `csops(CS_OPS_VALIDATION_CATEGORY)` and abort with SIGTRAP on
    INVALID (0) when a TeamID is present.

    Dynamically locates `csb_validation_category`, `csb_teamid`, and `csb_platform_binary`
    field offsets plus both reader sites (`csproc_get_validation_category` and
    `csfg_get_validation_category`), returning:
      - existing category unchanged if non-zero
      - 1 (CS_VALIDATION_CATEGORY_PLATFORM) if csb_platform_binary & 1
      - 6 (CS_VALIDATION_CATEGORY_DEVELOPER_ID) if csb_teamid != NULL
      - 10 (CS_VALIDATION_CATEGORY_NONE) otherwise
    """
    k_exec = fk.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
    # 1. Locate _csblob_set_validation_category: `ldr x9, [x0, #0x10] ; ldr w10, [x0, #cat_off] ; cmp w10, #0xa`
    set_cat_va = None
    cat_off = None
    for off in range(0, k_exec.filesize - 12, 4):
        va = k_exec.vmaddr + off
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        w2 = fk.read_u32(va + 8)
        if w0 == 0xF9400809 and (w1 & 0xFFC003FF) == 0xB940000A and w2 == 0x7100295F:
            set_cat_va = va
            cat_off = ((w1 >> 10) & 0xFFF) * 4
            break
    if set_cat_va is None or cat_off is None:
        raise LookupError("Could not locate _csblob_set_validation_category")

    # 2. Locate _csblob_get_teamid (`ldr x0, [x0, #teamid_off] ; ret`) within 0x100 bytes before set_cat_va
    teamid_off = None
    for scan in range(0x100, 0x10, -4):
        va = set_cat_va - scan
        w0 = fk.read_u32(va)
        w1 = fk.read_u32(va + 4)
        if (w0 & 0xFFC003FF) == 0xF9400000 and w1 == RET:
            off_cand = ((w0 >> 10) & 0xFFF) * 8
            if 0x80 <= off_cand < cat_off:
                teamid_off = off_cand
                break
    if teamid_off is None:
        raise LookupError(f"Could not locate _csblob_get_teamid before {set_cat_va:#x}")

    # 3. Locate _csblob_get_platform_binary (`cbz x0, +0xc ; ldrb w8, [x0, #plat_off] ; tbnz w8, #0, +0xc ; mov w0, #0 ; ret`)
    plat_off = None
    for scan in range(0x600, 0x20, -4):
        va = set_cat_va - scan
        if (
            fk.read_u32(va) == 0xB4000060
            and (fk.read_u32(va + 4) & 0xFFC003FF) == 0x39400008
            and fk.read_u32(va + 8) == 0x37000068
            and fk.read_u32(va + 12) == 0x52800000
            and fk.read_u32(va + 16) == RET
        ):
            plat_off = (fk.read_u32(va + 4) >> 10) & 0xFFF
            break
    if plat_off is None:
        raise LookupError(f"Could not locate _csblob_get_platform_binary before {set_cat_va:#x}")

    # 4. Locate both readers of [csblob, #cat_off] within +0x1800 after set_cat_va:
    # 4. Locate all four readers of [csblob, #cat_off]:
    #    - csblob_get_validation_category: `ldr w0, [x0, #cat_off] ; ret`
    #    - csproc_get_validation_category: `ldr wR, [xB, #cat_off] ; str wR, [xP]`
    #    - csfg_get_validation_category:   `cbz x0, +8 ; ldr w0, [x0, #cat_off]`
    #    - csops_internal (case 17):       `mov w*, #0x55 ; cbz xB, ... ; tbz w*, #0x1d, ... ; ldr wD, [xB, #cat_off] ; str wD, [sp, #imm]`
    ldr_cat_base = 0xB9400000 | ((cat_off // 4) << 10)
    csblob_site = None
    csproc_site = None
    csfg_site = None
    for off in range(0x20, 0x1800, 4):
        va = set_cat_va + off
        w0 = fk.read_u32(va)
        if (w0 & 0xFFFFFC00) == ldr_cat_base:
            rd = w0 & 0x1F
            rn = (w0 >> 5) & 0x1F
            w_prev = fk.read_u32(va - 4)
            w_next = fk.read_u32(va + 4)
            if csblob_site is None and off < 0x200 and rn == 0 and rd == 0 and w_next == RET:
                csblob_site = va
            # str wR, [xP] (offset 0)
            elif csproc_site is None and (w_next & 0xFFFFFC1F) == (0xB9000000 | rd):
                csproc_site = (va, rn, rd)
            # cbz x0, +8 ; ldr w0, [x0, #cat_off]
            elif csfg_site is None and rn == 0 and rd == 0 and w_prev == 0xB4000040:
                csfg_site = va

    csops_site = None
    for off in range(0x10, k_exec.filesize - 8, 4):
        va = k_exec.vmaddr + off
        w0 = fk.read_u32(va)
        if (w0 & 0xFFFFFC00) != ldr_cat_base:
            continue
        rd = w0 & 0x1F
        rn = (w0 >> 5) & 0x1F
        w_m3 = fk.read_u32(va - 12)
        w_m2 = fk.read_u32(va - 8)
        w_m1 = fk.read_u32(va - 4)
        w_p1 = fk.read_u32(va + 4)
        # mov w*, #0x55 (EBADEXEC) ; cbz x<rn>, ... ; tbz w*, #0x1d (CS_SIGNED), ... ; ldr w<rd>, [x<rn>, #cat_off] ; str w<rd>, [sp, #imm]
        if (
            (w_m3 & 0xFFFFFFE0) == 0x52800AA0
            and (w_m2 & 0xFF00001F) == (0xB4000000 | rn)
            and (w_m1 & 0xFFF80000) == 0x36E80000
            and (w_p1 & 0xFFC003FF) == (0xB90003E0 | rd)
        ):
            csops_site = (va, rn, rd)
            break

    if csproc_site is None or csfg_site is None or csops_site is None:
        raise LookupError(
            f"Could not locate validation_category readers after {set_cat_va:#x} "
            f"(csblob={csblob_site}, csproc={csproc_site}, csfg={csfg_site}, csops={csops_site})"
        )

    csproc_va, csproc_rn, csproc_rd = csproc_site
    csfg_va = csfg_site
    csops_va, csops_rn, csops_rd = csops_site
    # Allocate cave in com.apple.kernel.__TEXT_EXEC near csproc_va (up to 4 blocks * 0x30 = 0xc0 B)
    stub_va = fk.allocate_exec_cave(0xC0, align=16, near_va=csproc_va)

    def _build_block(entry_va: int, base_reg: int, dst_reg: int, resume_va: int) -> list[int]:
        # Layout (12 insns = 0x30 bytes), only clobbers x9 and w<dst_reg>:
        #   +00: mov  x9, x<base_reg>
        #   +04: ldr  w<dst>, [x9, #cat_off]
        #   +08: cbnz w<dst>, +0x1c (-> +24: b resume)
        #   +0c: ldrb w<dst>, [x9, #plat_off]
        #   +10: tbnz w<dst>, #0, +0x18 (-> +28: mov #1)
        #   +14: ldr  x9, [x9, #teamid_off]
        #   +18: mov  w<dst>, #6 (DEVELOPER_ID)
        #   +1c: cbnz x9, +0x08 (-> +24: b resume)
        #   +20: mov  w<dst>, #10 (NONE)
        #   +24: b    resume
        #   +28: mov  w<dst>, #1 (PLATFORM)
        #   +2c: b    resume
        return [
            0xAA0003E9 | (base_reg << 16),                        # +00: mov x9, x<base_reg>
            0xB9400120 | ((cat_off // 4) << 10) | dst_reg,        # +04: ldr w<dst>, [x9, #cat_off]
            0x350000E0 | dst_reg,                                 # +08: cbnz w<dst>, +0x1c (+24: b resume)
            0x39400120 | (plat_off << 10) | dst_reg,              # +0c: ldrb w<dst>, [x9, #plat_off]
            0x370000C0 | dst_reg,                                 # +10: tbnz w<dst>, #0, +0x18 (+28: mov #1)
            0xF9400129 | ((teamid_off // 8) << 10),               # +14: ldr x9, [x9, #teamid_off]
            0x528000C0 | dst_reg,                                 # +18: mov w<dst>, #6 (DEVELOPER_ID)
            0xB5000049,                                           # +1c: cbnz x9, +0x08 (+24: b resume)
            0x52800140 | dst_reg,                                 # +20: mov w<dst>, #10 (NONE)
            fk.encode_b(entry_va + 0x24, resume_va),              # +24: b resume
            0x52800020 | dst_reg,                                 # +28: mov w<dst>, #1 (PLATFORM)
            fk.encode_b(entry_va + 0x2C, resume_va),              # +2c: b resume
        ]

    blk1_va = stub_va
    blk2_va = stub_va + 0x30
    blk3_va = stub_va + 0x60
    blk4_va = stub_va + 0x90
    insns = (
        _build_block(blk1_va, csproc_rn, csproc_rd, csproc_va + 4)
        + _build_block(blk2_va, 0, 0, csfg_va + 4)
        + _build_block(blk3_va, csops_rn, csops_rd, csops_va + 4)
        + (_build_block(blk4_va, 0, 0, csblob_site + 4) if csblob_site is not None else [])
    )
    stub_bytes = struct.pack(f"<{len(insns)}I", *insns)
    fk.patch_bytes(
        "bsd.cs_validation_category_stub",
        stub_va,
        stub_bytes,
        expected=b"\x00" * len(stub_bytes),
        note=f"Synthesize CS_VALIDATION_CATEGORY (1=plat/6=devid/10=none) when 0 @ {stub_va:#x}",
    )
    fk.patch_u32(
        "bsd.csproc_validation_category",
        csproc_va,
        fk.encode_b(csproc_va, blk1_va),
        expected_insn=fk.read_u32(csproc_va),
        note=f"Hook csproc_get_validation_category (cat={cat_off:#x}, teamid={teamid_off:#x}, plat={plat_off:#x})",
    )
    fk.patch_u32(
        "bsd.csfg_validation_category",
        csfg_va,
        fk.encode_b(csfg_va, blk2_va),
        expected_insn=fk.read_u32(csfg_va),
        note="Hook csfg_get_validation_category fallback when AMFI leaves category=0",
    )
    fk.patch_u32(
        "bsd.csops_validation_category",
        csops_va,
        fk.encode_b(csops_va, blk3_va),
        expected_insn=fk.read_u32(csops_va),
        note="Hook _csops_internal case 17 (CS_OPS_VALIDATION_CATEGORY) when AMFI leaves category=0",
    )
    if csblob_site is not None:
        fk.patch_u32(
            "bsd.csblob_validation_category",
            csblob_site,
            fk.encode_b(csblob_site, blk4_va),
            expected_insn=fk.read_u32(csblob_site),
            note="Hook _csblob_get_validation_category fallback when AMFI leaves category=0",
        )


def _extract_kexec_hw_cfg(dt_path: Path | None) -> tuple[int, int, int, list[int]]:
    """Dynamically extract (uart0_phys, aic_phys, cpu_start_phys, pmgr_ps_list)
    from devicetree.raw so softreboot_cave.c has zero hardcoded SoC addresses."""
    if dt_path is None or not dt_path.is_file():
        return 0, 0, 0, []
    from .devicetree_patch import parse_adt

    root = parse_adt(dt_path.read_bytes())
    arm_io = root.resolve("/arm-io")
    if arm_io is None or arm_io.get_prop("ranges") is None:
        return 0, 0, 0, []
    arm_io_base = struct.unpack_from("<QQQ", arm_io.get_prop("ranges").value, 0)[1]

    def _node_reg0(path: str) -> int:
        n = root.resolve(path)
        if n is None or n.get_prop("reg") is None:
            return 0
        return arm_io_base + struct.unpack_from("<Q", n.get_prop("reg").value, 0)[0]

    uart0_phys = _node_reg0("/arm-io/uart0")
    aic_phys = _node_reg0("/arm-io/aic")

    pmgr = root.resolve("/arm-io/pmgr")
    cpu_start_phys = 0
    pmgr_ps: list[int] = []
    if pmgr is not None and pmgr.get_prop("reg") is not None:
        reg_v = pmgr.get_prop("reg").value
        regs = [struct.unpack_from("<QQ", reg_v, i * 16) for i in range(len(reg_v) // 16)]
        # T8020/T8027 (A12/A12Z) CPU_START sits at PMGR reg[0] + 0xd4000
        compat = (pmgr.get_prop("compatible").value if pmgr.get_prop("compatible") else b"")
        if b"t8020" in compat or b"t8027" in compat or b"t8015" in compat:
            cpu_start_phys = arm_io_base + regs[0][0] + 0xD4000
        elif b"t8103" in compat or b"t8101" in compat:
            cpu_start_phys = arm_io_base + regs[0][0] + 0x54000

        ps_prop = pmgr.get_prop("ps-regs")
        devs_prop = pmgr.get_prop("devices")
        if ps_prop is not None and devs_prop is not None:
            ps_regs = [
                struct.unpack_from("<III", ps_prop.value, i * 12)
                for i in range(len(ps_prop.value) // 12)
            ]
            # Power-gate active DMA/coprocessor domains (order: children before parents;
            # strictly exclude DISP0_*, UART*, SEP, AOP, and reg[1] always-on blocks).
            want_order = [
                "ANS2",
                "APCIE_ST",
                "APCIE_GP",
                "APCIE",
                "GFX",
                "SIO_CPU",
                "SIO",
                "SIO_BUSIF",
                "C0_USB31DRD",
                "C0_USB2DEV",
                "C0_USB2HOST",
                "C0_USBCTL",
                "C1_USB31DRD",
                "C1_USB2DEV",
                "C1_USB2HOST",
                "C1_USBCTL",
                "USB",
                "ISP_SYS",
                "AVD_SYS",
                "ANE_SYS",
                "AUDIO_CPU",
                "AUDIO",
            ]
            by_name: dict[str, int] = {}
            devs = devs_prop.value
            for off in range(0, len(devs), 48):
                chunk = devs[off : off + 48]
                if len(chunk) < 48:
                    break
                addr_off = chunk[10]
                psreg_idx = chunk[11]
                name = chunk[32:48].split(b"\x00", 1)[0].decode("ascii", "replace")
                if psreg_idx == 0 or psreg_idx >= len(ps_regs):
                    continue
                ridx, roff, _ = ps_regs[psreg_idx]
                if ridx >= len(regs):
                    continue
                by_name[name] = arm_io_base + regs[ridx][0] + roff + addr_off * 8
            for nm in want_order:
                if nm in by_name and len(pmgr_ps) < 32:
                    pmgr_ps.append(by_name[nm])

    return uart0_phys, aic_phys, cpu_start_phys, pmgr_ps


def patch_debug_hotreload(
    fk: FilesetKernel,
    tbl_va: int,
    sc_map: dict[int, int],
    cave_dir: Path,
    dt_path: Path | None = None,
) -> dict:
    """Opt-in developer mode (`MACOSONIPAD_DEBUG_HOTRELOAD=1`): skip KTRR + AMCC RORGN
    hardware lockdown and install root-only hot-reload syscall #437 (`hotreload_cave.c`)
    plus a 32 KiB A/B scratch exec slot so kernel caves and branch hooks can be live-reloaded
    over SSH in ~2 seconds with zero DFU reboots.

    Strictly disabled by default (`MACOSONIPAD_DEBUG_HOTRELOAD=0`).
    """
    from .config import resolve_symmap_path
    import json
    import os

    kern = "com.apple.kernel"
    k_exec = fk.entries[kern].segments["__TEXT_EXEC"]
    lo_va, fo, sz = k_exec.vmaddr, k_exec.fileoff, k_exec.filesize
    words = struct.unpack_from(f"<{sz // 4}I", fk.buf, fo)

    # 1. Dynamically find the 2 KTRR MSR lockdown sites in com.apple.kernel.__TEXT_EXEC:
    #      msr s3_4_c15_c2_3, xR   (KTRR_LOWER_EL1: (w & 0xFFFFFFE0) == 0xD51CF260)
    #      msr s3_4_c15_c2_4, xR   (KTRR_UPPER_EL1: (w & 0xFFFFFFE0) == 0xD51CF280)
    ktrr_sites: list[int] = []
    for i in range(len(words) - 1):
        if (words[i] & 0xFFFFFFE0) == 0xD51CF260 and (words[i + 1] & 0xFFFFFFE0) == 0xD51CF280:
            ktrr_sites.append(lo_va + i * 4)
    if len(ktrr_sites) != 2:
        raise LookupError(f"Expected 2 KTRR MSR lock sites in com.apple.kernel.__TEXT_EXEC, found {len(ktrr_sites)}")

    boot_site = None
    cpu_site = None
    for site in ktrr_sites:
        prev1 = fk.read_u32(site - 4)
        prev2 = fk.read_u32(site - 8)
        # Secondary/wake CPU site is preceded by: mrs xR, s3_4_c15_c2_2 ; cbnz xR, skip
        if (prev2 & 0xFFFFFFE0) == 0xD53CF240 and (prev1 & 0xFF000000) == 0xB5000000:
            cpu_site = site
        else:
            boot_site = site

    if boot_site is None or cpu_site is None:
        raise LookupError(f"Could not classify KTRR sites: boot={boot_site}, cpu={cpu_site}")

    def _enc_b(pc: int, dst: int) -> int:
        delta = dst - pc
        assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27), f"b out of range: {pc:#x}->{dst:#x}"
        return 0x14000000 | ((delta >> 2) & 0x03FFFFFF)

    # 1a. Secondary/wake CPU KTRR skip: `cbnz xR, skip` -> `b skip`
    cbnz_va = cpu_site - 4
    cbnz_w = fk.read_u32(cbnz_va)
    imm19 = (cbnz_w >> 5) & 0x7FFFF
    if imm19 & (1 << 18):
        imm19 -= 1 << 19
    skip_va = cbnz_va + imm19 * 4
    fk.patch_u32(
        "debug.ktrr_cpu_skip",
        cbnz_va,
        _enc_b(cbnz_va, skip_va),
        expected_insn=cbnz_w,
        note=f"DEBUG_HOTRELOAD: skip secondary/wake CPU KTRR MSR lock ({cbnz_va:#x} -> {skip_va:#x})",
    )

    # 1b. Boot CPU KTRR skip in rorgn_lockdown(): `msr s3_4_c15_c2_3` -> `b <isb after KTRR_LOCK>`
    isb_va = None
    for off in range(8, 44, 4):
        w0 = fk.read_u32(boot_site + off)
        w1 = fk.read_u32(boot_site + off + 4)
        if (w0 & 0xFFFFFFE0) == 0xD51CF240 and w1 == 0xD5033FDF:  # msr s3_4_c15_c2_2, xR ; isb
            isb_va = boot_site + off + 4
            break
    if isb_va is None:
        raise LookupError(f"Could not find KTRR_LOCK_EL1 + isb after boot KTRR site {boot_site:#x}")
    fk.patch_u32(
        "debug.ktrr_boot_skip",
        boot_site,
        _enc_b(boot_site, isb_va),
        expected_insn=fk.read_u32(boot_site),
        note=f"DEBUG_HOTRELOAD: skip boot CPU KTRR MSR lock in rorgn_lockdown ({boot_site:#x} -> {isb_va:#x})",
    )

    # 1c. AMCC RORGN lock skip: locate `bl amcc_rorgn_lock` within -64..-4 bytes of boot_site
    amcc_lock_va = None
    for off in range(4, 64, 4):
        w = fk.read_u32(boot_site - off)
        if (w & 0xFC000000) == 0x94000000:  # bl
            amcc_lock_va = _extract_bl_target(w, boot_site - off)
            break
    if amcc_lock_va is None:
        raise LookupError(f"Could not find bl amcc_rorgn_lock before {boot_site:#x}")

    # Inside amcc_rorgn_lock, right after `bl FlushPoC_DcacheRegion`, find `ldr w8, [x19]; cbz w8, ret`
    # and turn `cbz w8, ret` into `b ret` so FlushPoC still runs while MMIO lock writes are skipped.
    amcc_cbz_va = None
    amcc_ret_va = None
    for off in range(0x10, 0x60, 4):
        w0 = fk.read_u32(amcc_lock_va + off)
        w1 = fk.read_u32(amcc_lock_va + off + 4)
        w2 = fk.read_u32(amcc_lock_va + off + 8)
        if (w0 & 0xFC000000) == 0x94000000 and (w1 & 0xFFC00000) == 0xB9400000 and (w2 & 0xFF000000) == 0x34000000:
            imm19 = (w2 >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= 1 << 19
            cand_ret = (amcc_lock_va + off + 8) + imm19 * 4
            # Verify cand_ret is an epilogue (ldp ... ; retab/ret within 12 bytes)
            ep = [fk.read_u32(cand_ret + k) for k in (0, 4, 8, 12)]
            if any(e in (0xD65F0FFF, 0xD65F03C0) for e in ep):
                amcc_cbz_va = amcc_lock_va + off + 8
                amcc_ret_va = cand_ret
                break
    if amcc_cbz_va is None or amcc_ret_va is None:
        raise LookupError(f"Could not locate AMCC lock bypass branch inside {amcc_lock_va:#x}")
    fk.patch_u32(
        "debug.amcc_rorgn_skip",
        amcc_cbz_va,
        _enc_b(amcc_cbz_va, amcc_ret_va),
        expected_insn=fk.read_u32(amcc_cbz_va),
        note=f"DEBUG_HOTRELOAD: skip AMCC RORGN MMIO lock in amcc_rorgn_lock ({amcc_cbz_va:#x} -> {amcc_ret_va:#x})",
    )

    # 2. Resolve symbols for hotreload_cave.c
    sym_p = resolve_symmap_path(fk.source_path)
    raw_sym = json.loads(Path(sym_p).read_text())
    syms = raw_sym.get("symbols", raw_sym)
    copyin_va, copyout_va = _find_copyin_copyout(fk, sc_map)
    for req in ("_ml_static_ptovirt", "_kauth_cred_get", "_suser", "_IOMallocAligned"):
        if req not in syms:
            raise LookupError(f"Missing required symbol {req} in symmap for hotreload_cave")

    # 3. Allocate 4 KiB hotreload cave + 32 KiB 16 KiB-aligned A/B scratch exec slot
    #    in unused cellular baseband kexts (skipped by kextport.py via fk._allocated_caves),
    #    plus 64 B in __DATA for cached PPL-PTE window state + spinlock.
    def _alloc_reclaim_exec(size: int, align: int) -> int:
        donors = (
            (_cave_donor(fk),)
            if cellular_enabled()
            else (fk.entries.get(CELLULAR_KEXT_BIDS[0]), _cave_donor(fk))
        )
        for ent in donors:
            if ent is None or "__TEXT_EXEC" not in ent.segments:
                continue
            seg = ent.segments["__TEXT_EXEC"]
            lo = (seg.vmaddr + 0x100 + align - 1) & ~(align - 1)
            hi = seg.vmaddr + seg.vmsize
            cur = lo
            while cur + size <= hi:
                if not any(alo < cur + size and cur < ahi for alo, ahi in fk._allocated_caves):
                    fk._allocated_caves.append((cur, cur + size))
                    return cur
                cur += align
        raise RuntimeError(f"No free {size:#x}-byte reclaimed exec slot for debug hotreload")

    code_budget = 0x1800
    data_budget = 0x100
    scratch_size = 0x8000
    code_va = _alloc_reclaim_exec(code_budget, align=0x1000)
    data_va = fk.allocate_data_cave(data_budget, align=16)
    scratch_va = _alloc_reclaim_exec(scratch_size, align=0x4000)

    # 3b. Optional zero-DFU EL1 XNU Soft-Reboot & Panic Auto-Recovery (softreboot_cave.c)
    softreboot_enabled = (
        os.environ.get("MACOSONIPAD_SOFTREBOOT", "1") == "1"
        and "_PE_state" in syms
        and "_PEHaltRestart" in syms
        and "_PE_init_platform" in syms
    )
    sr_meta: dict = {"enabled": False}
    sr_trigger_va = 0
    pe_bootargs_off = 0xA0
    if softreboot_enabled:
        # Dynamically find outer MH_FILESET LC_UNIXTHREAD entry_pc (_start) & lowest segment VM base
        _, _, _, _, ncmds, _, _, _ = struct.unpack_from("<IIIIIIII", fk.buf, 0)
        lc_off = 32
        entry_pc = None
        kc_base_va = 1 << 64
        for _ in range(ncmds):
            cmd, cmdsz = struct.unpack_from("<II", fk.buf, lc_off)
            if cmd == 0x19:
                seg_vm, seg_vmsz = struct.unpack_from("<QQ", fk.buf, lc_off + 24)
                if seg_vmsz and seg_vm < kc_base_va:
                    kc_base_va = seg_vm
            elif cmd == 0x5:
                entry_pc = struct.unpack_from("<Q", fk.buf, lc_off + 16 + 32 * 8)[0]
            lc_off += cmdsz
        if entry_pc is None or kc_base_va == (1 << 64):
            raise LookupError("Could not locate LC_UNIXTHREAD entry_pc for softreboot_cave")
        start_w = fk.read_u32(entry_pc)
        if (start_w & 0xFC000000) != 0x14000000:
            raise AssertionError(f"Expected unconditional B at _start ({entry_pc:#x}), got {start_w:#010x}")
        imm26 = start_w & 0x3FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        start_first_cpu_va = entry_pc + imm26 * 4

        # Dynamically verify PE_state.bootArgs offset from PE_init_platform (`str x19, [x8, #off]`)
        pe_init_va = int(syms["_PE_init_platform"])
        for off in range(0x40, 0xA0, 4):
            w = fk.read_u32(pe_init_va + off)
            # str x19, [x8, #imm12*8]: 0xF9000113 | (imm12 << 10)
            if (w & 0xFFC003FF) == 0xF9000113:
                pe_bootargs_off = ((w >> 10) & 0xFFF) * 8
                break

        pe_halt_va = int(syms["_PEHaltRestart"])
        if fk.read_u32(pe_halt_va) != 0x52800001:  # mov w1, #0
            raise AssertionError(f"Expected mov w1, #0 at PEHaltRestart ({pe_halt_va:#x}), got {fk.read_u32(pe_halt_va):#010x}")

        sr_budget = 0x1000
        sr_va = _alloc_reclaim_exec(sr_budget, align=0x1000)
        sr_src = cave_dir / "softreboot_cave.c"
        sr_externals = {
            "k_start_first_cpu": start_first_cpu_va,
            "k_reset_resume": skip_va,
            "k_PE_state": int(syms["_PE_state"]),
            "k_pe_halt_resume": pe_halt_va + 4,
            "k_cpu_data_entries": int(syms["_CpuDataEntries"]),
            "k_cpu_xcall": int(syms["_cpu_xcall"]),
            "k_arm64_prepare_for_sleep": int(syms["_arm64_prepare_for_sleep"]),
            "k_apple_arm_cpu_quiesce": int(syms["__ZN11AppleARMCPU10quiesceCPUEv"]),
            "k_apple_arm_cpu_start": int(syms["__ZN11AppleARMCPU8startCPUEmm"]),
        }
        # Two-pass compile so KEXEC_HOOK_MINUS_START matches exact symbol VA of kexec_start_hook
        _, sr_p1, _ = compile_cave(
            sr_src,
            code_va=sr_va,
            data_va=data_va,
            externals=sr_externals,
            defines={
                "KEXEC_HOOK_MINUS_START": f"{sr_va - entry_pc:#x}LL",
                "KEXEC_START_MINUS_BASE": f"{entry_pc - kc_base_va:#x}ULL",
                "KEXEC_KC_SIZE": f"{len(fk.buf):#x}ULL",
                "KEXEC_PE_BOOTARGS_OFF": f"{pe_bootargs_off:#x}ULL",
            },
        )
        hook_va = sr_p1["kexec_start_hook"]
        sr_code, sr_syms, sr_bss = compile_cave(
            sr_src,
            code_va=sr_va,
            data_va=data_va,
            externals=sr_externals,
            defines={
                "KEXEC_HOOK_MINUS_START": f"{hook_va - entry_pc:#x}LL",
                "KEXEC_START_MINUS_BASE": f"{entry_pc - kc_base_va:#x}ULL",
                "KEXEC_KC_SIZE": f"{len(fk.buf):#x}ULL",
                "KEXEC_PE_BOOTARGS_OFF": f"{pe_bootargs_off:#x}ULL",
            },
        )
        if sr_syms["kexec_start_hook"] != hook_va:
            hook_va = sr_syms["kexec_start_hook"]
            sr_code, sr_syms, sr_bss = compile_cave(
                sr_src,
                code_va=sr_va,
                data_va=data_va,
                externals=sr_externals,
                defines={
                    "KEXEC_HOOK_MINUS_START": f"{hook_va - entry_pc:#x}LL",
                    "KEXEC_START_MINUS_BASE": f"{entry_pc - kc_base_va:#x}ULL",
                    "KEXEC_KC_SIZE": f"{len(fk.buf):#x}ULL",
                    "KEXEC_PE_BOOTARGS_OFF": f"{pe_bootargs_off:#x}ULL",
                },
            )
            assert sr_syms["kexec_start_hook"] == hook_va
        if len(sr_code) > sr_budget or sr_bss != 0:
            raise RuntimeError(f"softreboot_cave exceeded budget: code={len(sr_code):#x}, bss={sr_bss:#x}")

        # Populate build-time hardware config table (kexec_hw_cfg) directly from devicetree.raw
        uart0_pa, aic_pa, cpu_start_pa, pmgr_ps = _extract_kexec_hw_cfg(dt_path)
        hw_off = sr_syms["kexec_hw_cfg"] - sr_va
        sr_buf = bytearray(sr_code)
        hw_vals = [uart0_pa, aic_pa, cpu_start_pa, len(pmgr_ps)] + pmgr_ps + [0] * (32 - len(pmgr_ps))
        struct.pack_into("<36Q", sr_buf, hw_off, *hw_vals)
        sr_code = bytes(sr_buf)

        fk.patch_bytes(
            "debug.softreboot_cave",
            sr_va,
            sr_code,
            note=f"DEBUG_SOFTREBOOT: EL1 kexec trampoline ({len(sr_code)} B @ {sr_va:#x}, uart={uart0_pa:#x}, aic={aic_pa:#x}, pmgr_ps={len(pmgr_ps)})",
        )
        fk.patch_u32(
            "debug.softreboot_start_hook",
            entry_pc,
            _enc_b(entry_pc, hook_va),
            expected_insn=start_w,
            note=f"DEBUG_SOFTREBOOT: hook XNU _start ({entry_pc:#x} -> {hook_va:#x}) for 160 MiB DRAM carveout + Region A snapshot",
        )
        fk.patch_u32(
            "debug.softreboot_reset_hook",
            cbnz_va,
            _enc_b(cbnz_va, sr_syms["kexec_reset_hook"]),
            expected_insn=_enc_b(cbnz_va, skip_va),
            note=f"DEBUG_SOFTREBOOT: hook ResetHandler CTRR-skip ({cbnz_va:#x} -> {sr_syms['kexec_reset_hook']:#x}) for MMU-off core-reset kexec",
        )
        fk.patch_u32(
            "debug.softreboot_pe_halt_hook",
            pe_halt_va,
            _enc_b(pe_halt_va, sr_syms["kexec_pe_halt_hook"]),
            expected_insn=0x52800001,
            note=f"DEBUG_SOFTREBOOT: hook PEHaltRestart ({pe_halt_va:#x} -> {sr_syms['kexec_pe_halt_hook']:#x})",
        )
        sr_trigger_va = sr_syms["kexec_trigger_from_xnu"]
        sr_pick_va = sr_syms["kexec_pick_target_cpu"]
        sr_meta = {
            "enabled": True,
            "cave_va": sr_va,
            "cave_size": len(sr_code),
            "start_hook_va": hook_va,
            "reset_hook_va": sr_syms["kexec_reset_hook"],
            "pe_halt_hook_va": sr_syms["kexec_pe_halt_hook"],
            "trigger_va": sr_trigger_va,
            "kc_size_slot_va": sr_syms["kexec_kc_size_slot"],
            "uart0_phys": uart0_pa,
            "aic_phys": aic_pa,
            "cpu_start_phys": cpu_start_pa,
            "pmgr_ps_count": len(pmgr_ps),
        }

    externals = {
        "kauth_cred_get": int(syms["_kauth_cred_get"]),
        "suser": int(syms["_suser"]),
        "copyin": int(copyin_va),
        "copyout": int(copyout_va),
        "ml_static_ptovirt": int(syms["_ml_static_ptovirt"]),
        "IOMallocAligned": int(syms["_IOMallocAligned"]),
    }
    hr_defines = {
        "HOTRELOAD_SCRATCH_UNSLID_VA": f"{scratch_va:#x}ULL",
        "HOTRELOAD_SCRATCH_SIZE": f"{scratch_size:#x}ULL",
    }
    if softreboot_enabled:
        externals["k_PE_state"] = int(syms["_PE_state"])
        externals["kexec_pick_target_cpu"] = sr_pick_va
        externals["kexec_trigger_from_xnu"] = sr_trigger_va
        hr_defines["HOTRELOAD_HAS_SOFTREBOOT"] = "1"
        hr_defines["KEXEC_PE_BOOTARGS_OFF"] = f"{pe_bootargs_off:#x}ULL"
    cave_src = cave_dir / "hotreload_cave.c"

    # Two-pass compile so HOTRELOAD_UNSLID_VA equals the exact address of cave_hotreload.
    _, p1_syms, _ = compile_cave(
        cave_src,
        code_va=code_va,
        data_va=data_va,
        externals=externals,
        defines={**hr_defines, "HOTRELOAD_UNSLID_VA": f"{code_va:#x}ULL"},
    )
    fn_va = p1_syms["cave_hotreload"]
    hr_code, hr_syms, hr_bss = compile_cave(
        cave_src,
        code_va=code_va,
        data_va=data_va,
        externals=externals,
        defines={**hr_defines, "HOTRELOAD_UNSLID_VA": f"{fn_va:#x}ULL"},
    )
    if hr_syms["cave_hotreload"] != fn_va:
        # Layout shifted on pass 2 (rare); re-compile once more with stabilized fn_va
        fn_va = hr_syms["cave_hotreload"]
        hr_code, hr_syms, hr_bss = compile_cave(
            cave_src,
            code_va=code_va,
            data_va=data_va,
            externals=externals,
            defines={**hr_defines, "HOTRELOAD_UNSLID_VA": f"{fn_va:#x}ULL"},
        )
        assert hr_syms["cave_hotreload"] == fn_va, "hotreload_cave entry VA failed to stabilize"
    if len(hr_code) > code_budget or hr_bss > data_budget:
        raise RuntimeError(f"hotreload_cave exceeded budget: code={len(hr_code):#x}/{code_budget:#x}, bss={hr_bss:#x}/{data_budget:#x}")

    fk.patch_bytes(
        "debug.hotreload_cave",
        code_va,
        hr_code,
        note=f"DEBUG_HOTRELOAD: compiled hotreload_cave.c ({len(hr_code)} B @ {code_va:#x}, scratch={scratch_va:#x}+{scratch_size:#x})",
    )
    # Zero the 32 KiB scratch exec slot so it starts clean
    fk.patch_bytes(
        "debug.hotreload_scratch",
        scratch_va,
        b"\x00" * scratch_size,
        note=f"DEBUG_HOTRELOAD: 32 KiB A/B scratch exec slot @ {scratch_va:#x}",
    )

    sc_num = 437
    if sc_map.get(sc_num) != sc_map[0]:
        raise RuntimeError(f"sysent[{sc_num}] is not free enosys ({sc_map.get(sc_num):#x} != {sc_map[0]:#x})")
    _retarget_sysent(fk, tbl_va, sc_num, fn_va, 4, 32, "hotreload")

    return {
        "enabled": True,
        "syscall_num": sc_num,
        "cave_va": code_va,
        "cave_size": len(hr_code),
        "unslid_fn_va": fn_va,
        "scratch_va": scratch_va,
        "scratch_size": scratch_size,
        "ktrr_boot_skip_va": boot_site,
        "ktrr_cpu_skip_va": cbnz_va,
        "amcc_rorgn_skip_va": amcc_cbz_va,
        "softreboot": sr_meta,
    }


def _write_cave_manifest(
    fk: FilesetKernel,
    tbl_va: int,
    n_sysent: int,
    cave_records: list[dict],
    hotreload_meta: dict,
    out_path: Path,
) -> None:
    """Write cave_manifest.json next to kernelcache.raw for tools/hotreload_cave.py."""
    import json

    # Deduplicate multi-pass compiles (keep last compile for each (name, code_va))
    by_key: dict[tuple[str, int], dict] = {}
    for rec in cave_records:
        by_key[(rec["name"], rec["code_va"])] = rec

    # Map code_va -> allocated budget from fk._allocated_caves and assert zero overlaps
    allocs = sorted(getattr(fk, "_allocated_caves", ()))
    for i in range(1, len(allocs)):
        if allocs[i][0] < allocs[i - 1][1]:
            raise RuntimeError(
                f"Overlapping kernel caves in _allocated_caves: "
                f"{allocs[i-1][0]:#x}..{allocs[i-1][1]:#x} vs {allocs[i][0]:#x}..{allocs[i][1]:#x}"
            )
    caves: dict[str, dict] = {}
    for (name, code_va), rec in by_key.items():
        budget = rec["code_len"]
        for alo, ahi in allocs:
            if alo <= code_va < ahi:
                budget = ahi - code_va
                break
        sym_by_va = {va: sname for sname, va in rec["symbols"].items()}
        lo, hi = code_va, code_va + max(budget, rec["code_len"])

        branch_hooks: list[dict] = []
        sysent_hooks: list[dict] = []
        ptr_hooks: list[dict] = []
        seen_va: set[int] = set()
        for p in fk.patches:
            if p.va in seen_va:
                continue
            if len(p.after) == 4 and (p.va & 3) == 0:
                w = struct.unpack_from("<I", p.after, 0)[0]
                if (w & 0x7C000000) == 0x14000000:  # b / bl
                    imm26 = w & 0x03FFFFFF
                    if imm26 & (1 << 25):
                        imm26 -= 1 << 26
                    dst = p.va + imm26 * 4
                    if lo <= dst < hi and dst in sym_by_va:
                        seen_va.add(p.va)
                        branch_hooks.append(
                            {
                                "va": p.va,
                                "kind": "bl" if (w & 0x80000000) else "b",
                                "sym": sym_by_va[dst],
                                "patch_name": p.name,
                            }
                        )
            elif len(p.after) == 8 and (p.va & 7) == 0:
                q = struct.unpack_from("<Q", p.after, 0)[0]
                if (q >> 63) == 1:
                    dst = fk.base_va + (q & 0x3FFFFFFF)
                    if lo <= dst < hi and dst in sym_by_va:
                        seen_va.add(p.va)
                        is_sysent = tbl_va <= p.va < tbl_va + n_sysent * 24 and (p.va - tbl_va) % 24 == 0
                        entry = {
                            "va": p.va,
                            "kind": "sysent" if is_sysent else "pac_ptr",
                            "sc_num": (p.va - tbl_va) // 24 if is_sysent else -1,
                            "sym": sym_by_va[dst],
                            "key": (q >> 49) & 3,
                            "addr_div": (q >> 48) & 1,
                            "div": (q >> 32) & 0xFFFF,
                            "patch_name": p.name,
                        }
                        ptr_hooks.append(entry)
                        if is_sysent:
                            sysent_hooks.append(entry)

        key_name = name if name not in caves else f"{name}_{code_va:#x}"
        caves[key_name] = {
            **rec,
            "code_budget": budget,
            "branch_hooks": branch_hooks,
            "sysent_hooks": sysent_hooks,
            "ptr_hooks": ptr_hooks,
        }

    manifest = {
        "base_va": fk.base_va,
        "sysent_tbl_va": tbl_va,
        "hotreload": hotreload_meta,
        "caves": caves,
    }
    out_path.write_text(json.dumps(manifest, indent=2) + "\n")


def apply_all_kernel_patches(
    in_kc: str | Path,
    out_kc: str | Path,
    cave_src: str | Path | None = None,
    single_volume: bool = True,
    restore_ramdisk: bool = False,
    gpu_core_count: int | None = None,
    donor_kc: str | Path | None = None,
) -> FilesetKernel:
    """Patch the kernelcache `in_kc` for macOS and write it to `out_kc`.

    `donor_kc` is the kernelcache of the board's own iPadOS release if it is not `in_kc`
    (`kext_donor` in boards.resolve_paths). Drivers that `in_kc` lacks are taken from it.
    """
    import os
    from . import kcc as _kcc

    cave_records: list[dict] = []
    _kcc._CAVE_RECORDER = cave_records
    try:
        return _apply_all_kernel_patches_inner(
            in_kc, out_kc, cave_src, single_volume, restore_ramdisk, cave_records, gpu_core_count, donor_kc
        )
    finally:
        _kcc._CAVE_RECORDER = None


def _apply_all_kernel_patches_inner(
    in_kc: str | Path,
    out_kc: str | Path,
    cave_src: str | Path | None,
    single_volume: bool,
    restore_ramdisk: bool,
    cave_records: list[dict],
    gpu_core_count: int | None = None,
    donor_kc: str | Path | None = None,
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
    patch_amfi_macos_task_policy(fk)
    patch_bsd_allow_dyld_sim(fk)
    patch_image4_macos_cryptex_class(fk)
    patch_ppl_allow_map_jit(fk)
    patch_ppl_second_program_file(fk)
    patch_vm_map_macos_jit(fk)
    patch_ipc_control_port_options_macos(fk)
    patch_ppl_pmap_cs_allow_untrusted(fk)
    patch_ppl_fork_split_program(fk)
    patch_amfi_launch_constraints(fk)
    patch_amfi_vnode_check_signature(fk)
    patch_amfi_allow_adhoc(fk)
    patch_amfi_library_validation(fk)
    patch_amfi_ce_linear_scan(fk)
    patch_pmap_cs_allow_xml_only_entitlements(fk)
    patch_apfs_ssv_livefs(fk)
    patch_apfs_unencrypted_data(fk)
    allow_root_rw = single_volume or (os.environ.get("MACOSONIPAD_ALLOW_ROOT_RW", "1") == "1")
    if allow_root_rw:
        patch_apfs_mount_upgrade_rw(fk)
    patch_bsd_rootvp_unsealed(fk)
    patch_bsd_allow_root_rw_remount(fk, allow_root_rw=allow_root_rw)
    patch_bsd_allow_chroot(fk, sc_map)
    patch_cs_preserve_cms_blob(fk)
    patch_bsd_arm64e_preview_abi(fk)
    patch_bsd_iopolicy_darwin_bg(fk, sc_map)
    patch_bsd_work_interval_allow(fk, sc_map)
    patch_timer_tiers(fk)
    patch_task_role_allow(fk)
    patch_gethostuuid_open(fk)
    patch_disable_child_panic_on_crash(fk)
    if not restore_ramdisk:
        # The RestoreRamDisk runs iPadOS userland, whose IOSurface.framework looks up the
        # original "IOCoreSurfaceRoot" name and retries with sleep(1) for ~4 minutes.
        patch_iokit_iosurface_root_name(fk)
    patch_iosurface_global_lookup(fk)
    patch_iogpu_protected_content(fk)
    patch_iogpu_background_priority(fk)
    patch_iokit_disable_dext_crash_panic(fk)
    patch_dext_virtual_devices(fk)
    patch_multitouch_hid_plugin(fk)
    if os.environ.get("MACOSONIPAD_ENABLE_STYLUS", "1") == "1":
        patch_stylus_hid_plugin(fk)
    patch_trackpad_personality(fk)
    patch_magic_keyboard_builtin(fk)
    patch_mouse_personality(fk)
    patch_display_iomfbuuid(fk)
    patch_iomfb_fatal_irq_log_only(fk)
    patch_avd_remove_ios_entitlement(fk)
    patch_ave2_skip_version_check(fk)
    patch_ave2_disable_444(fk)
    patch_ane_and_manifest_macos_paths(fk)
    patch_ios_entitlement_gates_macos(fk)
    if not restore_ramdisk:
        patch_usb_interface_userclient_macos(fk)
    patch_camera_isp_load_fw(fk)
    patch_agx_opengl_bundle(fk, gpu_core_count=gpu_core_count)
    patch_sep_xart_no_timeout(fk)
    patch_m68_buttons_consumer(fk)
    for patch in (
        patch_wakeup_calendar_underflow,
        patch_main_stack_size,
        patch_persona_adoption,
        patch_endless_socket_waits,
    ):
        # None of them is needed to boot, so a kernel with different code is left as it is
        try:
            patch(fk)
        except LookupError as e:
            print(f"  WARNING: {patch.__name__} skipped: {e}")
    patch_audio_hide_aux_devices(fk)
    if os.environ.get("MACOSONIPAD_MACAUDIO", "1") != "1":
        patch_audio_speaker_name(fk)
    patch_battery_bpcc(fk)
    if not restore_ramdisk:
        patch_bsd_shared_region_preboot_path(fk)
    patch_bsd_disable_pac_shared_region_id(fk)
    patch_bsd_disable_jit_fatal_exceptions(fk)
    if os.environ.get("MACOSONIPAD_ALLOW_PTRACE_ATTACH", "0") == "1":
        patch_bsd_ptrace_allow_attach(fk, sc_map)
    patch_acm_no_sep_stall(fk)
    patch_sep_quiesce_unbooted(fk)
    if os.environ.get("MACOSONIPAD_NO_HDCP_WAIT", "1") == "1":
        patch_hdcp_and_hpm_no_deadlock(fk)
    patch_lifs_no_vfs_setowner(fk)
    patch_lifs_xattr_flag(fk)
    patch_fsevent_unmount_no_wait(fk)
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
                "AppleBluetoothHIDKeyboard",
                "AppleBluetoothMultitouch",
                "AppleHIDMouse",
                "AppleBluetoothHIDMouse",
                "AppleUSBHIDMouse",
                "AppleUSBOpticalMouse",
                "AppleUSBDisplays",
                "AppleUSBRealtek8153Patcher",
                "AppleUSBEEM",
                "AppleUSBWCM",
                "AppleUSBUserHCI",
                "UVCService",
                "AppleCallbackPowerSource",
                "IOHIDPowerSource",
                "AppleSyntheticGameController",
                "AppleBluetoothRemote",
                "AppleEmbeddedAudioButtonsHIDService",
                "AppleFSCompressionTypeDataless",
                "AppleDiskImagesCryptoEncoding",
                "AppleDiskImagesHTTPBackingStore",
                "AppleDiskImagesSparseDiskImage",
                "SCSITaskUserClient",
                "PPPoE",
                "Sandbox",
                "Quarantine",
                "BootPolicy",
                "exfat",
                "msdosfs",
                "cd9660",
                "udf",
                "webdav_fs",
                "ALF",
                "smbfs",
                "HFS",
            ]
            if kextport_env == "1"
            else [n.strip() for n in kextport_env.split(",") if n.strip()]
        )
        if cellular_enabled() and kextport_env == "1":
            # Both modem kexts stay in place, so the default pack is 316 KiB short of executable
            # space. The SMB client is the single kext that covers the gap.
            kp_names.remove("smbfs")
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
    va47_enabled = False
    if os.environ.get("MACOSONIPAD_VA47", "1") == "1":
        va47_enabled = patch_vm_47bit_va(fk)
    patch_vm_global_extended_va(fk, va47=va47_enabled)
    patch_bsd_use_kernelmanagerd(fk)
    patch_bsd_desktop_limits(fk)
    patch_exec_argument_size(fk)
    if not restore_ramdisk:
        patch_vm_enable_swap(fk, use_vm_vol=not single_volume)
        patch_memorystatus_desktop_swap(fk)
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
    patch_amfi_xml_entitlements_cave(fk, Path(cave_src).parent)
    if not restore_ramdisk:
        patch_bsd_kern_bootuuid(fk)
    patch_nvram_block_mac_vars(fk)
    if not restore_ramdisk:
        patch_nullfs_and_nvram_boot_args(fk, Path(cave_src).parent)
    if not single_volume:
        patch_vfs_firmlinks(fk, Path(cave_src).parent)
    if va47_enabled and os.environ.get("MACOSONIPAD_ROSETTA", "1") == "1":
        patch_rosetta(fk, Path(cave_src).parent)
    patch_ipc_policy_for_task_simulated(fk)
    if not restore_ramdisk:
        try:
            patch_plugin_hosts(fk, Path(cave_src).parent)
        except LookupError as e:
            print(f"  WARNING: patch_plugin_hosts skipped: {e}")
    patch_cs_validation_category_fallback(fk)
    if not restore_ramdisk:
        patch_sysv_shm(fk, tbl_va, sc_map, Path(cave_src).parent)
        patch_named_semaphores_any_team(fk, sc_map)
    if os.environ.get("MACOSONIPAD_S2IDLE", "1") == "1":
        patch_s2idle_sleep(fk, Path(cave_src).parent)
    if os.environ.get("MACOSONIPAD_DEBUG_EXC") == "1":
        patch_debug_exception_triage(fk)
    hotreload_meta: dict = {"enabled": False}
    if not restore_ramdisk and os.environ.get("MACOSONIPAD_DEBUG_HOTRELOAD", "0") == "1":
        dt_cand = Path(out_kc).parent / "devicetree.raw"
        hotreload_meta = patch_debug_hotreload(
            fk, tbl_va, sc_map, Path(cave_src).parent, dt_path=dt_cand if dt_cand.is_file() else None
        )
        sr_str = ""
        if hotreload_meta.get("softreboot", {}).get("enabled"):
            sr = hotreload_meta["softreboot"]
            sr_str = f", SOFTREBOOT @ {sr['cave_va']:#x} (pmgr_ps={sr['pmgr_ps_count']})"
        print(
            f"  DEBUG_HOTRELOAD enabled: syscall #{hotreload_meta['syscall_num']} "
            f"@ {hotreload_meta['unslid_fn_va']:#x}, scratch={hotreload_meta['scratch_va']:#x}"
            f"+{hotreload_meta['scratch_size']:#x} (KTRR + AMCC lockdown bypassed{sr_str})"
        )

    if kp_names:
        from .kextport import port_kexts, verify_kextport
        from .config import resolve_symmap_path

        sym_p = resolve_symmap_path(fk.source_path)
        if os.environ.get("MACOSONIPAD_SPEAKER_AMPS", "1") != "1":
            donor_kc = None
        donor_bid = cave_donor_bid()
        keep_bids = frozenset(CELLULAR_KEXT_BIDS) if cellular_enabled() else frozenset()
        kp_res = port_kexts(
            fk, kp_names, symmap_path=sym_p, verbose=True, donor_kc=donor_kc, preserve_bids=keep_bids
        )
        if keep_bids and donor_bid not in kp_res["removed"]:
            # The caves above were written over this kext's code, so it must not stay registered.
            raise RuntimeError(f"Cellular build left the cave donor {donor_bid} in the fileset")
        kp_ver = verify_kextport(fk, kp_res["ported"])
        print(
            f"  kextport: {kp_res['ported']} "
            f"(text_used={kp_res['text_used']:#x}, exec_used={kp_res['exec_used']:#x}, "
            f"data_grow={kp_res['data_grow']:#x}, fixups={kp_ver['fixups_verified']})"
        )

    sr_info = hotreload_meta.get("softreboot", {})
    if sr_info.get("enabled") and sr_info.get("kc_size_slot_va"):
        fk.patch_bytes(
            "debug.softreboot_kc_size",
            int(sr_info["kc_size_slot_va"]),
            struct.pack("<Q", len(fk.buf)),
            note=f"DEBUG_SOFTREBOOT: final post-kextport kernelcache size = {len(fk.buf):#x}",
        )

    patch_amfi_platform_entitlements_validated(fk)

    if not fk.verify_corecrypto_fips():
        raise AssertionError("Patched kernelcache corrupted corecrypto FIPS HMAC!")

    fk.write(out_kc)
    if not restore_ramdisk:
        _write_cave_manifest(
            fk, tbl_va, len(sc_list), cave_records, hotreload_meta, Path(out_kc).parent / "cave_manifest.json"
        )
    return fk
