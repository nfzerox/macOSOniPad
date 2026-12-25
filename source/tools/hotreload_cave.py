#!/usr/bin/env python3
"""Hot-reload kernel caves and patch kernel instructions live over SSH (zero DFU reboots).

Requires a kernel built with MACOSONIPAD_DEBUG_HOTRELOAD=1 and `kpatch_cli` on the iPad.

Examples:
  # Check live hot-reload status, KASLR slide, KTRR_LOCK_EL1, and available caves
  source/.venv/bin/python source/tools/hotreload_cave.py --info

  # Recompile and live-reload rosetta_cave.c in ~2 seconds
  source/.venv/bin/python source/tools/hotreload_cave.py rosetta_cave

  # Zero-race A/B reload into the 32 KiB scratch exec slot (safe for always-active caves)
  source/.venv/bin/python source/tools/hotreload_cave.py macos_compat_cave --ab

  # Read 32 bytes from an unslid kernel VA (auto-slides using live kernel_slide)
  source/.venv/bin/python source/tools/hotreload_cave.py --read 0xfffffff00a3c1ce4 32

  # Atomically patch a single 32-bit instruction at an unslid kernel VA
  source/.venv/bin/python source/tools/hotreload_cave.py --patch-insn 0xfffffff00a26177c 0xd503201f
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOURCE_DIR))

from patcher.kcc import compile_cave


def _default_manifest() -> Path:
    boot_dir = SOURCE_DIR / "out" / "boot"
    cands = sorted(boot_dir.glob("*/cave_manifest.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not cands:
        raise FileNotFoundError(f"No cave_manifest.json found under {boot_dir}; run scripts/build-bootset.sh first")
    return cands[0]


def _encode_branch(pc: int, target: int, link: bool = False) -> int:
    delta = target - pc
    if delta % 4 != 0 or not (-(1 << 27) <= delta < (1 << 27)):
        raise ValueError(f"Branch out of range: {pc:#x} -> {target:#x} (delta={delta:#x})")
    op = 0x94000000 if link else 0x14000000
    return op | ((delta >> 2) & 0x03FFFFFF)


def _ssh(host: str, cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["ssh", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", host, cmd],
        capture_output=True,
        text=True,
        check=check,
    )


def _ensure_kpatch_cli(host: str) -> str:
    remote = "/usr/local/bin/kpatch_cli"
    local_bin = SOURCE_DIR / "out" / "shims" / "kpatch_cli"
    if local_bin.is_file():
        import hashlib
        local_sha = hashlib.sha256(local_bin.read_bytes()).hexdigest()
        res = _ssh(host, f"test -x {remote} && shasum -a 256 {remote} | awk '{{print $1}}'", check=False)
        if res.returncode == 0 and res.stdout.strip() == local_sha:
            return remote
        subprocess.run(["scp", "-q", str(local_bin), f"{host}:{remote}.tmp"], check=True)
        _ssh(host, f"chmod 755 {remote}.tmp && mv -f {remote}.tmp {remote}")
        return remote
    res = _ssh(host, f"test -x {remote}", check=False)
    if res.returncode == 0:
        return remote
    raise FileNotFoundError(f"{local_bin} missing; run `make -C source/shims`")


def _get_info(host: str, remote_cli: str) -> dict:
    res = _ssh(host, f"{remote_cli} info")
    info = json.loads(res.stdout.strip())
    return {
        "magic": int(info["magic"], 16),
        "live_fn_va": int(info["live_fn_va"], 16),
        "unslid_fn_va": int(info["unslid_fn_va"], 16),
        "kernel_slide": int(info["kernel_slide"], 16),
        "scratch_va": int(info["scratch_va"], 16),
        "scratch_size": int(info["scratch_size"]),
        "ktrr_lock_el1": int(info["ktrr_lock_el1"]),
        "aprr_el1": int(info["aprr_el1"], 16),
    }


def _resolve_va(va: int, slide: int, is_live: bool) -> int:
    if is_live:
        return va
    # Unslid MH_FILESET VAs live in 0xfffffff00...
    return va + slide


def cmd_info(host: str, manifest: dict) -> None:
    cli = _ensure_kpatch_cli(host)
    info = _get_info(host, cli)
    print(f"Host:          {host}")
    print(f"Magic:         {info['magic']:#018x} ({'OK' if info['magic'] == 0x484F54524C443031 else 'MISMATCH'})")
    print(f"KASLR slide:   {info['kernel_slide']:#018x}")
    print(f"KTRR_LOCK_EL1: {info['ktrr_lock_el1']} ({'UNLOCKED - ready!' if info['ktrr_lock_el1'] == 0 else 'LOCKED!'})")
    print(f"APRR_EL1:      {info['aprr_el1']:#018x}")
    print(f"Scratch exec:  {info['scratch_va']:#018x} ({info['scratch_size'] // 1024} KiB)")
    print("\nReloadable caves:")
    for name, c in sorted(manifest["caves"].items()):
        bh = len(c.get("branch_hooks", ()))
        ph = len(c.get("ptr_hooks") or c.get("sysent_hooks", ()))
        print(
            f"  {name:22s} code={c['code_va']:#x} ({c['code_len']:#x}/{c['code_budget']:#x} B) "
            f"bss={c['bss_size']:#x} B  hooks={bh} branch, {ph} pac_ptr"
        )


def _detect_active_slot(host: str, cli: str, slide: int, b_hooks: list[dict], scratch_va: int, scratch_sz: int) -> str:
    """Return 'scratch' if live branch hook already points into scratch slot, else 'orig'."""
    if not b_hooks:
        return "orig"
    hook_unslid = int(b_hooks[0]["va"])
    res = _ssh(host, f"{cli} read {hook_unslid + slide:#x} 4")
    # Output format: "0xfffffff0...: xx xx xx xx"
    hex_part = res.stdout.strip().split(":", 1)[1].strip().split()[:4]
    raw = bytes(int(b, 16) for b in hex_part)
    w = int.from_bytes(raw, "little")
    if (w & 0x7C000000) == 0x14000000:
        imm26 = w & 0x03FFFFFF
        if imm26 & (1 << 25):
            imm26 -= 1 << 26
        dst_unslid = hook_unslid + imm26 * 4
        if scratch_va <= dst_unslid < scratch_va + scratch_sz:
            half = scratch_sz // 2
            if scratch_sz >= 0x8000 and dst_unslid >= scratch_va + half:
                return "scratch_hi"
            return "scratch_lo"
    return "orig"


def cmd_reload_cave(host: str, manifest: dict, cave_name: str, use_ab: bool = False, dry_run: bool = False) -> None:
    t0 = time.monotonic()
    caves = manifest["caves"]
    if cave_name not in caves:
        raise KeyError(f"Unknown cave '{cave_name}'. Available: {', '.join(sorted(caves))}")
    c = caves[cave_name]
    hr_meta = manifest.get("hotreload", {})
    if not hr_meta.get("enabled"):
        raise RuntimeError("Manifest was built without MACOSONIPAD_DEBUG_HOTRELOAD=1")

    src = Path(c["src"])
    if not src.is_file():
        # Fallback relative to repo
        alt = SOURCE_DIR / "kernel_caves" / src.name
        if alt.is_file():
            src = alt
        else:
            raise FileNotFoundError(f"Cave source not found: {src}")

    orig_code_va = int(c["code_va"])
    orig_budget = int(c["code_budget"])
    data_va = int(c["data_va"])
    orig_bss = int(c["bss_size"])
    externals = {k: int(v) for k, v in c["externals"].items()}
    defines = c.get("defines") or None
    extra_cflags = c.get("extra_cflags") or None
    scratch_va = int(hr_meta["scratch_va"])
    scratch_sz = int(hr_meta["scratch_size"])
    b_hooks = c.get("branch_hooks", [])
    p_hooks = c.get("ptr_hooks") or c.get("sysent_hooks", [])

    cli = None
    info = None
    slide = 0
    if not dry_run:
        cli = _ensure_kpatch_cli(host)
        info = _get_info(host, cli)
        if info["ktrr_lock_el1"] != 0:
            raise RuntimeError(f"Refusing to patch: KTRR_LOCK_EL1={info['ktrr_lock_el1']} (expected 0)")
        slide = info["kernel_slide"]

    # Zero-race A/B ping-pong: when --ab is requested and scratch_sz >= 32 KiB,
    # ping-pong strictly between scratch_lo and scratch_hi so `orig` stays intact
    # forever (preserving any boot-registered sysctl/cdevsw pointers & .rodata strings
    # that point into `orig`).
    active = "orig"
    half = scratch_sz // 2
    if use_ab and not dry_run and cli is not None:
        active = _detect_active_slot(host, cli, slide, b_hooks, scratch_va, scratch_sz)
        if scratch_sz >= 0x8000:
            if active == "scratch_lo":
                target_code_va = scratch_va + half
                target_budget = half
                slot_label = "A/B -> scratch_hi"
            else:
                target_code_va = scratch_va
                target_budget = half
                slot_label = "A/B -> scratch_lo"
        elif active in ("scratch_lo", "scratch_hi"):
            target_code_va = orig_code_va
            target_budget = orig_budget
            slot_label = "A/B -> orig"
        else:
            target_code_va = scratch_va
            target_budget = scratch_sz
            slot_label = "A/B -> scratch_lo"
    else:
        target_code_va = scratch_va if use_ab else orig_code_va
        target_budget = (half if scratch_sz >= 0x8000 else scratch_sz) if use_ab else orig_budget
        slot_label = "A/B scratch_lo" if use_ab else "in-place"

    if cave_name == "hotreload_cave":
        defines = dict(defines or {})
        defines["HOTRELOAD_UNSLID_VA"] = f"{target_code_va:#x}ULL"

    new_code, new_syms, new_bss = compile_cave(
        src,
        code_va=target_code_va,
        data_va=data_va,
        externals=externals,
        defines=defines,
        extra_cflags=extra_cflags,
    )
    if new_bss > orig_bss and orig_bss > 0:
        raise RuntimeError(
            f"New .bss ({new_bss:#x}) exceeds original .bss ({orig_bss:#x}); "
            "avoid adding new global variables during hot-reload (or rebuild bootset)."
        )
    if orig_bss > 0 and data_va != 0:
        orig_syms = c.get("symbols", {})
        for sname, ova in orig_syms.items():
            if data_va <= int(ova) < data_va + orig_bss:
                nva = new_syms.get(sname)
                if nva is not None and int(nva) != int(ova):
                    raise RuntimeError(
                        f".bss global '{sname}' shifted from {int(ova):#x} to {int(nva):#x}; "
                        "keep global declarations/order unchanged during live hot-reload."
                    )
    if len(new_code) > target_budget:
        spill_va = None
        spill_budget = 0
        spill_label = ""
        if scratch_sz >= 0x8000 and len(new_code) <= half:
            if active == "scratch_lo":
                spill_va, spill_budget, spill_label = scratch_va + half, half, "A/B -> scratch_hi (spill)"
            elif active == "scratch_hi":
                spill_va, spill_budget, spill_label = scratch_va, half, "A/B -> scratch_lo (spill)"
            elif target_code_va != scratch_va:
                spill_va, spill_budget, spill_label = scratch_va, half, "A/B -> scratch_lo (spill)"
        elif active == "orig" and target_code_va != scratch_va and len(new_code) <= scratch_sz:
            spill_va, spill_budget, spill_label = scratch_va, scratch_sz, "A/B -> scratch (spill)"
        if spill_va is not None:
            print(
                f"[!] {cave_name} grew to {len(new_code):#x} B (> {target_budget:#x} B budget); "
                f"relinking into inactive scratch slot @ {spill_va:#x}..."
            )
            target_code_va = spill_va
            target_budget = spill_budget
            slot_label = spill_label
            if cave_name == "hotreload_cave":
                defines = dict(defines or {})
                defines["HOTRELOAD_UNSLID_VA"] = f"{target_code_va:#x}ULL"
            new_code, new_syms, new_bss = compile_cave(
                src,
                code_va=target_code_va,
                data_va=data_va,
                externals=externals,
                defines=defines,
                extra_cflags=extra_cflags,
            )
        else:
            raise RuntimeError(
                f"{cave_name} code ({len(new_code):#x} B) exceeds safe inactive slot budget ({target_budget:#x} B; active={active})"
            )

    # Verify all hooked symbols still exist
    for h in b_hooks + p_hooks:
        if h["sym"] not in new_syms:
            raise LookupError(f"Hooked symbol '{h['sym']}' missing from recompiled {src.name}")

    print(
        f"Compiled {src.name}: {c['code_len']} B -> {len(new_code)} B @ unslid {target_code_va:#x} "
        f"({slot_label}, budget {target_budget:#x} B, bss {new_bss:#x} B)"
    )

    if dry_run:
        print("(dry-run: skipping SSH upload)")
        return

    assert cli is not None and info is not None
    live_code_va = target_code_va + slide

    # Upload compiled bytes and write to inactive live_code_va
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
        tf.write(new_code)
        tmp_local = Path(tf.name)
    tmp_remote = f"/tmp/hotreload_{cave_name}.bin"
    try:
        subprocess.run(["scp", "-q", str(tmp_local), f"{host}:{tmp_remote}"], check=True)
        res = _ssh(host, f"{cli} write {live_code_va:#x} {tmp_remote} && rm -f {tmp_remote}")
        print(f"  {res.stdout.strip()}")
    finally:
        tmp_local.unlink(missing_ok=True)

    # Atomically update all branch hooks (b/bl) in chunks of <= 32 (MAX_MULTI)
    if b_hooks:
        pairs = []
        for h in b_hooks:
            hook_unslid = int(h["va"])
            new_dst_unslid = int(new_syms[h["sym"]])
            insn = _encode_branch(hook_unslid, new_dst_unslid, link=(h["kind"] == "bl"))
            pairs.append(f"{hook_unslid + slide:#x}:{insn:#010x}")
        for off in range(0, len(pairs), 32):
            chunk = pairs[off:off + 32]
            res = _ssh(host, f"{cli} multi " + " ".join(chunk))
            print(f"  branches ({off + 1}..{off + len(chunk)}/{len(pairs)}): {res.stdout.strip()}")

    # Update all PAC-signed pointer hooks (sysent, mach_trap_table, sysctl, vtables, etc.)
    for h in p_hooks:
        slot_live = int(h["va"]) + slide
        tgt_live = int(new_syms[h["sym"]]) + slide
        key = int(h["key"])
        addr_div = int(h["addr_div"])
        div = int(h["div"])
        # XNU sysctl_register_oid() re-signs static oid_handler pointers (boot div 0x0e2e)
        # in-place at boot with a runtime blended context derived from oid_arg1 ([oid+0x18]):
        #   w10 = ((oid_arg1 >> 4) & 0xFFFFFFFF) * 0x5052ACDB
        #   div = (w10 ^ bswap32(w10)) & 0xFFFF, addr_div = 1, key = IA (0).
        if div == 0x0E2E and addr_div == 0 and key == 0:
            arg1_res = _ssh(host, f"{cli} read {slot_live - 0x18:#x} 8")
            arg1_bytes = bytes(int(b, 16) for b in arg1_res.stdout.strip().split(":", 1)[1].strip().split()[:8])
            oid_arg1 = int.from_bytes(arg1_bytes, "little")
            w10 = (((oid_arg1 >> 4) & 0xFFFFFFFF) * 0x5052ACDB) & 0xFFFFFFFF
            w11 = int.from_bytes(w10.to_bytes(4, "big"), "little")
            div = (w10 ^ w11) & 0xFFFF
            addr_div = 1
        label = f"sysent[{h['sc_num']}]" if h.get("kind") == "sysent" or h.get("sc_num", -1) >= 0 else h.get("patch_name", "pac_ptr")
        res = _ssh(
            host,
            f"{cli} pac {slot_live:#x} {tgt_live:#x} {key} {addr_div} {div:#x}",
        )
        print(f"  {label} ({h['sym']}): {res.stdout.strip()}")

    dt = time.monotonic() - t0
    print(f"Hot-reloaded {cave_name} live in {dt:.2f}s (slide={slide:#x})!")


def main() -> None:
    ap = argparse.ArgumentParser(description="Live SSH kernel cave hot-reload & patcher")
    ap.add_argument("cave", nargs="?", help="Cave name from cave_manifest.json (e.g. rosetta_cave)")
    ap.add_argument("--host", default="root@<ipad-ip>", help="SSH target (default: root@<ipad-ip>)")
    ap.add_argument("--manifest", type=Path, default=None, help="Path to cave_manifest.json")
    ap.add_argument("--ab", action="store_true", help="Compile & swap into 32 KiB A/B scratch exec slot")
    ap.add_argument("--dry-run", action="store_true", help="Compile & check hooks locally without uploading")
    ap.add_argument("--info", action="store_true", help="Query live hot-reload info & list caves")
    ap.add_argument("--read", nargs=2, metavar=("VA", "LEN"), help="Read LEN bytes from kernel VA")
    ap.add_argument("--patch-insn", nargs=2, metavar=("VA", "U32"), help="Atomically patch 32-bit insn at VA")
    ap.add_argument("--patch-branch", nargs=2, metavar=("VA", "TARGET_VA"), help="Patch B (or --bl BL) at VA -> TARGET_VA")
    ap.add_argument("--bl", action="store_true", help="With --patch-branch, emit BL instead of B")
    ap.add_argument("--live", action="store_true", help="Treat --read/--patch-* VAs as already-slid live VAs")
    ap.add_argument("--kexec-info", action="store_true", help="Query zero-DFU EL1 soft-reboot carveout state")
    ap.add_argument("--softreboot", type=Path, default=None, help="Stage kernelcache.raw into Region B and EL1 soft-reboot (zero DFU)")
    ap.add_argument("--trustcache", type=Path, default=None, help="With --softreboot, also update in-DRAM StaticTrustCache (trustcache.raw) before kexec")
    ap.add_argument("--softreboot-fallback", action="store_true", help="EL1 soft-reboot back into known-good Region A (zero DFU)")
    args = ap.parse_args()

    manifest_path = args.manifest or _default_manifest()
    manifest = json.loads(manifest_path.read_text())

    if args.info:
        cmd_info(args.host, manifest)
        return

    if args.kexec_info:
        cli = _ensure_kpatch_cli(args.host)
        res = _ssh(args.host, f"{cli} kexec-info")
        print(res.stdout, end="")
        return

    if args.softreboot or args.softreboot_fallback:
        cli = _ensure_kpatch_cli(args.host)
        if args.trustcache:
            import struct as _struct
            tc = args.trustcache.resolve()
            if not tc.is_file():
                raise FileNotFoundError(f"trustcache not found: {tc}")
            tc_bytes = tc.read_bytes()
            if len(tc_bytes) < 24 or _struct.unpack_from("<I", tc_bytes, 0)[0] != 2:
                raise ValueError(f"{tc} is not a raw TrustCache v2 binary")
            info = _get_info(args.host, cli)
            slide = info["kernel_slide"]
            # Resolve _PE_state from manifest softreboot externals
            sr_ext = manifest.get("caves", {}).get("softreboot_cave", {}).get("externals", {})
            pe_state_unslid = int(sr_ext.get("k_PE_state", 0))
            if not pe_state_unslid:
                raise RuntimeError("softreboot_cave k_PE_state missing from cave_manifest.json")
            raw_ba_off = str(manifest.get("caves", {}).get("softreboot_cave", {}).get("defines", {}).get("KEXEC_PE_BOOTARGS_OFF", "0xA0"))
            pe_ba_off = int(raw_ba_off.rstrip("UuLl"), 0)
            def _kread(va: int, n: int) -> bytes:
                out = _ssh(args.host, f"{cli} read {va:#x} {n}").stdout
                bs = bytearray()
                for ln in out.splitlines():
                    if ":" in ln:
                        for tok in ln.split(":", 1)[1].strip().split():
                            if len(tok) == 2:
                                try:
                                    bs.append(int(tok, 16))
                                except ValueError:
                                    break
                return bytes(bs[:n])
            ba_va = _struct.unpack("<Q", _kread(pe_state_unslid + slide + pe_ba_off, 8))[0]
            ba = _kread(ba_va, 0x70)
            virt_base, phys_base = _struct.unpack_from("<QQ", ba, 0x08)
            dt_va, dt_len = _struct.unpack_from("<QI", ba, 0x60)
            dt_chunk = _kread(dt_va, min(dt_len, 0x8000))
            idx = dt_chunk.find(b"TrustCache\x00")
            if idx == -1:
                raise RuntimeError("Could not locate /chosen/memory-map/TrustCache in live DeviceTree")
            tc_pa, tc_slot_sz = _struct.unpack_from("<QQ", dt_chunk, idx + 36)
            if 8 + len(tc_bytes) > tc_slot_sz:
                raise RuntimeError(f"New trustcache ({len(tc_bytes)} B + 8 B hdr) exceeds DRAM slot ({tc_slot_sz} B)")
            tc_va = tc_pa - phys_base + virt_base
            hdr8 = _kread(tc_va, 8)
            if hdr8 != b"\x01\x00\x00\x00\x08\x00\x00\x00":
                raise RuntimeError(f"Unexpected TrustCache module header @ {tc_va:#x}: {hdr8.hex()}")
            print(f"Updating in-DRAM StaticTrustCache @ {tc_va + 8:#x} ({len(tc_bytes)} / {tc_slot_sz - 8} B)...")
            subprocess.run(["scp", "-q", str(tc), f"{args.host}:/tmp/kexec_next_tc.raw"], check=True)
            _ssh(
                args.host,
                f"python3 -c 'import subprocess, pathlib; d=pathlib.Path(\"/tmp/kexec_next_tc.raw\").read_bytes(); "
                f"base={tc_va + 8}; "
                f"[((pathlib.Path(\"/tmp/kexec_tc_c.bin\").write_bytes(d[o:o+32768])), "
                f"subprocess.run([\"{cli}\", \"write\", hex(base+o), \"/tmp/kexec_tc_c.bin\"], check=True)) "
                f"for o in range(0, len(d), 32768)]' && rm -f /tmp/kexec_next_tc.raw /tmp/kexec_tc_c.bin",
            )
            print("  StaticTrustCache updated in DRAM (ready for soft-reboot)!")
        if args.softreboot:
            kc = args.softreboot.resolve()
            if not kc.is_file():
                raise FileNotFoundError(f"kernelcache not found: {kc}")
            print(f"Uploading {kc.name} ({kc.stat().st_size / (1024*1024):.2f} MiB) to {args.host}...")
            subprocess.run(["scp", "-q", str(kc), f"{args.host}:/tmp/kexec_next_kc.raw"], check=True)
            print("Staging into Region B and triggering zero-DFU EL1 soft-reboot...")
            subprocess.run(
                ["ssh", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", args.host,
                 f"{cli} softreboot /tmp/kexec_next_kc.raw"],
                check=False,
            )
        else:
            print("Triggering zero-DFU EL1 soft-reboot into Region A fallback...")
            subprocess.run(
                ["ssh", "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", args.host,
                 f"{cli} softreboot-fallback"],
                check=False,
            )
        return

    if args.read:
        cli = _ensure_kpatch_cli(args.host)
        info = _get_info(args.host, cli)
        va = _resolve_va(int(args.read[0], 0), info["kernel_slide"], args.live)
        length = int(args.read[1], 0)
        res = _ssh(args.host, f"{cli} read {va:#x} {length}")
        print(res.stdout, end="")
        return

    if args.patch_insn:
        cli = _ensure_kpatch_cli(args.host)
        info = _get_info(args.host, cli)
        if info["ktrr_lock_el1"] != 0:
            raise RuntimeError(f"Refusing to patch: KTRR_LOCK_EL1={info['ktrr_lock_el1']}")
        va = _resolve_va(int(args.patch_insn[0], 0), info["kernel_slide"], args.live)
        u32 = int(args.patch_insn[1], 0)
        res = _ssh(args.host, f"{cli} insn {va:#x} {u32:#010x}")
        print(res.stdout.strip())
        return

    if args.patch_branch:
        cli = _ensure_kpatch_cli(args.host)
        info = _get_info(args.host, cli)
        if info["ktrr_lock_el1"] != 0:
            raise RuntimeError(f"Refusing to patch: KTRR_LOCK_EL1={info['ktrr_lock_el1']}")
        src_va = _resolve_va(int(args.patch_branch[0], 0), info["kernel_slide"], args.live)
        dst_va = _resolve_va(int(args.patch_branch[1], 0), info["kernel_slide"], args.live)
        insn = _encode_branch(src_va, dst_va, link=args.bl)
        res = _ssh(args.host, f"{cli} insn {src_va:#x} {insn:#010x}")
        print(f"{res.stdout.strip()} ({'bl' if args.bl else 'b'} {dst_va:#x})")
        return

    if not args.cave:
        ap.error("Specify a cave name (e.g. rosetta_cave), --info, --read, --patch-insn, or --patch-branch")

    cmd_reload_cave(args.host, manifest, args.cave, use_ab=args.ab, dry_run=args.dry_run)


if __name__ == "__main__":
    main()
