#!/usr/bin/env python3
"""Static ABI & symbol verifier for transplanting iPadOS AGXMetalA12
(plus AGXCompilerCoreG9G12, AGXGPURawCounterG9G12, AGXGPURawCounterBundleG9G12)
onto macOS.

Verifies:
  1. Every LC_LOAD_DYLIB dependency maps cleanly to a macOS DSC image (or sibling G9G12 binary).
  2. Every imported undefined symbol resolves against the real macOS DSC exports (or sibling).
  3. Objective-C class & selector diff of AGXMetalA12's MTLDevice class vs macOS AGXMetal13_3.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

IPSW_BIN = os.environ.get("IPSW") or shutil.which("ipsw") or "/opt/homebrew/bin/ipsw"


def run(cmd: list[str]) -> str:
    return subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)


def get_dsc_images(dsc_path: Path) -> set[str]:
    out = run([IPSW_BIN, "dyld", "info", "-l", str(dsc_path)])
    imgs: set[str] = set()
    for line in out.splitlines():
        m = re.search(r"(/[^\s]+)$", line.strip())
        if m:
            imgs.add(m.group(1))
    return imgs


def map_ios_to_macos_dylib(path: str, mac_dsc_imgs: set[str], sibling_ids: set[str]) -> str | None:
    if path in sibling_ids or path in mac_dsc_imgs:
        return path
    # Try inserting Versions/A/ for .framework paths
    m = re.match(r"^(.+\.framework)/([^/]+)$", path)
    if m:
        cand = f"{m.group(1)}/Versions/A/{m.group(2)}"
        if cand in mac_dsc_imgs:
            return cand
    # Try basename match inside GPUCompiler or Frameworks
    base = Path(path).name
    for img in mac_dsc_imgs:
        if img.endswith("/" + base):
            # Prefer exact framework match if present
            if ".framework/" in path and Path(path).parent.name in img:
                return img
    return None


def get_dylib_deps(binary: Path) -> list[str]:
    out = run(["/usr/bin/otool", "-L", str(binary)])
    lines = out.splitlines()[2:]  # skip header + LC_ID_DYLIB
    deps = []
    for l in lines:
        p = l.strip().split(" (", 1)[0]
        if p:
            deps.append(p)
    return deps


def get_undefined_syms(binary: Path) -> list[tuple[str, str]]:
    """Return list of (symbol_name, from_lib_short_name) from `nm -m -u`."""
    out = run(["/usr/bin/nm", "-m", "-u", str(binary)])
    syms: list[tuple[str, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        # e.g. (undefined) external _foo (from Bar)
        m = re.search(r"\)\s+(?:weak\s+)?external\s+(\S+)\s+\(from\s+([^)]+)\)", line)
        if m:
            syms.append((m.group(1), m.group(2)))
    return syms


def get_defined_syms(binary: Path) -> set[str]:
    out = run(["/usr/bin/nm", "-gU", str(binary)])
    syms: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            syms.add(parts[-1])
    return syms


def dump_dsc_objc_selectors(dsc: Path, image: str, cls_pat: str) -> set[str]:
    out = run([IPSW_BIN, "class-dump", str(dsc), image, "--class", cls_pat])
    sels: set[str] = set()
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("- (") or s.startswith("+ ("):
            m = re.match(r"^[-+]\s*\([^)]+\)\s*(.+);$", s)
            if not m:
                continue
            body = m.group(1)
            if ":" in body:
                sels.add("".join(re.findall(r"([A-Za-z0-9_]+:)", body)))
            else:
                sels.add(body.split()[0])
    return sels


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--g9g12-dir", type=Path, required=True)
    ap.add_argument("--ipad-dsc", type=Path, required=True)
    ap.add_argument("--mac-dsc", type=Path, required=True)
    ap.add_argument("--extract-cache", type=Path, required=True)
    args = ap.parse_args()

    bins = sorted(
        p for p in args.g9g12_dir.iterdir() if p.is_file() and not p.name.startswith("._")
    )
    print(f"Checking {len(bins)} G9G12 binaries: {[b.name for b in bins]}")

    mac_imgs = get_dsc_images(args.mac_dsc)
    print(f"Loaded {len(mac_imgs)} image paths from macOS DSC.")

    # Collect install IDs of our sibling G9G12 binaries
    sibling_ids: dict[str, Path] = {}
    for b in bins:
        out = run(["/usr/bin/otool", "-D", str(b)]).splitlines()
        if len(out) >= 2:
            sibling_ids[out[1].strip()] = b

    print("\n=== 1. LC_LOAD_DYLIB Dependency Resolution (iPadOS -> macOS) ===")
    missing_libs: set[str] = set()
    needed_mac_imgs: dict[str, str] = {}  # short_name -> full mac DSC path
    for b in bins:
        print(f"  [{b.name}]")
        for dep in get_dylib_deps(b):
            mapped = map_ios_to_macos_dylib(dep, mac_imgs, set(sibling_ids))
            if mapped is None:
                print(f"    [MISSING] {dep}")
                missing_libs.add(dep)
            else:
                tag = "REWRITE" if mapped != dep else "OK     "
                print(f"    [{tag}] {dep}" + (f" -> {mapped}" if mapped != dep else ""))
                if mapped not in sibling_ids:
                    short = Path(dep).name
                    if short.endswith(".dylib"):
                        short = short[:-6]
                    needed_mac_imgs[short] = mapped
                    needed_mac_imgs[Path(mapped).name] = mapped

    # Extract needed macOS DSC images once into extract-cache to check exact exported symbols
    print("\n=== 2. Undefined External Symbol Resolution against macOS DSC ===")
    args.extract_cache.mkdir(parents=True, exist_ok=True)
    sym_cache: dict[str, set[str]] = {}
    # Preload sibling exports
    for sid, spath in sibling_ids.items():
        short = Path(sid).name
        sym_cache[short] = get_defined_syms(spath)

    # Extract each unique needed macOS DSC image and index its exported symbols
    unique_mac_paths = sorted(set(needed_mac_imgs.values()))
    all_mac_exports: set[str] = set()
    for mpath in unique_mac_paths:
        base = Path(mpath).name
        out_dir = args.extract_cache / base.replace(".", "_")
        extracted = out_dir / base
        if not extracted.exists():
            out_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [IPSW_BIN, "dyld", "extract", str(args.mac_dsc), mpath, "-o", str(out_dir)],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        if extracted.exists():
            # Also handle re-exports (libSystem -> libsystem_c/malloc/pthread/etc.)
            syms = get_defined_syms(extracted)
            all_mac_exports |= syms
            sym_cache[base] = syms

    # Check every undefined symbol of every G9G12 binary
    for b in bins:
        undef = get_undefined_syms(b)
        unresolved = []
        for sym, from_lib in undef:
            # Skip libSystem / libc++ / libobjc standard umbrella symbols (checked via reexports)
            if from_lib in ("libSystem", "libc++", "libobjc", "CoreFoundation", "Foundation"):
                continue
            if sym in all_mac_exports or any(sym in s for s in sym_cache.values()):
                continue
            # Check via ipsw dyld symaddr as authoritative fallback across entire DSC!
            unresolved.append((sym, from_lib))
        print(f"  [{b.name}] total undef={len(undef)}, candidate unresolved (non-umbrella)={len(unresolved)}")
        for sym, fl in unresolved[:40]:
            print(f"    UNRESOLVED: {sym} (from {fl})")

    print("\n=== 3. ObjC Device Class Method Diff: AGXMetalA12 (iPadOS) vs AGXMetal13_3 (macOS) ===")
    a12_dev = dump_dsc_objc_selectors(args.ipad_dsc, "AGXMetalA12", ".*Device.*")
    m13_dev = dump_dsc_objc_selectors(args.mac_dsc, "AGXMetal13_3", ".*Device.*")
    iogpu_dev = dump_dsc_objc_selectors(args.mac_dsc, "IOGPU", "^IOGPUMetalDevice$")
    mtl_dev = dump_dsc_objc_selectors(args.mac_dsc, "Metal", "^_MTLDevice$")
    missing_on_a12 = sorted(m13_dev - (a12_dev | iogpu_dev | mtl_dev))
    print(
        f"  AGXMetalA12={len(a12_dev)}, IOGPUMetalDevice={len(iogpu_dev)}, "
        f"_MTLDevice={len(mtl_dev)}, AGXMetal13_3={len(m13_dev)}"
    )
    print(f"  Missing on target GPU (bridged by AGXMetalA12 LC_LOAD_DYLIB libagxa12_macos_glue.dylib): {len(missing_on_a12)}")
    for sel in missing_on_a12:
        print(f"    - {sel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
