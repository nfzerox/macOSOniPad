#!/usr/bin/env python3
"""Rewrite LC_BUILD_VERSION platform from PLATFORM_IOS (2) to PLATFORM_MACOS (1) and ad-hoc resign.

Used when transplanting iPadOS AGXMetalA12 / AGXCompilerCore / GPUCompiler
binaries into macOS so macOS dyld accepts them natively.
"""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_SOURCE_VERSION = 0x2A
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x80000033
MH_BUNDLE = 8
PLATFORM_MACOS = 1


def _read_uleb128(buf: bytes | bytearray, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _parse_export_trie(trie: bytes) -> dict[str, bytes]:
    """Parse an LC_DYLD_EXPORTS_TRIE preserving exact terminal payloads (regular, re-export, stub-and-resolver)."""
    exports: dict[str, bytes] = {}
    if not trie:
        return exports

    def walk(off: int, prefix: str) -> None:
        term_size, pos = _read_uleb128(trie, off)
        if term_size:
            exports[prefix] = trie[pos : pos + term_size]
            pos += term_size
        nchild = trie[pos]
        pos += 1
        for _ in range(nchild):
            nul = trie.index(0, pos)
            edge = trie[pos:nul].decode("utf-8")
            pos = nul + 1
            child_off, pos = _read_uleb128(trie, pos)
            walk(child_off, prefix + edge)

    walk(0, "")
    return exports


def _build_export_trie(exports: dict[str, bytes]) -> bytes:
    # Build compressed radix tree: node = {"term": bytes | None, "children": {edge_bytes: node}}
    root: dict = {"term": None, "children": {}}

    def insert(node: dict, key: bytes, term: bytes) -> None:
        if not key:
            node["term"] = term
            return
        for edge, child in list(node["children"].items()):
            # Find longest common prefix
            k = 0
            lim = min(len(key), len(edge))
            while k < lim and key[k] == edge[k]:
                k += 1
            if k == 0:
                continue
            if k == len(edge):
                insert(child, key[k:], term)
                return
            # Split edge
            mid = {"term": None, "children": {edge[k:]: child}}
            del node["children"][edge]
            node["children"][edge[:k]] = mid
            insert(mid, key[k:], term)
            return
        node["children"][key] = {"term": term, "children": {}}

    for name in sorted(exports):
        insert(root, name.encode("utf-8"), exports[name])

    # Flatten nodes in pre-order
    nodes: list[dict] = []

    def collect(n: dict) -> None:
        n["id"] = len(nodes)
        nodes.append(n)
        for edge in sorted(n["children"]):
            collect(n["children"][edge])

    collect(root)

    # Fixed-point ULEB128 layout
    offsets = [0] * len(nodes)
    for _ in range(16):
        new_offsets: list[int] = []
        blobs: list[bytes] = []
        cur = 0
        for n in nodes:
            new_offsets.append(cur)
            b = bytearray()
            if n["term"] is not None:
                tblob = n["term"]
                b += _encode_uleb128(len(tblob))
                b += tblob
            else:
                b.append(0)
            edges = sorted(n["children"])
            b.append(len(edges))
            for edge in edges:
                cid = n["children"][edge]["id"]
                b += edge + b"\x00" + _encode_uleb128(offsets[cid])
            blobs.append(bytes(b))
            cur += len(b)
        if new_offsets == offsets:
            out = b"".join(blobs)
            pad = (-len(out)) & 7
            return out + (b"\x00" * pad)
        offsets = new_offsets
    raise RuntimeError("Export trie layout failed to converge")


def _promote_export_symbols(buf: bytearray, base: int, sym_names: list[str]) -> int:
    """Promote local symbols from LC_SYMTAB into LC_DYLD_EXPORTS_TRIE (and mark N_EXT).

    Works on thin 64-bit Mach-O files (base == 0), including uncached DSC images whose
    LC_SYMTAB n_value entries still carry the original DSC slide.
    """
    if not sym_names:
        return 0
    if base != 0:
        raise ValueError("export_symbols is only supported on thin 64-bit Mach-Os")

    magic, _ct, _cs, _ft, ncmds, sizeofcmds, _fl, _res = struct.unpack_from("<IIIIIIII", buf, base)
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O at {base:#x}, got {magic:#x}")

    pos = base + 32
    text_vmaddr = 0
    text_vmsize = 0
    linkedit_cmd_pos = None
    linkedit_fileoff = 0
    linkedit_filesize = 0
    exports_cmd_pos = None
    exports_off = 0
    exports_size = 0
    symtab_info = None
    codesig_cmd_pos = None
    codesig_off = 0
    codesig_size = 0

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        if cmd == LC_SEGMENT_64:
            segname = buf[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", buf, pos + 24)
            if segname == "__TEXT":
                text_vmaddr, text_vmsize = vmaddr, vmsize
            elif segname == "__LINKEDIT":
                linkedit_cmd_pos = pos
                linkedit_fileoff, linkedit_filesize = fileoff, filesize
        elif cmd == LC_DYLD_EXPORTS_TRIE:
            exports_cmd_pos = pos
            exports_off, exports_size = struct.unpack_from("<II", buf, pos + 8)
        elif cmd == LC_SYMTAB:
            symtab_info = struct.unpack_from("<IIII", buf, pos + 8)
        elif cmd == LC_CODE_SIGNATURE:
            codesig_cmd_pos = pos
            codesig_off, codesig_size = struct.unpack_from("<II", buf, pos + 8)
        pos += cmdsize

    if linkedit_cmd_pos is None or exports_cmd_pos is None or symtab_info is None:
        raise RuntimeError("Mach-O missing __LINKEDIT, LC_DYLD_EXPORTS_TRIE, or LC_SYMTAB")

    exports = _parse_export_trie(bytes(buf[exports_off : exports_off + exports_size]))
    symoff, nsyms, stroff, strsize = symtab_info
    strtab = bytes(buf[stroff : stroff + strsize])

    sym_vals: dict[str, tuple[int, int]] = {}
    for i in range(nsyms):
        entry_off = symoff + i * 16
        n_strx, n_type, n_sect, _n_desc, n_value = struct.unpack_from("<IBBHQ", buf, entry_off)
        if (n_type & 0x0E) != 0x0E or n_sect == 0 or n_strx >= strsize:
            continue
        end = strtab.find(b"\x00", n_strx)
        if end < 0:
            continue
        sname = strtab[n_strx:end].decode("utf-8", errors="ignore")
        if sname and sname not in sym_vals:
            sym_vals[sname] = (n_value, entry_off)

    # Infer original DSC base address if LC_SYMTAB n_value entries weren't rebased
    sym_base = text_vmaddr
    for ename, tblob in exports.items():
        if ename in sym_vals:
            eflags, tpos = _read_uleb128(tblob, 0)
            if (eflags & 0x18) == 0:
                eoff, _ = _read_uleb128(tblob, tpos)
                sym_base = sym_vals[ename][0] - eoff
                break

    added = 0
    for want in sym_names:
        if want in exports:
            continue
        if want not in sym_vals:
            raise LookupError(f"Symbol {want!r} not found in LC_SYMTAB")
        n_value, entry_off = sym_vals[want]
        img_off = n_value - sym_base
        if not (0 <= img_off < text_vmsize):
            raise ValueError(f"Symbol {want!r} offset {img_off:#x} outside __TEXT ({text_vmsize:#x})")
        exports[want] = _encode_uleb128(0) + _encode_uleb128(img_off)
        # Mark N_EXT (0x01) in LC_SYMTAB
        buf[entry_off + 4] |= 0x01
        added += 1
        print(f"  Exported symbol {want} @ {img_off:#x}")

    if not added:
        return 0

    new_trie = _build_export_trie(exports)

    # Strip trailing old code signature and remove LC_CODE_SIGNATURE so codesign -f
    # allocates a fresh signature cleanly at the new __LINKEDIT end.
    if codesig_cmd_pos is not None and codesig_off + codesig_size == len(buf):
        del buf[codesig_off:]
        new_trie_off = codesig_off
    else:
        pad = (-len(buf)) & 7
        buf += b"\x00" * pad
        new_trie_off = len(buf)

    buf += new_trie
    new_end = len(buf)
    struct.pack_into("<II", buf, exports_cmd_pos + 8, new_trie_off, len(new_trie))
    new_le_fsize = new_end - linkedit_fileoff
    new_le_vmsize = (new_le_fsize + 0x3FFF) & ~0x3FFF
    struct.pack_into("<QQ", buf, linkedit_cmd_pos + 32, new_le_vmsize, linkedit_fileoff)
    struct.pack_into("<Q", buf, linkedit_cmd_pos + 48, new_le_fsize)

    if codesig_cmd_pos is not None:
        cs_cmdsize = struct.unpack_from("<I", buf, codesig_cmd_pos + 4)[0]
        cmds_end = base + 32 + sizeofcmds
        tail = bytes(buf[codesig_cmd_pos + cs_cmdsize : cmds_end])
        buf[codesig_cmd_pos : codesig_cmd_pos + len(tail)] = tail
        buf[codesig_cmd_pos + len(tail) : cmds_end] = b"\x00" * cs_cmdsize
        struct.pack_into("<II", buf, base + 16, ncmds - 1, sizeofcmds - cs_cmdsize)

    print(f"  Rebuilt LC_DYLD_EXPORTS_TRIE @ {new_trie_off:#x} ({len(new_trie)} B, {len(exports)} exports)")
    return added


def _rewrite_load_commands(
    buf: bytearray,
    base: int,
    dylib_map: dict[str, str],
    add_dylibs: list[str],
    weaken_dylibs: set[str],
    make_bundle: bool = False,
) -> tuple[int, int]:
    """Rewrite LC_LOAD_DYLIB paths, weaken optional deps, and append new LC_LOAD_DYLIBs in pure Python.

    Does not invoke `install_name_tool`, which rejects uncached Mach-Os whose appended
    LC_DYLD_CHAINED_FIXUPS blob sits after LC_SYMTAB inside __LINKEDIT.
    """
    magic, _cputype, _cpusub, _ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", buf, base
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O at {base:#x}, got {magic:#x}")

    pos = base + 32
    min_sect_off = 1 << 60
    cmds: list[bytes] = []
    present_dylibs: set[str] = set()
    rewritten = 0
    has_codesig = False

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        raw_cmd = bytes(buf[pos : pos + cmdsize])
        if cmd == LC_CODE_SIGNATURE:
            has_codesig = True
        elif cmd == LC_ID_DYLIB and make_bundle:
            pos += cmdsize
            continue
        elif cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from("<I", buf, pos + 64)[0]
            sp = pos + 72
            for _ in range(nsects):
                foff = struct.unpack_from("<I", buf, sp + 48)[0]
                if 0 < foff < min_sect_off:
                    min_sect_off = foff
                sp += 80
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            name_off, ts, cur_ver, compat_ver = struct.unpack_from("<IIII", raw_cmd, 8)
            dep = raw_cmd[name_off:].split(b"\x00", 1)[0].decode("utf-8")
            new_dep = dylib_map.get(dep, dep)
            new_cmd = LC_LOAD_WEAK_DYLIB if (dep in weaken_dylibs or new_dep in weaken_dylibs) else cmd
            if new_dep != dep or new_cmd != cmd:
                dep_bytes = new_dep.encode("utf-8")
                new_size = (24 + len(dep_bytes) + 1 + 7) & ~7
                entry = bytearray(new_size)
                struct.pack_into("<IIIIII", entry, 0, new_cmd, new_size, 24, ts, cur_ver, compat_ver)
                entry[24 : 24 + len(dep_bytes)] = dep_bytes
                raw_cmd = bytes(entry)
                rewritten += 1
            present_dylibs.add(new_dep)
        cmds.append(raw_cmd)
        pos += cmdsize

    added = 0
    for install_name in add_dylibs:
        if install_name in present_dylibs:
            continue
        dep_bytes = install_name.encode("utf-8")
        new_size = (24 + len(dep_bytes) + 1 + 7) & ~7
        entry = bytearray(new_size)
        struct.pack_into("<IIIIII", entry, 0, LC_LOAD_DYLIB, new_size, 24, 2, 0x00010000, 0x00010000)
        entry[24 : 24 + len(dep_bytes)] = dep_bytes
        cmds.append(bytes(entry))
        present_dylibs.add(install_name)
        added += 1
        print(f"  Appended LC_LOAD_DYLIB: {install_name} (+{new_size} B)")

    blob = b"".join(cmds)
    codesig_reserve = 0 if has_codesig else 16
    if 32 + len(blob) + codesig_reserve > min_sect_off:
        # Drop purely informational/optional load commands if header padding is tight
        for droppable in (LC_FUNCTION_STARTS, LC_DATA_IN_CODE, LC_SOURCE_VERSION):
            if 32 + len(blob) + codesig_reserve <= min_sect_off:
                break
            new_cmds = [c for c in cmds if struct.unpack_from("<I", c, 0)[0] != droppable]
            if len(new_cmds) != len(cmds):
                cmds = new_cmds
                blob = b"".join(cmds)
    if 32 + len(blob) + codesig_reserve > min_sect_off:
        raise RuntimeError(
            f"Not enough Mach-O header padding for rewritten load commands "
            f"({32 + len(blob) + codesig_reserve} B needed, first section @ {min_sect_off:#x})"
        )

    old_end = base + 32 + sizeofcmds
    new_end = base + 32 + len(blob)
    buf[base + 32 : new_end] = blob
    if new_end < old_end:
        buf[new_end:old_end] = b"\x00" * (old_end - new_end)
    if make_bundle:
        struct.pack_into("<I", buf, base + 12, MH_BUNDLE)
    struct.pack_into("<II", buf, base + 16, len(cmds), len(blob))
    if rewritten:
        print(f"  Rewrote {rewritten} LC_LOAD_DYLIB entries in-place")
    return rewritten, added


def _encode_version(ver: str) -> int:
    parts = [int(p) for p in ver.strip().split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return ((parts[0] & 0xFFFF) << 16) | ((parts[1] & 0xFF) << 8) | (parts[2] & 0xFF)


def _patch_slice(buf: bytearray, base: int, minos: int | None, sdk: int | None) -> int:
    magic, _cputype, _cpusub, _ftype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", buf, base
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O at {base:#x}, got {magic:#x}")
    off = base + 32
    patched = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmd == LC_BUILD_VERSION:
            old_plat, old_min, old_sdk, ntools = struct.unpack_from("<IIII", buf, off + 8)
            new_min = old_min if minos is None else minos
            new_sdk = old_sdk if sdk is None else sdk
            struct.pack_into("<IIII", buf, off + 8, PLATFORM_MACOS, new_min, new_sdk, ntools)
            print(
                f"  LC_BUILD_VERSION @ {off:#x}: platform {old_plat} -> {PLATFORM_MACOS}, "
                f"minos {old_min:#x} -> {new_min:#x}, sdk {old_sdk:#x} -> {new_sdk:#x}"
            )
            patched += 1
        off += cmdsize
    return patched


# iOS flat framework path -> macOS DSC versioned install name map
IOS_TO_MACOS_DYLIB_MAP: dict[str, str] = {
    "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation":
        "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    "/System/Library/Frameworks/CoreMedia.framework/CoreMedia":
        "/System/Library/Frameworks/CoreMedia.framework/Versions/A/CoreMedia",
    "/System/Library/Frameworks/CoreVideo.framework/CoreVideo":
        "/System/Library/Frameworks/CoreVideo.framework/Versions/A/CoreVideo",
    "/System/Library/Frameworks/Foundation.framework/Foundation":
        "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
    "/System/Library/Frameworks/IOKit.framework/IOKit":
        "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit",
    "/System/Library/Frameworks/IOSurface.framework/IOSurface":
        "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface",
    "/System/Library/Frameworks/Metal.framework/Metal":
        "/System/Library/Frameworks/Metal.framework/Versions/A/Metal",
    "/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox":
        "/System/Library/Frameworks/VideoToolbox.framework/Versions/A/VideoToolbox",
    "/System/Library/PrivateFrameworks/AggregateDictionary.framework/AggregateDictionary":
        "/System/Library/PrivateFrameworks/AggregateDictionary.framework/Versions/A/AggregateDictionary",
    "/System/Library/PrivateFrameworks/CoreAnalytics.framework/CoreAnalytics":
        "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics",
    "/System/Library/PrivateFrameworks/GPURawCounter.framework/GPURawCounter":
        "/System/Library/PrivateFrameworks/GPURawCounter.framework/Versions/A/GPURawCounter",
    "/System/Library/PrivateFrameworks/IOAccelerator.framework/IOAccelerator":
        "/System/Library/PrivateFrameworks/IOAccelerator.framework/Versions/A/IOAccelerator",
    "/System/Library/PrivateFrameworks/IOGPU.framework/IOGPU":
        "/System/Library/PrivateFrameworks/IOGPU.framework/Versions/A/IOGPU",
    "/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/IOSurfaceAccelerator":
        "/System/Library/PrivateFrameworks/IOSurfaceAccelerator.framework/Versions/A/IOSurfaceAccelerator",
}


def retag_macho(
    path: Path,
    minos: int | None = None,
    sdk: int | None = None,
    resign: bool = True,
    add_dylibs: list[str] | None = None,
    weaken_dylibs: set[str] | None = None,
    replace_dylibs: dict[str, str] | None = None,
    export_symbols: list[str] | None = None,
    make_bundle: bool = False,
) -> None:
    buf = bytearray(path.read_bytes())
    magic_be = struct.unpack_from(">I", buf, 0)[0]
    count = 0
    slices: list[int] = []
    if magic_be == FAT_MAGIC:
        nfat = struct.unpack_from(">I", buf, 4)[0]
        for i in range(nfat):
            _ct, _cs, foff, _sz, _al = struct.unpack_from(">IIIII", buf, 8 + i * 20)
            slices.append(foff)
    else:
        slices.append(0)
    merged_map = dict(IOS_TO_MACOS_DYLIB_MAP)
    if replace_dylibs:
        merged_map.update(replace_dylibs)
    for foff in slices:
        count += _patch_slice(buf, foff, minos, sdk)
        _rewrite_load_commands(
            buf,
            foff,
            merged_map,
            add_dylibs=add_dylibs or [],
            weaken_dylibs=weaken_dylibs or set(),
            make_bundle=make_bundle,
        )
        if export_symbols:
            _promote_export_symbols(buf, foff, export_symbols)
    if count == 0:
        raise RuntimeError(f"No LC_BUILD_VERSION load command found in {path}")
    path.write_bytes(buf)
    if resign:
        subprocess.run(["/usr/bin/codesign", "-f", "-s", "-", "--timestamp=none", str(path)], check=True)


if __name__ == "__main__":
    import argparse
    import os
    import shutil

    ap = argparse.ArgumentParser(description="Retag iOS Mach-O binaries to PLATFORM_MACOS")
    ap.add_argument("--minos", default=os.environ.get("MAC_VERSION"), help="Target macOS minos/sdk version (e.g. X.Y; default preserves existing)")
    ap.add_argument("--add-dylib", action="append", default=[], help="Append LC_LOAD_DYLIB install name")
    ap.add_argument("--weaken-dylib", action="append", default=[], help="Convert matching LC_LOAD_DYLIB to LC_LOAD_WEAK_DYLIB")
    ap.add_argument("--replace-dylib", action="append", default=[], help="Rewrite LC_LOAD_DYLIB OLD=NEW in place")
    ap.add_argument("--export-symbol", action="append", default=[], help="Promote local LC_SYMTAB symbol into LC_DYLD_EXPORTS_TRIE")
    ap.add_argument("--make-bundle", action="store_true", help="Convert MH_DYLIB to MH_BUNDLE (drops LC_ID_DYLIB)")
    ap.add_argument("-o", "--output", default=None, help="Output path (only with single input Mach-O)")
    ap.add_argument("machos", nargs="+", help="Target Mach-O file(s)")
    args = ap.parse_args()
    ver_u32 = _encode_version(args.minos) if args.minos else None
    replace_map: dict[str, str] = {}
    for item in args.replace_dylib:
        if "=" not in item:
            raise SystemExit(f"--replace-dylib must be OLD=NEW, got {item!r}")
        old, new = item.split("=", 1)
        replace_map[old] = new
    if args.output and len(args.machos) != 1:
        raise SystemExit("--output requires exactly one input Mach-O")
    for arg in args.machos:
        p = Path(arg)
        dst = Path(args.output) if args.output else p
        if dst != p:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, dst)
        print(f"Retagging {dst} -> PLATFORM_MACOS...")
        retag_macho(
            dst,
            minos=ver_u32,
            sdk=ver_u32,
            add_dylibs=args.add_dylib,
            weaken_dylibs=set(args.weaken_dylib),
            replace_dylibs=replace_map,
            export_symbols=args.export_symbol,
            make_bundle=args.make_bundle,
        )
