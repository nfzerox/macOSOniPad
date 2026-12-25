"""Freestanding ARMv8.3-A C/assembly cave compiler and PC-relative static linker.

Inspired by CelestialSayuki/refract's kcc.py, upgraded for arm64e (ARMv8.3-A / PAC):
compiles small C or assembly kernel patches with clang into ELF relocatable objects,
relocates all PC-relative references against known kernel/cave addresses, and emits
raw position-independent machine code that slides automatically with KASLR.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

# AArch64 ELF relocation types we support (all strictly PC-relative for KASLR safety)
R_AARCH64_CALL26 = 283
R_AARCH64_JUMP26 = 282
R_AARCH64_CONDBR19 = 280
R_AARCH64_TSTBR14 = 279
R_AARCH64_ADR_PREL_LO21 = 274
R_AARCH64_ADR_PREL_PG_HI21 = 275
R_AARCH64_ADD_ABS_LO12_NC = 277
R_AARCH64_LDST8_ABS_LO12_NC = 278
R_AARCH64_LDST16_ABS_LO12_NC = 284
R_AARCH64_LDST32_ABS_LO12_NC = 285
R_AARCH64_LDST64_ABS_LO12_NC = 286
R_AARCH64_LDST128_ABS_LO12_NC = 299


def _parse_elf64(obj: bytes):
    if obj[:4] != b"\x7fELF" or obj[4] != 2 or obj[5] != 1:
        raise ValueError("Expected little-endian ELF64 object")
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", obj, off)
        shdrs.append(
            {
                "idx": i,
                "name_off": fields[0],
                "type": fields[1],
                "flags": fields[2],
                "addr": fields[3],
                "offset": fields[4],
                "size": fields[5],
                "link": fields[6],
                "info": fields[7],
                "addralign": fields[8],
                "entsize": fields[9],
            }
        )
    shstr = obj[shdrs[e_shstrndx]["offset"] : shdrs[e_shstrndx]["offset"] + shdrs[e_shstrndx]["size"]]
    for s in shdrs:
        end = shstr.index(b"\x00", s["name_off"])
        s["name"] = shstr[s["name_off"] : end].decode("ascii")
    return shdrs


# Optional recorder hook populated by kernel_patches.apply_all_kernel_patches()
# so cave_manifest.json captures every compiled cave's exact link parameters.
_CAVE_RECORDER: list[dict] | None = None


def compile_cave(
    source_path: str | Path,
    code_va: int,
    data_va: int,
    externals: dict[str, int] | None = None,
    defines: dict[str, str | int] | None = None,
    extra_cflags: list[str] | None = None,
) -> tuple[bytes, dict[str, int], int]:
    """Compile C/S source into raw bytes at `code_va` with `.bss` at `data_va`.

    Returns `(machine_code_bytes, exported_symbol_vas, bss_size)`.
    """
    clang = os.environ.get("CAVE_CC") or shutil.which("clang") or "/usr/bin/clang"
    src = Path(source_path)
    externals = dict(externals or {})

    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "cave.o"
        cmd = [
            clang,
            "-target",
            "aarch64-none-elf",
            "-march=armv8.3-a",
            "-mgeneral-regs-only",
            "-ffixed-x18",
            "-Oz",
            "-fno-strict-aliasing",
            "-ffreestanding",
            "-fno-pic",
            "-mcmodel=small",
            "-fno-stack-protector",
            "-fno-jump-tables",
            "-fno-asynchronous-unwind-tables",
            "-fno-unwind-tables",
            "-Wall",
            "-Wextra",
            "-c",
            str(src),
            "-o",
            str(obj_path),
        ]
        for k, v in (defines or {}).items():
            cmd.append(f"-D{k}={v}")
        if extra_cflags:
            cmd.extend(extra_cflags)
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"clang failed for {src}:\n{res.stderr}")
        obj = obj_path.read_bytes()

    shdrs = _parse_elf64(obj)
    symtab_sh = next(s for s in shdrs if s["type"] == 2)  # SHT_SYMTAB
    strtab_sh = shdrs[symtab_sh["link"]]
    strtab = obj[strtab_sh["offset"] : strtab_sh["offset"] + strtab_sh["size"]]

    # Pack code + rodata into code image, bss into data_va
    sec_va: dict[int, int] = {}
    code_buf = bytearray()
    cur_code = code_va
    cur_data = data_va

    # Pack code + rodata into code image, bss into data_va.
    # Place plain ".bss" before any ".bss.*" subsections so appending new globals
    # in a ".bss.<tag>" section never shifts existing ".bss" offsets during hot-reload.
    ordered_shdrs = sorted(shdrs, key=lambda s: (1 if (s["type"] == 8 and s["name"] != ".bss") else 0, s["idx"]))
    for s in ordered_shdrs:
        name = s["name"]
        stype = s["type"]
        flags = s["flags"]
        if not (flags & 0x2) or s["size"] == 0:  # SHF_ALLOC
            continue
        align = max(s["addralign"], 4)
        if stype == 8:  # SHT_NOBITS (.bss)
            cur_data = ((cur_data + align - 1) // align) * align
            sec_va[s["idx"]] = cur_data
            cur_data += s["size"]
        elif name.startswith(".data") and not name.startswith(".rodata"):
            raise ValueError(f"Initialized writable data section '{name}' not allowed in KASLR cave (use .bss)")
        else:
            pad = ((cur_code + align - 1) // align) * align - cur_code
            code_buf.extend(b"\x00" * pad)
            cur_code += pad
            sec_va[s["idx"]] = cur_code
            code_buf.extend(obj[s["offset"] : s["offset"] + s["size"]])
            cur_code += s["size"]

    # Parse symbols
    syms: list[tuple[str, int, int, int]] = []
    exported: dict[str, int] = {}
    nsyms = symtab_sh["size"] // symtab_sh["entsize"]
    for i in range(nsyms):
        off = symtab_sh["offset"] + i * symtab_sh["entsize"]
        st_name, st_info, _st_other, st_shndx, st_value, _st_size = struct.unpack_from("<IBBHQQ", obj, off)
        end = strtab.index(b"\x00", st_name)
        name = strtab[st_name:end].decode("ascii")
        bind = st_info >> 4
        if st_shndx == 0:
            va = externals.get(name, 0)
        elif st_shndx in sec_va:
            va = sec_va[st_shndx] + st_value
            if name and bind in (1, 2):  # STB_GLOBAL / STB_WEAK
                exported[name] = va
        else:
            va = 0
        syms.append((name, st_shndx, st_value, va))

    # Apply RELA relocations
    for s in shdrs:
        if s["type"] != 4:  # SHT_RELA
            continue
        target_sec = s["info"]
        if target_sec not in sec_va:
            continue
        base_sec_va = sec_va[target_sec]
        nrel = s["size"] // s["entsize"]
        for i in range(nrel):
            off = s["offset"] + i * s["entsize"]
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj, off)
            sym_idx = r_info >> 32
            rtype = r_info & 0xFFFFFFFF
            sname, sshndx, _, sva = syms[sym_idx]
            if sshndx == 0 and sname not in externals:
                raise LookupError(f"Unresolved external symbol '{sname}' in {src}")
            S = sva + r_addend
            P = base_sec_va + r_offset
            buf_off = P - code_va
            insn = struct.unpack_from("<I", code_buf, buf_off)[0]

            if rtype in (R_AARCH64_CALL26, R_AARCH64_JUMP26):
                delta = S - P
                assert delta % 4 == 0 and -(1 << 27) <= delta < (1 << 27), f"Branch out of range: {sname}"
                insn = (insn & 0xFC000000) | ((delta >> 2) & 0x03FFFFFF)
            elif rtype == R_AARCH64_CONDBR19:
                delta = S - P
                assert delta % 4 == 0 and -(1 << 20) <= delta < (1 << 20)
                insn = (insn & 0xFF00001F) | (((delta >> 2) & 0x7FFFF) << 5)
            elif rtype == R_AARCH64_TSTBR14:
                delta = S - P
                assert delta % 4 == 0 and -(1 << 15) <= delta < (1 << 15)
                insn = (insn & 0xFFF8001F) | (((delta >> 2) & 0x3FFF) << 5)
            elif rtype == R_AARCH64_ADR_PREL_LO21:
                delta = S - P
                assert -(1 << 20) <= delta < (1 << 20)
                insn = (insn & 0x9F00001F) | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5)
            elif rtype == R_AARCH64_ADR_PREL_PG_HI21:
                delta = (S & ~0xFFF) - (P & ~0xFFF)
                pages = delta >> 12
                assert -(1 << 20) <= pages < (1 << 20), f"ADRP out of ±4GiB range for {sname}"
                insn = (insn & 0x9F00001F) | ((pages & 3) << 29) | (((pages >> 2) & 0x7FFFF) << 5)
            elif rtype in (R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_LDST8_ABS_LO12_NC):
                insn = (insn & 0xFFC003FF) | ((S & 0xFFF) << 10)
            elif rtype == R_AARCH64_LDST16_ABS_LO12_NC:
                assert (S & 1) == 0
                insn = (insn & 0xFFC003FF) | (((S & 0xFFF) >> 1) << 10)
            elif rtype == R_AARCH64_LDST32_ABS_LO12_NC:
                assert (S & 3) == 0
                insn = (insn & 0xFFC003FF) | (((S & 0xFFF) >> 2) << 10)
            elif rtype == R_AARCH64_LDST64_ABS_LO12_NC:
                assert (S & 7) == 0
                insn = (insn & 0xFFC003FF) | (((S & 0xFFF) >> 3) << 10)
            elif rtype == R_AARCH64_LDST128_ABS_LO12_NC:
                assert (S & 15) == 0
                insn = (insn & 0xFFC003FF) | (((S & 0xFFF) >> 4) << 10)
            else:
                raise ValueError(f"Unsupported relocation type {rtype} for symbol '{sname}' in {src}")
            struct.pack_into("<I", code_buf, buf_off, insn)

    code_bytes = bytes(code_buf)
    bss_size = cur_data - data_va
    if _CAVE_RECORDER is not None:
        _CAVE_RECORDER.append(
            {
                "name": src.stem,
                "src": str(src.resolve()),
                "code_va": code_va,
                "code_len": len(code_bytes),
                "data_va": data_va,
                "bss_size": bss_size,
                "externals": {k: int(v) for k, v in externals.items()},
                "defines": {k: v for k, v in (defines or {}).items()},
                "extra_cflags": list(extra_cflags or ()),
                "symbols": {k: int(v) for k, v in exported.items()},
            }
        )
    return code_bytes, exported, bss_size
