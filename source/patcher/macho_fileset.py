"""MH_FILESET Mach-O kernelcache reader, verifier, cave allocator, and binary patcher.

Targets Apple Silicon (arm64e) Darwin 27.x MH_FILESET kernelcaches
(e.g. iPadOS kernelcache.release.ipad8b).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

MH_MAGIC_64 = 0xFEEDFACF
MH_FILESET = 0xC
LC_SEGMENT_64 = 0x19
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035


@dataclass(frozen=True)
class Section:
    segname: str
    sectname: str
    addr: int
    size: int
    offset: int
    align: int
    flags: int


@dataclass(frozen=True)
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    sections: tuple[Section, ...] = ()


@dataclass(frozen=True)
class FilesetEntry:
    entry_id: str
    vmaddr: int
    fileoff: int
    segments: dict[str, Segment]


@dataclass
class PatchRecord:
    name: str
    va: int
    fileoff: int
    before: bytes
    after: bytes
    note: str = ""


class FilesetKernel:
    """Mutable in-memory MH_FILESET kernelcache with strict patch verification."""

    def __init__(self, data: bytes | bytearray, source_path: str | Path | None = None):
        self.buf = bytearray(data)
        self.source_path = Path(source_path) if source_path else None
        self.segments: list[Segment] = []
        self.segments_by_name: dict[str, Segment] = {}
        self.entries: dict[str, FilesetEntry] = {}
        self.patches: list[PatchRecord] = []
        self._allocated_caves: list[tuple[int, int]] = []
        self._md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self._parse()

    @classmethod
    def from_file(cls, path: str | Path) -> "FilesetKernel":
        p = Path(path)
        return cls(p.read_bytes(), source_path=p)

    def _parse(self) -> None:
        magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, _ = struct.unpack_from(
            "<IIIIIIII", self.buf, 0
        )
        if magic != MH_MAGIC_64 or ftype != MH_FILESET:
            raise ValueError(
                f"Expected MH_FILESET (0x{MH_MAGIC_64:x}/0x{MH_FILESET:x}), "
                f"got 0x{magic:x}/0x{ftype:x}"
            )
        self.cputype = cputype
        self.cpusubtype = cpusub
        self.flags = flags

        off = 32
        raw_entries: list[tuple[str, int, int]] = []
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.buf, off)
            if cmd == LC_SEGMENT_64:
                seg = self._parse_segment(off)
                self.segments.append(seg)
                self.segments_by_name[seg.name] = seg
            elif cmd == LC_FILESET_ENTRY:
                vmaddr, fileoff, str_off, _ = struct.unpack_from("<QQII", self.buf, off + 8)
                end = self.buf.index(b"\x00", off + str_off)
                eid = bytes(self.buf[off + str_off : end]).decode("ascii")
                raw_entries.append((eid, vmaddr, fileoff))
            off += cmdsize

        self.base_va = min(s.vmaddr for s in self.segments if s.filesize > 0)

        for eid, vmaddr, fileoff in raw_entries:
            esegs = self._parse_entry_segments(fileoff)
            self.entries[eid] = FilesetEntry(eid, vmaddr, fileoff, esegs)

    def _parse_segment(self, off: int) -> Segment:
        name = bytes(self.buf[off + 8 : off + 24]).rstrip(b"\x00").decode("ascii")
        vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = struct.unpack_from(
            "<QQQQIIII", self.buf, off + 24
        )
        sects: list[Section] = []
        soff = off + 72
        for _ in range(nsects):
            sectname = bytes(self.buf[soff : soff + 16]).rstrip(b"\x00").decode("ascii")
            segname = bytes(self.buf[soff + 16 : soff + 32]).rstrip(b"\x00").decode("ascii")
            addr, size, offset, align, _reloff, _nreloc, sflags = struct.unpack_from(
                "<QQIIIII", self.buf, soff + 32
            )
            sects.append(Section(segname, sectname, addr, size, offset, align, sflags))
            soff += 80
        return Segment(name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, tuple(sects))

    def _parse_entry_segments(self, entry_foff: int) -> dict[str, Segment]:
        magic, _, _, _, encmds, _, _, _ = struct.unpack_from("<IIIIIIII", self.buf, entry_foff)
        if magic != MH_MAGIC_64:
            return {}
        eoff = entry_foff + 32
        out: dict[str, Segment] = {}
        for _ in range(encmds):
            cmd, cmdsize = struct.unpack_from("<II", self.buf, eoff)
            if cmd == LC_SEGMENT_64:
                seg = self._parse_segment(eoff)
                out[seg.name] = seg
            eoff += cmdsize
        return out

    # --- Address conversion ---

    def va_to_off(self, va: int) -> int:
        for seg in self.segments:
            if seg.vmaddr <= va < seg.vmaddr + seg.filesize:
                return seg.fileoff + (va - seg.vmaddr)
        raise KeyError(f"VA {va:#x} not mapped in any file-backed segment")

    def off_to_va(self, foff: int) -> int:
        for seg in self.segments:
            if seg.fileoff <= foff < seg.fileoff + seg.filesize:
                return seg.vmaddr + (foff - seg.fileoff)
        raise KeyError(f"File offset {foff:#x} not mapped in any segment")

    # --- Reading & disassembly ---

    def read_bytes(self, va: int, size: int) -> bytes:
        fo = self.va_to_off(va)
        return bytes(self.buf[fo : fo + size])

    def read_u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.buf, self.va_to_off(va))[0]

    def read_u64(self, va: int) -> int:
        return struct.unpack_from("<Q", self.buf, self.va_to_off(va))[0]

    def disasm(self, va: int, count: int = 12) -> list[str]:
        raw = self.read_bytes(va, count * 4)
        return [f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}".rstrip() for ins in self._md.disasm(raw, va)]

    # --- Search helpers ---

    def find_cstring(self, sub: bytes, kext_id: str | None = None) -> int:
        """Return VA of the NUL-terminated string containing `sub`."""
        if kext_id is not None:
            seg = self.entries[kext_id].segments["__TEXT"]
            lo, hi = seg.fileoff, seg.fileoff + seg.filesize
        else:
            lo, hi = 0, len(self.buf)
        pos = self.buf.find(sub, lo, hi)
        if pos == -1:
            raise LookupError(f"String {sub!r} not found (kext={kext_id})")
        start = self.buf.rfind(b"\x00", lo, pos)
        start = lo if start == -1 else start + 1
        return self.off_to_va(start)

    def find_adrp_add_xrefs(
        self,
        target_va: int,
        kext_id: str | None = None,
        va_range: tuple[int, int] | None = None,
    ) -> list[int]:
        """Find ADRP+ADD instructions referencing `target_va`."""
        if va_range is not None:
            lo_va, hi_va = va_range
            fo = self.va_to_off(lo_va)
            size = hi_va - lo_va
        elif kext_id is not None:
            seg = self.entries[kext_id].segments["__TEXT_EXEC"]
            lo_va, fo, size = seg.vmaddr, seg.fileoff, seg.filesize
        else:
            seg = self.segments_by_name["__TEXT_EXEC"]
            lo_va, fo, size = seg.vmaddr, seg.fileoff, seg.filesize

        words = struct.unpack_from(f"<{size // 4}I", self.buf, fo)
        tpage = target_va & ~0xFFF
        toff = target_va & 0xFFF
        hits: list[int] = []
        for idx in range(len(words) - 1):
            w = words[idx]
            if (w & 0x9F000000) == 0x90000000:
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 0x3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                pc = lo_va + idx * 4
                if (pc & ~0xFFF) + (imm << 12) == tpage:
                    rd = w & 0x1F
                    for k in range(1, 6):
                        if idx + k >= len(words):
                            break
                        w2 = words[idx + k]
                        if (w2 & 0xFFC003E0) == (0x91000000 | (rd << 5)) and (
                            (w2 >> 10) & 0xFFF
                        ) == toff:
                            hits.append(pc)
                            break
        return hits

    def find_branches_to_range(self, lo_target: int, hi_target: int, kext_id: str) -> list[tuple[int, int]]:
        """Return [(branch_va, target_va)] inside kext's __TEXT_EXEC branching into [lo_target, hi_target]."""
        seg = self.entries[kext_id].segments["__TEXT_EXEC"]
        lo_va, fo, size = seg.vmaddr, seg.fileoff, seg.filesize
        words = struct.unpack_from(f"<{size // 4}I", self.buf, fo)
        hits: list[tuple[int, int]] = []
        for idx, w in enumerate(words):
            va = lo_va + idx * 4
            dst = None
            if (w & 0x7C000000) == 0x14000000:  # B / BL
                imm26 = w & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                dst = va + imm26 * 4
            elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:  # B.cond / CBZ / CBNZ
                imm19 = (w >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                dst = va + imm19 * 4
            elif (w & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
                imm14 = (w >> 5) & 0x3FFF
                if imm14 & (1 << 13):
                    imm14 -= 1 << 14
                dst = va + imm14 * 4
            if dst is not None and lo_target <= dst <= hi_target:
                hits.append((va, dst))
        return hits

    # --- Safe cave allocation ---

    def allocate_exec_cave(
        self,
        size: int,
        align: int = 16,
        near_va: int | None = None,
        max_distance: int = 0x07F00000,  # ±127 MiB (within B/BL range)
    ) -> int:
        """Allocate zero-filled executable bytes inside com.apple.kernel.__TEXT_EXEC.

        Strictly avoids __KLD (freed post-boot), __PPLTEXT, __PPLTRAMP, and __LAST.
        """
        kseg = self.entries["com.apple.kernel"].segments["__TEXT_EXEC"]
        # Collect forbidden sub-ranges inside outer __TEXT_EXEC (freed or PPL-protected).
        forbidden_names = {"__KLD", "__PPLTEXT", "__PPLTRAMP", "__LAST", "__INITCODE"}
        forbidden_ranges: list[tuple[int, int]] = []
        for entry in self.entries.values():
            for sname, s in entry.segments.items():
                if sname in forbidden_names:
                    forbidden_ranges.append((s.vmaddr, s.vmaddr + s.vmsize))
        # Scan com.apple.kernel.__TEXT_EXEC first; if none fits (e.g. tight __TEXT_EXEC),
        # fall back to outer MH_FILESET __TEXT_EXEC inter-kext page-alignment padding.
        candidates = [kseg] + [s for s in self.segments if s.name == "__TEXT_EXEC"]
        need = ((size + align - 1) // align) * align
        guard = 0x20

        for seg in candidates:
            lo_va = seg.vmaddr
            fo = seg.fileoff
            fs = seg.filesize
            best: tuple[int, int] | None = None  # (gap_size, cand_va)
            i = 0
            while i + need + 2 * guard <= fs:
                if self.buf[fo + i : fo + i + 4] == b"\x00\x00\x00\x00":
                    j = i + 4
                    while j < fs and self.buf[fo + j : fo + j + 4] == b"\x00\x00\x00\x00":
                        j += 4
                    run_lo = ((lo_va + i + guard + align - 1) // align) * align
                    run_hi = lo_va + j - guard
                    if run_hi - run_lo >= need:
                        # Partition [run_lo, run_hi) into free sub-gaps around allocated/forbidden ranges
                        # and pick Best-Fit (smallest sub-gap >= need) to avoid fragmenting larger runs.
                        blockers = sorted(
                            (max(run_lo, alo), min(run_hi, ahi))
                            for alo, ahi in (*self._allocated_caves, *forbidden_ranges)
                            if not (ahi <= run_lo or alo >= run_hi)
                        )
                        cur = run_lo
                        gaps: list[tuple[int, int]] = []
                        for blo, bhi in blockers:
                            if blo > cur:
                                gaps.append((cur, blo))
                            cur = max(cur, ((bhi + align - 1) // align) * align)
                        if cur < run_hi:
                            gaps.append((cur, run_hi))
                        for glo, ghi in gaps:
                            cand = ((glo + align - 1) // align) * align
                            avail = ghi - cand
                            if avail >= need and (near_va is None or abs(cand - near_va) <= max_distance):
                                if best is None or avail < best[0]:
                                    best = (avail, cand)
                    i = j
                else:
                    i += 4
            if best is not None:
                cand = best[1]
                self._allocated_caves.append((cand, cand + need))
                return cand
        raise RuntimeError(f"No executable cave of size {size:#x} found in __TEXT_EXEC")

    def allocate_data_cave(self, size: int, align: int = 16) -> int:
        """Allocate zero-filled RW bytes strictly inside unreferenced inter-section / trailing
        alignment gaps of com.apple.kernel.__DATA (NEVER inside live __data/__common/__bss!)."""
        dseg = self.entries["com.apple.kernel"].segments["__DATA"]
        need = ((size + align - 1) // align) * align
        guard = 0x40
        secs = sorted(dseg.sections, key=lambda s: s.addr)
        candidates: list[tuple[int, int]] = []
        for i, sec in enumerate(secs):
            gap_lo = sec.addr + sec.size
            gap_hi = secs[i + 1].addr if i + 1 < len(secs) else (dseg.vmaddr + dseg.vmsize)
            rlo = ((gap_lo + guard + align - 1) // align) * align
            rhi = gap_hi - guard
            if rhi - rlo < need:
                continue
            # If the gap is file-backed, verify every byte is zero.
            if rlo < dseg.vmaddr + dseg.filesize:
                check_hi = min(rhi, dseg.vmaddr + dseg.filesize)
                fo = dseg.fileoff + (rlo - dseg.vmaddr)
                if any(self.buf[fo : fo + (check_hi - rlo)]):
                    continue
            cand = rlo
            while cand + need <= rhi:
                if all(cand + need <= alo or cand >= ahi for alo, ahi in self._allocated_caves):
                    candidates.append((rhi - rlo, cand))
                    break
                cand += align
        if candidates:
            candidates.sort(key=lambda t: t[0], reverse=True)
            cand = candidates[0][1]
            self._allocated_caves.append((cand, cand + need))
            return cand
        raise RuntimeError(f"No unreferenced inter-section data cave of size {size:#x} found in com.apple.kernel.__DATA")

    # --- Patching ---

    def patch_bytes(
        self,
        name: str,
        va: int,
        new_bytes: bytes,
        expected: bytes | None = None,
        note: str = "",
    ) -> PatchRecord:
        fo = self.va_to_off(va)
        cur = bytes(self.buf[fo : fo + len(new_bytes)])
        if expected is not None and cur != expected:
            raise AssertionError(
                f"Patch '{name}' @ {va:#x}: expected {expected.hex()}, found {cur.hex()}"
            )
        self.buf[fo : fo + len(new_bytes)] = new_bytes
        rec = PatchRecord(name=name, va=va, fileoff=fo, before=cur, after=bytes(new_bytes), note=note)
        self.patches.append(rec)
        return rec

    def patch_u32(
        self, name: str, va: int, new_insn: int, expected_insn: int | None = None, note: str = ""
    ) -> PatchRecord:
        exp = struct.pack("<I", expected_insn) if expected_insn is not None else None
        return self.patch_bytes(name, va, struct.pack("<I", new_insn), expected=exp, note=note)

    @staticmethod
    def encode_b(src_va: int, dst_va: int, link: bool = False) -> int:
        delta = dst_va - src_va
        if delta % 4 != 0 or not (-(1 << 27) <= delta < (1 << 27)):
            raise ValueError(f"Branch target {dst_va:#x} out of ±128MiB range from {src_va:#x}")
        op = 0x94000000 if link else 0x14000000
        return op | ((delta >> 2) & 0x03FFFFFF)

    def verify_corecrypto_fips(self) -> bool:
        """Verify corecrypto __TEXT.__fips_hmacs if present (read-only sanity check)."""
        cc = self.entries.get("com.apple.kec.corecrypto")
        if cc is None:
            return True
        tseg = cc.segments.get("__TEXT")
        eseg = cc.segments.get("__TEXT_EXEC")
        if not tseg or not eseg:
            return True
        fips_sect = next((s for s in tseg.sections if s.sectname == "__fips_hmacs"), None)
        text_sect = next((s for s in eseg.sections if s.sectname == "__text"), None)
        if not fips_sect or not text_sect:
            return True
        expected = bytes(self.buf[fips_sect.offset : fips_sect.offset + 32])
        actual = hmac.new(b"", self.buf[text_sect.offset : text_sect.offset + text_sect.size], hashlib.sha256).digest()
        return expected == actual

    def write(self, out_path: str | Path) -> None:
        Path(out_path).write_bytes(self.buf)
