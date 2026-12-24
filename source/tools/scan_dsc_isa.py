#!/usr/bin/env python3
"""Ultra-fast C-accelerated ISA scanner for macOS arm64e dyld_shared_cache vs ARMv8.3-A.

Checks total DSC VM span and scans every executable mapping in every subcache for
ARMv8.4+/v8.5+/M1-only instructions that trap on ARMv8.3-A.
"""

from __future__ import annotations

import glob
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

C_SCANNER = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    uint64_t total_insns;
    uint64_t dotprod;     // SDOT / UDOT (ARMv8.4 FEAT_DotProd)
    uint64_t frintts;     // FRINT32Z/X, FRINT64Z/X (ARMv8.5 FEAT_FRINTTS)
    uint64_t flagm;       // CFINV, RMIF, SETF8/16, AXFLAG, XAFLAG (ARMv8.4/v8.5 FEAT_FlagM/2)
    uint64_t sha3;        // EOR3, RAX1, XAR, BCAX (ARMv8.2-SHA3; ARMv8.3-A lacks SHA3)
    uint64_t fhm;         // FMLAL / FMLSL (ARMv8.2-FHM)
    uint64_t rcpc2;       // LDAPUR* / STLUR* (ARMv8.4 FEAT_LRCPC2)
    uint64_t sb;          // SB (ARMv8.5 FEAT_SB: 0xD50330FF)
    uint64_t bti;         // BTI (ARMv8.5 HINT space - NOP on ARMv8.3-A, counted for info)
    uint64_t cntvctss;    // MRS Xt, CNTVCTSS_EL0 / CNTPCTSS_EL0 (ARMv8.6 FEAT_ECV)
    uint64_t amx;         // Apple AMX custom insns (0x00201000..0x002013ff)
    uint64_t dit;         // MSR DIT / MRS DIT (ARMv8.4 FEAT_DIT)
    uint64_t bf16_i8mm;   // BFDOT/BFMMLA/SMMLA/UMMLA/USMMLA (ARMv8.6)
    uint64_t pacga_ext;   // PACGA (ARMv8.3 - supported on ARMv8.3-A, info only)
    uint64_t sample_dotprod[4];
    uint64_t sample_frintts[4];
    uint64_t sample_flagm[4];
    uint64_t sample_rcpc2[4];
    uint64_t sample_sb[4];
    uint64_t sample_cntvctss[4];
    uint64_t sample_amx[4];
} Stats;

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *path = argv[1];
    uint64_t fileoff = strtoull(argv[2], NULL, 0);
    uint64_t size = strtoull(argv[3], NULL, 0);
    uint64_t vmaddr = (argc >= 5) ? strtoull(argv[4], NULL, 0) : 0;

    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return 1; }
    if (fseeko(f, (off_t)fileoff, SEEK_SET) != 0) { perror("fseeko"); fclose(f); return 1; }

    Stats st = {0};
    const size_t CHUNK = 4 * 1024 * 1024;
    uint32_t *buf = (uint32_t *)malloc(CHUNK);
    if (!buf) return 1;

    uint64_t remaining = size;
    uint64_t cur_va = vmaddr;
    while (remaining >= 4) {
        size_t to_read = remaining > CHUNK ? CHUNK : (size_t)remaining;
        to_read &= ~3UL;
        size_t got = fread(buf, 1, to_read, f);
        if (got < 4) break;
        size_t nw = got / 4;
        st.total_insns += nw;

        for (size_t i = 0; i < nw; i++) {
            uint32_t w = buf[i];
            uint64_t va = cur_va + i * 4;

            // Apple AMX: 0000 0000 0010 0000 0001 xxxx xxxx xxxx
            if ((w & 0xFFFFF000u) == 0x00201000u) {
                if (st.amx < 4) st.sample_amx[st.amx] = va;
                st.amx++;
                continue;
            }
            // SB: 0xD50330FF
            if (w == 0xD50330FFu) {
                if (st.sb < 4) st.sample_sb[st.sb] = va;
                st.sb++;
                continue;
            }
            // BTI: 0xD503241F / 245F / 249F / 24DF (HINT space -> NOP on ARMv8.3)
            if ((w & 0xFFFFFF3Fu) == 0xD503241Fu) {
                st.bti++;
                continue;
            }
            // CFINV (0xD500401F), AXFLAG (0xD500405F), XAFLAG (0xD500403F)
            // RMIF (0xBA000400 mask 0xFFE07C10), SETF8/16 (0x3A00080D mask 0xFFEF7C1F)
            if (w == 0xD500401Fu || w == 0xD500403Fu || w == 0xD500405Fu ||
                (w & 0xFFE07C10u) == 0xBA000400u || (w & 0xFFFFBC1Fu) == 0x3A00080Du) {
                if (st.flagm < 4) st.sample_flagm[st.flagm] = va;
                st.flagm++;
                continue;
            }
            // MRS Xt, CNTVCTSS_EL0 (0xD53BE0C0) / CNTPCTSS_EL0 (0xD53BE0A0)
            if ((w & 0xFFFFFFE0u) == 0xD53BE0C0u || (w & 0xFFFFFFE0u) == 0xD53BE0A0u) {
                if (st.cntvctss < 4) st.sample_cntvctss[st.cntvctss] = va;
                st.cntvctss++;
                continue;
            }
            // MSR DIT / MRS DIT (pstate op1=3 CRm=imm op2=2 -> 0xD503405F mask 0xFFFFF0FF; sysreg 0xD51B42A0/D53B42A0)
            if ((w & 0xFFFFF0FFu) == 0xD503405Fu || (w & 0xFFDFFFE0u) == 0xD51B42A0u) {
                st.dit++;
                continue;
            }
            // FRINT32Z/X, FRINT64Z/X (scalar): 0001 1110 xx10 100x 0100 00nn nnnd dddd
            // Single/Double: 0x1E284000 / 0x1E294000 / 0x1E684000 / 0x1E694000 (also vector 0x0E21E800 / 0x2E21E800)
            if ((w & 0xFFBFEC00u) == 0x1E284000u || (w & 0x9FBFFC00u) == 0x0E21E800u) {
                if (st.frintts < 4) st.sample_frintts[st.frintts] = va;
                st.frintts++;
                continue;
            }
            // SDOT / UDOT (vector & by-element):
            // vector:  0Q U 01110 100 Rm 100101 Rn Rd -> mask 0x9FE0FC00 == 0x0E809400
            // element: 0Q U 01111 10 L M Rm 1110 H 0 Rn Rd -> mask 0x9FC0F400 == 0x0F80E000
            if ((w & 0x9FE0FC00u) == 0x0E809400u || (w & 0x9FC0F400u) == 0x0F80E000u) {
                if (st.dotprod < 4) st.sample_dotprod[st.dotprod] = va;
                st.dotprod++;
                continue;
            }
            // RCPC2: LDAPUR* / STLUR*: xx 011001 0 opc 0 imm9 00 Rn Rt
            // 0x19000000 mask 0x3FA00C00 (size=00..11, opc=00..11)
            if ((w & 0x3FA00C00u) == 0x19000000u) {
                if (st.rcpc2 < 4) st.sample_rcpc2[st.rcpc2] = va;
                st.rcpc2++;
                continue;
            }
            // SHA3: EOR3 (0xCE000000), BCAX (0xCE200000), RAX1 (0xCE608C00), XAR (0xCE800000)
            if ((w & 0xFF000000u) == 0xCE000000u) {
                st.sha3++;
                continue;
            }
            // FHM: FMLAL/FMLSL (vector 0x0E20EC00 / 0x2E20EC00, element 0x0F000000..)
            if ((w & 0x9F60FC00u) == 0x0E20EC00u) {
                st.fhm++;
                continue;
            }
            // I8MM / BF16: SMMLA/UMMLA/USMMLA (0x4E80A400 mask 0xBFE0FC00)
            if ((w & 0xBFE0FC00u) == 0x4E80A400u) {
                st.bf16_i8mm++;
                continue;
            }
        }
        remaining -= got;
        cur_va += got;
    }
    free(buf);
    fclose(f);
    printf("STATS %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu\n",
           st.total_insns, st.dotprod, st.frintts, st.flagm, st.sha3, st.fhm,
           st.rcpc2, st.sb, st.bti, st.cntvctss, st.amx, st.dit, st.bf16_i8mm);
    if (st.dotprod) printf("SAMPLE dotprod 0x%llx\n", st.sample_dotprod[0]);
    if (st.frintts) printf("SAMPLE frintts 0x%llx\n", st.sample_frintts[0]);
    if (st.flagm)   printf("SAMPLE flagm   0x%llx\n", st.sample_flagm[0]);
    if (st.rcpc2)   printf("SAMPLE rcpc2   0x%llx\n", st.sample_rcpc2[0]);
    if (st.sb)      printf("SAMPLE sb      0x%llx\n", st.sample_sb[0]);
    if (st.cntvctss)printf("SAMPLE cntvctss 0x%llx\n", st.sample_cntvctss[0]);
    if (st.amx)     printf("SAMPLE amx     0x%llx\n", st.sample_amx[0]);
    return 0;
}
"""


def read_dsc_mappings(path: Path) -> list[tuple[int, int, int, int]]:
    """Return [(address, size, fileOffset, initProt)] from a dyld_shared_cache subcache header."""
    with open(path, "rb") as f:
        hdr = f.read(0x200)
    if not hdr.startswith(b"dyld_v1"):
        return []
    mapping_off, mapping_cnt = struct.unpack_from("<II", hdr, 0x10)
    with open(path, "rb") as f:
        f.seek(mapping_off)
        mdata = f.read(mapping_cnt * 32)
    out = []
    for i in range(mapping_cnt):
        addr, size, foff, maxp, initp = struct.unpack_from("<QQQII", mdata, i * 32)
        out.append((addr, size, foff, initp))
    return out


def scan_dsc_dir(dsc_dir: Path) -> None:
    files = sorted(
        p for p in dsc_dir.glob("dyld_shared_cache_arm64e*")
        if not p.name.startswith("._") and not p.name.endswith((".map", ".atlas", ".symbols"))
    )
    if not files:
        raise FileNotFoundError(f"No dyld_shared_cache_arm64e files in {dsc_dir}")

    min_va, max_va = None, 0
    exec_regions: list[tuple[Path, int, int, int]] = []
    for fp in files:
        for addr, size, foff, initp in read_dsc_mappings(fp):
            if size == 0:
                continue
            min_va = addr if min_va is None else min(min_va, addr)
            max_va = max(max_va, addr + size)
            if initp & 4:  # VM_PROT_EXECUTE
                exec_regions.append((fp, foff, size, addr))

    span = (max_va - min_va) if min_va is not None else 0
    print(f"=== {dsc_dir} ===")
    print(f"Subcache files: {len(files)}, exec regions: {len(exec_regions)}")
    print(f"VM range: {min_va:#x} .. {max_va:#x}  (span = {span:#x} = {span / (1024**3):.3f} GiB)")

    with tempfile.TemporaryDirectory() as td:
        csrc = Path(td) / "scan.c"
        cbin = Path(td) / "scan"
        csrc.write_text(C_SCANNER)
        subprocess.run(["clang", "-O3", str(csrc), "-o", str(cbin)], check=True)

        totals = [0] * 13
        samples: dict[str, list[tuple[str, str]]] = {}
        for fp, foff, size, vmaddr in exec_regions:
            res = subprocess.run(
                [str(cbin), str(fp), str(foff), str(size), str(vmaddr)],
                capture_output=True, text=True, check=True,
            )
            for line in res.stdout.splitlines():
                if line.startswith("STATS "):
                    vals = [int(x) for x in line.split()[1:]]
                    for i, v in enumerate(vals):
                        totals[i] += v
                elif line.startswith("SAMPLE "):
                    _, kind, va = line.split()
                    samples.setdefault(kind, []).append((fp.name, va))

    names = [
        "total_insns", "dotprod (v8.4)", "frintts (v8.5)", "flagm (v8.4/5)",
        "sha3 (v8.2-SHA3)", "fhm (v8.2-FHM)", "rcpc2 (v8.4)", "sb (v8.5)",
        "bti (v8.5 NOP)", "cntvctss (v8.6)", "amx (Apple)", "dit (v8.4)", "bf16/i8mm (v8.6)",
    ]
    for n, v in zip(names, totals):
        print(f"  {n:<22s}: {v:>12,d}")
    if samples:
        print("  Sample VAs:")
        for k, lst in samples.items():
            print(f"    {k:<12s}: {lst[:4]}")


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        scan_dsc_dir(Path(arg))
