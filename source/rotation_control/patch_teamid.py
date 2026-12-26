#!/usr/bin/env python3
"""Inject a TeamIdentifier string into a Mach-O ad-hoc CS_CodeDirectory blob
and recompute its code-page SHA-256 slots so `codesign --verify --strict`
passes and `csops(CS_OPS_TEAMID)` / `linkd` see a valid TeamIdentifier."""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path


def patch_macho_slice(buf: bytearray, slice_off: int, slice_sz: int, team_id: str) -> None:
    data = bytearray(buf[slice_off : slice_off + slice_sz])
    if struct.unpack_from("<I", data, 0)[0] != 0xFEEDFACF:
        raise ValueError("Expected 64-bit little-endian Mach-O")
    ncmds = struct.unpack_from("<I", data, 16)[0]
    pos = 32
    sig_cmd_pos = sig_off = sig_sz = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, pos)
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            sig_cmd_pos = pos
            sig_off, sig_sz = struct.unpack_from("<II", data, pos + 8)
            break
        pos += csz
    if sig_off == 0 or sig_off + sig_sz != len(data):
        raise ValueError(f"Unexpected LC_CODE_SIGNATURE layout: off={sig_off} sz={sig_sz} len={len(data)}")

    sb_magic, _sb_len, sb_cnt = struct.unpack_from(">III", data, sig_off)
    if sb_magic != 0xFADE0CC0:
        raise ValueError(f"Unexpected SuperBlob magic: {sb_magic:#x}")

    blobs: list[tuple[int, bytearray]] = []
    for i in range(sb_cnt):
        btype, boff = struct.unpack_from(">II", data, sig_off + 12 + i * 8)
        blen = struct.unpack_from(">I", data, sig_off + boff + 4)[0]
        blobs.append((btype, bytearray(data[sig_off + boff : sig_off + boff + blen])))

    team_bytes = team_id.encode("ascii") + b"\x00"
    cd_idx = None
    for idx, (btype, bdata) in enumerate(blobs):
        if btype == 0:  # CSSLOT_CODEDIRECTORY
            cd_idx = idx
            ver, _flags, hash_off, _ident_off, n_spec, _n_code = struct.unpack_from(">IIIIII", bdata, 8)
            if ver < 0x20200:
                raise ValueError(f"CodeDirectory version {ver:#x} < 0x20200")
            team_off = struct.unpack_from(">I", bdata, 48)[0]
            if team_off != 0:
                return  # Already has a TeamIdentifier
            hash_size = bdata[36]
            insert_at = hash_off - n_spec * hash_size
            bdata[insert_at:insert_at] = team_bytes
            delta = len(team_bytes)
            struct.pack_into(">I", bdata, 4, len(bdata))
            struct.pack_into(">I", bdata, 16, hash_off + delta)
            struct.pack_into(">I", bdata, 48, insert_at)
            break
    if cd_idx is None:
        raise ValueError("No CSSLOT_CODEDIRECTORY found")

    hdr_sz = 12 + len(blobs) * 8
    new_sb_len = hdr_sz + sum(len(b) for _, b in blobs)

    # Update LC_CODE_SIGNATURE and __LINKEDIT before hashing code pages.
    struct.pack_into("<I", data, sig_cmd_pos + 12, new_sb_len)
    pos = 32
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:  # LC_SEGMENT_64
            sname = data[pos + 8 : pos + 24].split(b"\x00", 1)[0]
            if sname == b"__LINKEDIT":
                fileoff, _ = struct.unpack_from("<QQ", data, pos + 40)
                new_fsz = (sig_off + new_sb_len) - fileoff
                new_vsz = (new_fsz + 0x3FFF) & ~0x3FFF
                struct.pack_into("<Q", data, pos + 32, new_vsz)
                struct.pack_into("<Q", data, pos + 48, new_fsz)
                break
        pos += csz

    cd = blobs[cd_idx][1]
    _, _, hash_off, _, _, n_code, code_limit = struct.unpack_from(">IIIIIII", cd, 8)
    hash_size = cd[36]
    hash_type = cd[37]
    page_sz = 1 << cd[39]
    hash_fn = hashlib.sha256 if hash_type == 2 else hashlib.sha1
    for p in range(n_code):
        start = p * page_sz
        end = min(start + page_sz, code_limit)
        digest = hash_fn(data[start:end]).digest()
        cd[hash_off + p * hash_size : hash_off + (p + 1) * hash_size] = digest

    out_sb = bytearray(hdr_sz)
    cur = hdr_sz
    for i, (btype, bdata) in enumerate(blobs):
        struct.pack_into(">II", out_sb, 12 + i * 8, btype, cur)
        out_sb.extend(bdata)
        cur += len(bdata)
    struct.pack_into(">III", out_sb, 0, 0xFADE0CC0, len(out_sb), len(blobs))
    data[sig_off:] = out_sb

    buf[slice_off : slice_off + slice_sz] = data


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} <macho_path> <TEAMID>")
    path = Path(sys.argv[1])
    team_id = sys.argv[2]
    buf = bytearray(path.read_bytes())
    patch_macho_slice(buf, 0, len(buf), team_id)
    path.write_bytes(buf)


if __name__ == "__main__":
    main()
