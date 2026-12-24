"""Apple Static TrustCache v1 / v2 parser, merger, and generator.

Merges macOS static trustcaches (System + SystemOS + AppOS) plus iPadOS firmware
trustcaches and cdhashes of any transplanted/patched binaries (single-arch or universal
arm64e+arm64) into a single sorted TrustCache v2 binary ready for IMG4 rtsc wrapping.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import subprocess
import uuid
from pathlib import Path

TC_V1_ENTRY_SIZE = 22  # 20B cdhash + 1B hash_type + 1B flags
TC_V2_ENTRY_SIZE = 24  # 20B cdhash + 1B hash_type + 1B flags + 2B reserved
FAT_MAGICS = (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")


def _ipsw_bin() -> str:
    return os.environ.get("IPSW") or shutil.which("ipsw") or "/opt/homebrew/bin/ipsw"


def _extract_im4p_payload(path: Path) -> bytes:
    """Extract raw TrustCache v1/v2 payload from raw or IM4P-wrapped file."""
    raw = path.read_bytes()
    if len(raw) >= 24:
        ver, count = struct.unpack_from("<I", raw, 0)[0], struct.unpack_from("<I", raw, 20)[0]
        if ver == 1 and len(raw) == 24 + count * TC_V1_ENTRY_SIZE:
            return raw
        if ver == 2 and len(raw) == 24 + count * TC_V2_ENTRY_SIZE:
            return raw

    # Delegate IM4P ASN.1 parsing + decompression to `ipsw img4 im4p extract`
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        out_p = Path(td) / "tc.raw"
        subprocess.run(
            [_ipsw_bin(), "img4", "im4p", "extract", str(path), "-o", str(out_p)],
            capture_output=True,
            check=True,
        )
        extracted = out_p.read_bytes()
    ver, count = struct.unpack_from("<I", extracted, 0)[0], struct.unpack_from("<I", extracted, 20)[0]
    if ver == 1 and len(extracted) == 24 + count * TC_V1_ENTRY_SIZE:
        return extracted
    if ver == 2 and len(extracted) == 24 + count * TC_V2_ENTRY_SIZE:
        return extracted
    raise ValueError(f"{path}: extracted payload ({len(extracted)} B) is not valid TrustCache v1/v2")


def parse_trustcache(path: str | Path) -> dict[bytes, tuple[int, int]]:
    """Return {cdhash20: (hash_type, flags)} from raw or IM4P trustcache."""
    raw = _extract_im4p_payload(Path(path))
    ver = struct.unpack_from("<I", raw, 0)[0]
    count = struct.unpack_from("<I", raw, 20)[0]
    step = TC_V1_ENTRY_SIZE if ver == 1 else TC_V2_ENTRY_SIZE
    out: dict[bytes, tuple[int, int]] = {}
    off = 24
    for _ in range(count):
        cdhash = raw[off : off + 20]
        htype, flags = raw[off + 20], raw[off + 21]
        out[cdhash] = (htype, flags)
        off += step
    return out


def compute_macho_cdhash(path: str | Path, arch: str | None = None) -> bytes:
    """Compute SHA-256 truncated 20-byte cdhash of a signed Mach-O (optionally for one fat slice)."""
    cmd = ["/usr/bin/codesign"]
    if arch:
        cmd.append(f"--arch={arch}")
    cmd.extend(["-dvvv", str(path)])
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    for line in (res.stderr + "\n" + res.stdout).splitlines():
        if line.startswith("CDHash="):
            h = bytes.fromhex(line.split("=", 1)[1].strip())
            if len(h) != 20:
                raise ValueError(f"Unexpected CDHash length for {path}: {len(h)}")
            return h
    raise RuntimeError(f"CDHash not found in codesign output for {path}")


def compute_macho_cdhashes(path: str | Path) -> list[bytes]:
    """Return unique 20-byte SHA-256 cdhashes across all slices of a thin or universal Mach-O."""
    p = Path(path)
    magic = p.read_bytes()[:4] if p.is_file() else b""
    if magic in FAT_MAGICS:
        lipo = subprocess.run(["/usr/bin/lipo", "-archs", str(p)], capture_output=True, text=True)
        if lipo.returncode == 0:
            hashes: list[bytes] = []
            for arch in lipo.stdout.strip().split():
                try:
                    h = compute_macho_cdhash(p, arch=arch)
                except subprocess.CalledProcessError:
                    continue
                if h not in hashes:
                    hashes.append(h)
            if hashes:
                return hashes
    return [compute_macho_cdhash(p)]


def build_trustcache_v2(
    entries: dict[bytes, tuple[int, int]],
    tc_uuid: uuid.UUID | None = None,
) -> bytes:
    """Serialize sorted TrustCache v2 binary."""
    if tc_uuid is None:
        # Deterministic UUID derived from sorted cdhashes
        h = hashlib.sha256()
        for k in sorted(entries):
            h.update(k)
        tc_uuid = uuid.UUID(bytes=h.digest()[:16])

    sorted_items = sorted(entries.items(), key=lambda kv: kv[0])
    out = bytearray()
    out.extend(struct.pack("<I", 2))
    out.extend(tc_uuid.bytes)
    out.extend(struct.pack("<I", len(sorted_items)))
    for cdhash, (htype, flags) in sorted_items:
        assert len(cdhash) == 20
        out.extend(cdhash)
        out.extend(struct.pack("<BBH", htype, flags, 0))
    return bytes(out)


def merge_trustcaches(
    tc_paths: list[str | Path],
    extra_binaries: list[str | Path] | None = None,
    extra_cdhashes: list[bytes] | None = None,
    out_path: str | Path | None = None,
) -> tuple[bytes, int]:
    merged: dict[bytes, tuple[int, int]] = {}
    for p in tc_paths:
        merged.update(parse_trustcache(p))
    for b in extra_binaries or []:
        for h in compute_macho_cdhashes(b):
            merged[h] = (2, 0)  # SHA-256, flags=0
    for h in extra_cdhashes or []:
        if len(h) != 20:
            raise ValueError(f"Expected 20-byte cdhash, got {len(h)} bytes")
        merged[h] = (2, 0)
    raw = build_trustcache_v2(merged)
    if out_path is not None:
        Path(out_path).write_bytes(raw)
    return raw, len(merged)
