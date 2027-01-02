#!/usr/bin/env python3
"""Pack a staged macOS rootfs directory into a PAX tar archive with optional
APFS transparent compression (decmpfs) pre-encoded on the Mac host.

Archive extension (PAX v1):
  - Global PAX header ('g') at byte 0 when compression is enabled:
      MACOSONIPAD.decmpfs.archive=1
      MACOSONIPAD.decmpfs.archive_id=<32-char random hex>
  - Per-entry PAX headers for compressed regular files (probed LZVN types 7 & 8):
      Inline decmpfs (type 7; payload = raw com.apple.decmpfs xattr):
        MACOSONIPAD.decmpfs.v=1
        MACOSONIPAD.decmpfs.mode=inline
        MACOSONIPAD.decmpfs.lsize=<logical byte length>
      Resource-fork decmpfs (type 8; payload = raw ..namedfork/rsrc):
        MACOSONIPAD.decmpfs.v=1
        MACOSONIPAD.decmpfs.mode=rsrc
        MACOSONIPAD.decmpfs.hdr=<32-char lowercase hex of 16-byte decmpfs header>
        MACOSONIPAD.decmpfs.lsize=<logical byte length>

All directories, symlinks, hardlinks, excluded boot/kernel paths, setuid/setgid
binaries, long paths (>950 bytes), files with existing user resource forks, and
incompressible files are written as standard uncompressed PAX tar entries.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import secrets
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

UF_OPAQUE = 0x00000008
UF_COMPRESSED = 0x00000020
UF_HIDDEN = 0x00008000
ALLOWED_COMPRESS_FLAGS = UF_HIDDEN | UF_OPAQUE | UF_COMPRESSED

XATTR_NOFOLLOW = 0x0001
XATTR_SHOWCOMPRESSION = 0x0020
DECMPFS_MAGIC = 0x636D7066
DECMPFS_MAX_INLINE = 3802
# Restrict strictly to LZVN types verified by ipad_ramdiskd PROBE_DECMPFS.
INLINE_TYPES = frozenset((7,))
RSRC_TYPES = frozenset((8,))

MAX_COMPRESS_REL_PATH_BYTES = 950  # Leave headroom for <mnt>/<rel>/..namedfork/rsrc < PATH_MAX (1024)
MAX_PENDING_BYTES = 256 * 1024 * 1024
PAX_META_MAX_BYTES = 4 * 1024 * 1024
MAX_TAR_ENTRY_SIZE = (1 << 63) - 1

DEFAULT_EXCLUDE_PREFIXES = (
    "System/Library/Kernels",
    "System/Library/Extensions",
    "System/Library/Filesystems",
    "usr/standalone",
    "sbin/launchd",
    "usr/lib/dyld",
)

IO_CHUNK = 256 * 1024

_LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
_LIBC.getxattr.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    ctypes.c_int,
]
_LIBC.getxattr.restype = ctypes.c_ssize_t


def _parse_pax_records_strict(payload: bytes) -> dict[str, bytes]:
    """Parse PAX '<len> <key>=<val>\n' records strictly; raise ValueError on malformed input."""
    records: dict[str, bytes] = {}
    pos = 0
    n = len(payload)
    while pos < n:
        sp = payload.find(b" ", pos)
        if sp <= pos:
            raise ValueError("Malformed PAX record: missing length delimiter")
        rec_len_b = payload[pos:sp]
        if not rec_len_b.isascii() or not rec_len_b.isdigit():
            raise ValueError(f"Malformed PAX record length: {rec_len_b!r}")
        rec_len = int(rec_len_b)
        if rec_len < (sp - pos) + 4 or pos + rec_len > n:
            raise ValueError(f"Invalid PAX record length {rec_len} at offset {pos}")
        rec = payload[pos : pos + rec_len]
        if not rec.endswith(b"\n"):
            raise ValueError("Malformed PAX record: missing trailing newline")
        body = rec[sp - pos + 1 : -1]
        eq = body.find(b"=")
        if eq <= 0:
            raise ValueError("Malformed PAX record: missing '='")
        try:
            key = body[:eq].decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            raise ValueError("Malformed PAX record: non-UTF-8 key") from e
        val = body[eq + 1 :]
        if key == "size":
            if not val or not val.isascii() or not val.isdigit():
                raise ValueError(f"Malformed PAX size={val!r}")
            if int(val) > MAX_TAR_ENTRY_SIZE:
                raise ValueError(f"Out-of-range PAX size ({val!r})")
        records[key] = val
        pos += rec_len
    return records


def _parse_octal_strict(raw: bytes) -> int:
    s_raw = raw.split(b"\x00", 1)[0].strip()
    if not s_raw:
        return 0
    if not s_raw.isascii() or any(b < ord("0") or b > ord("7") for b in s_raw):
        raise ValueError(f"Invalid tar octal field: {raw!r}")
    val = int(s_raw, 8)
    if val > MAX_TAR_ENTRY_SIZE:
        raise ValueError(f"Out-of-range tar size: {val}")
    return val


def _verify_ustar_checksum(hdr: bytes) -> bool:
    raw = hdr[148:156].rstrip(b"\x00 ").lstrip(b" ")
    if not raw or not raw.isascii() or any(b < ord("0") or b > ord("7") for b in raw):
        return False
    stored = int(raw, 8)
    unsigned_sum = sum(hdr[:148]) + (8 * 32) + sum(hdr[156:512])
    if stored == unsigned_sum:
        return True
    signed_sum = (
        sum(b if b < 128 else b - 256 for b in hdr[:148])
        + (8 * 32)
        + sum(b if b < 128 else b - 256 for b in hdr[156:512])
    )
    return stored == (signed_sum & 0xFFFFFFFF)


def _inspect_decmpfs_stream(f: BinaryIO, label: str) -> tuple[bool, int]:
    file_size = os.fstat(f.fileno()).st_size
    f.seek(0)
    has_global_marker = False
    pax_size: int | None = None
    pending_meta = False
    is_first_header = True
    logical_end = 0

    while True:
        pos = f.tell()
        hdr = f.read(512)
        if len(hdr) == 0:
            raise ValueError(f"Archive {label} is empty or missing end-of-archive zero blocks")
        if len(hdr) < 512:
            raise ValueError(f"Archive {label} has truncated tar header ({len(hdr)} bytes) at offset {pos}")
        if hdr == b"\x00" * 512:
            if pending_meta:
                raise ValueError(f"Archive {label} has dangling PAX/GNU metadata before end-of-archive at offset {pos}")
            hdr2 = f.read(512)
            if len(hdr2) != 512 or hdr2 != b"\x00" * 512:
                raise ValueError(f"Archive {label} has truncated end-of-archive marker at offset {pos}")
            logical_end = f.tell()
            rem_trail = file_size - logical_end
            while rem_trail > 0:
                chunk = f.read(min(65536, rem_trail))
                if not chunk:
                    raise ValueError(f"Archive {label} truncated while checking trailing record padding")
                if chunk.strip(b"\x00"):
                    raise ValueError(
                        f"Archive {label} has non-zero trailing data after end-of-archive at offset {f.tell() - len(chunk)}"
                    )
                rem_trail -= len(chunk)
            break
        if not _verify_ustar_checksum(hdr):
            raise ValueError(f"Archive {label} has invalid tar header checksum at offset {pos}")

        etype = chr(hdr[156])
        is_meta = etype in ("x", "g", "L", "K")
        if not is_meta and pax_size is not None:
            size = pax_size
        else:
            size = _parse_octal_strict(hdr[124:136])
        if size > MAX_TAR_ENTRY_SIZE:
            raise ValueError(f"Archive {label} has out-of-range entry size ({size}) at offset {pos}")
        pad = (512 - (size % 512)) % 512
        payload_total = size + pad
        if pos + 512 + payload_total > file_size:
            raise ValueError(f"Archive {label} truncated inside entry payload at offset {pos}")

        if etype == "g":
            if size > PAX_META_MAX_BYTES:
                raise ValueError(f"Archive {label} has oversized global PAX header ({size} bytes) at offset {pos}")
            payload = f.read(size)
            if len(payload) != size:
                raise ValueError(f"Archive {label} truncated inside global PAX header at offset {pos}")
            if pad:
                f.seek(pad, os.SEEK_CUR)
            records = _parse_pax_records_strict(payload)
            if "size" in records:
                raise ValueError(f"Archive {label} has unsupported global PAX size override at offset {pos}")
            decmpfs_keys = {k: v for k, v in records.items() if k.startswith("MACOSONIPAD.decmpfs.")}
            if decmpfs_keys:
                if not is_first_header:
                    raise ValueError(
                        f"Archive {label} has MACOSONIPAD.decmpfs.* keys in non-initial global PAX header at offset {pos}"
                    )
                ver = decmpfs_keys.get("MACOSONIPAD.decmpfs.archive")
                if ver != b"1":
                    raise ValueError(
                        f"Archive {label} has unsupported MACOSONIPAD.decmpfs.archive={ver!r}"
                    )
                has_global_marker = True
            is_first_header = False
            continue

        is_first_header = False

        if etype == "x":
            if size > PAX_META_MAX_BYTES:
                raise ValueError(f"Archive {label} has oversized PAX header ({size} bytes) at offset {pos}")
            payload = f.read(size)
            if len(payload) != size:
                raise ValueError(f"Archive {label} truncated inside PAX header at offset {pos}")
            if pad:
                f.seek(pad, os.SEEK_CUR)
            records = _parse_pax_records_strict(payload)
            if any(k.startswith("MACOSONIPAD.decmpfs.") for k in records):
                if not has_global_marker:
                    raise ValueError(
                        f"Archive {label} contains per-file MACOSONIPAD.decmpfs.* metadata at offset {pos} "
                        "without the required initial MACOSONIPAD.decmpfs.archive=1 global header"
                    )
            if "size" in records:
                raw_ps = records["size"]
                if not raw_ps or not raw_ps.isascii() or not raw_ps.isdigit():
                    raise ValueError(f"Archive {label} has malformed PAX size={raw_ps!r} at offset {pos}")
                sv = int(raw_ps)
                if sv > MAX_TAR_ENTRY_SIZE:
                    raise ValueError(f"Archive {label} has out-of-range PAX size ({sv}) at offset {pos}")
                pax_size = sv
            pending_meta = True
            continue

        if etype in ("L", "K"):
            if size > PAX_META_MAX_BYTES:
                raise ValueError(f"Archive {label} has oversized GNU long header ({size} bytes) at offset {pos}")
            if payload_total:
                f.seek(payload_total, os.SEEK_CUR)
            pending_meta = True
            continue

        if payload_total:
            f.seek(payload_total, os.SEEK_CUR)
        pax_size = None
        pending_meta = False

    return has_global_marker, logical_end


def inspect_tar_archive(tar_source: Path | BinaryIO, label: str | None = None) -> tuple[bool, int]:
    """Fail-closed header-only traversal of a tar archive.

    Accepts a Path or an already-opened seekable binary file object. Walks every tar
    header (seeking over regular payloads) to verify checksums, framing, metadata caps,
    trailing zero-only record padding, and consistency between the initial global marker
    and any per-file decmpfs keys.
    Returns (is_decmpfs, logical_eof_offset), and raises ValueError/OSError on
    unreadable, truncated, or malformed archives.
    """
    if isinstance(tar_source, Path):
        with tar_source.open("rb") as f:
            return _inspect_decmpfs_stream(f, label or str(tar_source))
    return _inspect_decmpfs_stream(tar_source, label or getattr(tar_source, "name", "<stream>"))


def inspect_decmpfs_archive(tar_source: Path | BinaryIO, label: str | None = None) -> bool:
    """Return True for valid decmpfs v1 archives, False for standard tar archives."""
    return inspect_tar_archive(tar_source, label=label)[0]


def _getxattr(path: str, name: bytes, options: int) -> bytes | None:
    pb = os.fsencode(path)
    sz = _LIBC.getxattr(pb, name, None, 0, 0, options)
    if sz < 0:
        return None
    if sz == 0:
        return b""
    buf = ctypes.create_string_buffer(sz)
    got = _LIBC.getxattr(pb, name, buf, sz, 0, options)
    if got != sz:
        return None
    return buf.raw


def _has_user_resource_fork(path: str) -> bool:
    pb = os.fsencode(path)
    sz = _LIBC.getxattr(pb, b"com.apple.ResourceFork", None, 0, 0, XATTR_NOFOLLOW)
    return sz > 0


def _encode_pax_records(records: dict[str, str]) -> bytes:
    out = bytearray()
    for k, v in records.items():
        body = f" {k}={v}\n".encode("utf-8", errors="surrogateescape")
        n = len(str(len(body) + 1)) + len(body)
        while len(str(n)) + len(body) != n:
            n = len(str(n)) + len(body)
        out.extend(str(n).encode("ascii"))
        out.extend(body)
    return bytes(out)


def _split_ustar_path(path_bytes: bytes) -> tuple[bytes, bytes] | None:
    if len(path_bytes) <= 100:
        return b"", path_bytes
    if len(path_bytes) > 255:
        return None
    idx = path_bytes.rfind(b"/", 0, 156)
    if idx <= 0:
        return None
    prefix = path_bytes[:idx]
    name = path_bytes[idx + 1 :]
    if len(prefix) <= 155 and 0 < len(name) <= 100:
        return prefix, name
    return None


def _octal(val: int, width: int) -> bytes:
    max_val = (1 << (3 * (width - 1))) - 1
    if val < 0 or val > max_val:
        val = 0
    return f"{val:0{width - 1}o}\0".encode("ascii")


def _make_ustar_header(
    name: bytes,
    prefix: bytes,
    mode: int,
    uid: int,
    gid: int,
    size: int,
    mtime: int,
    typeflag: bytes,
    linkname: bytes = b"",
) -> bytes:
    hdr = bytearray(512)
    hdr[0 : len(name)] = name[:100]
    hdr[100:108] = _octal(mode & 0o7777, 8)
    hdr[108:116] = _octal(uid, 8)
    hdr[116:124] = _octal(gid, 8)
    hdr[124:136] = _octal(size, 12)
    hdr[136:148] = _octal(mtime, 12)
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag
    hdr[157 : 157 + len(linkname)] = linkname[:100]
    hdr[257:263] = b"ustar\0"
    hdr[263:265] = b"00"
    hdr[345 : 345 + len(prefix)] = prefix[:155]
    chksum = sum(hdr)
    hdr[148:156] = f"{chksum:06o}\0 ".encode("ascii")
    return bytes(hdr)


def _write_pax_block(out: BinaryIO, typeflag: bytes, pax_name: bytes, records: dict[str, str]) -> None:
    payload = _encode_pax_records(records)
    hdr = _make_ustar_header(
        name=pax_name[:100],
        prefix=b"",
        mode=0o644,
        uid=0,
        gid=0,
        size=len(payload),
        mtime=0,
        typeflag=typeflag,
    )
    out.write(hdr)
    out.write(payload)
    pad = (-len(payload)) % 512
    if pad:
        out.write(b"\x00" * pad)


def _write_entry_header(
    out: BinaryIO,
    rel_path: str,
    st: os.stat_result,
    typeflag: bytes,
    payload_size: int,
    link_target: str = "",
    extra_pax: dict[str, str] | None = None,
) -> None:
    pax: dict[str, str] = {}
    if extra_pax:
        pax.update(extra_pax)

    path_bytes = rel_path.encode("utf-8", errors="surrogateescape")
    split = _split_ustar_path(path_bytes)
    if split is None or not all(b < 128 for b in path_bytes):
        pax["path"] = rel_path
        ustar_prefix = b""
        ustar_name = path_bytes[:100]
    else:
        ustar_prefix, ustar_name = split

    link_bytes = link_target.encode("utf-8", errors="surrogateescape") if link_target else b""
    if link_bytes and (len(link_bytes) > 100 or not all(b < 128 for b in link_bytes)):
        pax["linkpath"] = link_target
        ustar_link = link_bytes[:100]
    else:
        ustar_link = link_bytes

    if payload_size >= (1 << 33):
        pax["size"] = str(payload_size)
    if st.st_uid >= (1 << 21):
        pax["uid"] = str(st.st_uid)
    if st.st_gid >= (1 << 21):
        pax["gid"] = str(st.st_gid)

    mtime_sec = int(st.st_mtime)
    if mtime_sec < 0 or mtime_sec >= (1 << 33):
        pax["mtime"] = str(mtime_sec)

    flags = getattr(st, "st_flags", 0)
    fflags: list[str] = []
    if flags & UF_HIDDEN:
        fflags.append("hidden")
    if flags & UF_OPAQUE:
        fflags.append("opaque")
    if fflags:
        pax["SCHILY.fflags"] = ",".join(fflags)

    if pax:
        _write_pax_block(out, b"x", b"PaxHeaders/" + ustar_name[-80:], pax)

    hdr = _make_ustar_header(
        name=ustar_name,
        prefix=ustar_prefix,
        mode=stat.S_IMODE(st.st_mode),
        uid=st.st_uid,
        gid=st.st_gid,
        size=payload_size if payload_size < (1 << 33) else 0,
        mtime=mtime_sec if 0 <= mtime_sec < (1 << 33) else 0,
        typeflag=typeflag,
        linkname=ustar_link,
    )
    out.write(hdr)


def _stream_file(out: BinaryIO, path: str, expected_size: int) -> None:
    written = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(IO_CHUNK)
            if not chunk:
                break
            out.write(chunk)
            written += len(chunk)
    if written != expected_size:
        raise RuntimeError(f"size changed while reading {path}: expected {expected_size}, got {written}")
    pad = (-expected_size) % 512
    if pad:
        out.write(b"\x00" * pad)


def _path_excluded(norm_rel: str, prefixes: tuple[str, ...]) -> bool:
    for p in prefixes:
        if norm_rel == p or norm_rel.startswith(p + "/"):
            return True
    return False


def _verify_tmp_apfs_compression(tmp_dir: str) -> None:
    """Fail fast if tmp_dir filesystem cannot produce LZVN decmpfs via ditto."""
    src = os.path.join(tmp_dir, ".probe_src")
    dst = os.path.join(tmp_dir, ".probe_dst")
    try:
        with open(src, "wb") as f:
            f.write(b"A" * 32768)
        res = subprocess.run(
            ["/usr/bin/ditto", "--hfsCompression", "--nopreserveHFSCompression", "--noclone", src, dst],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if res.returncode != 0 or not os.path.exists(dst):
            raise RuntimeError(f"ditto --hfsCompression preflight failed: {res.stderr.strip()}")
        st = os.lstat(dst)
        if (getattr(st, "st_flags", 0) & UF_COMPRESSED) == 0:
            raise RuntimeError(
                f"Temp directory {tmp_dir} does not support APFS UF_COMPRESSED; "
                "pass an APFS directory via --tmp-root"
            )
    finally:
        for p in (src, dst):
            try:
                os.unlink(p)
            except OSError:
                pass


@dataclass
class PreparedFile:
    rel_path: str
    src_path: str
    st: os.stat_result
    mode: str | None = None          # None, "inline", or "rsrc"
    ctype: int = 0
    decmpfs_xattr: bytes | None = None
    rsrc_path: str | None = None
    rsrc_size: int = 0
    temp_path: str | None = None
    ditto_failed: bool = False


def _inspect_compressed(
    candidate_path: str,
    src_st: os.stat_result,
    rel_path: str,
    src_path: str,
    temp_path: str | None,
) -> PreparedFile:
    dst_st = os.lstat(candidate_path)
    if (getattr(dst_st, "st_flags", 0) & UF_COMPRESSED) == 0:
        return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)
    # Compare against uncompressed 4 KiB APFS blocks (in 512-byte units) so sparse
    # host files do not falsely reject compression and expand on the iPad.
    target_uncomp_blocks = ((src_st.st_size + 4095) // 4096) * 8
    if dst_st.st_blocks >= target_uncomp_blocks:
        return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)

    xattr = _getxattr(candidate_path, b"com.apple.decmpfs", XATTR_NOFOLLOW | XATTR_SHOWCOMPRESSION)
    if not xattr or len(xattr) < 16:
        return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)
    magic, ctype, lsize = struct.unpack_from("<IIQ", xattr, 0)
    if magic != DECMPFS_MAGIC or lsize != src_st.st_size:
        return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)

    if ctype in INLINE_TYPES:
        if 16 < len(xattr) <= DECMPFS_MAX_INLINE and len(xattr) < src_st.st_size:
            return PreparedFile(
                rel_path=rel_path,
                src_path=src_path,
                st=src_st,
                mode="inline",
                ctype=ctype,
                decmpfs_xattr=xattr,
                temp_path=temp_path,
            )
        return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)

    if ctype in RSRC_TYPES:
        if len(xattr) != 16:
            return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)
        rsrc_path = candidate_path + "/..namedfork/rsrc"
        try:
            rsrc_size = os.stat(rsrc_path).st_size
        except OSError:
            return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)
        if 0 < rsrc_size < src_st.st_size:
            return PreparedFile(
                rel_path=rel_path,
                src_path=src_path,
                st=src_st,
                mode="rsrc",
                ctype=ctype,
                decmpfs_xattr=xattr,
                rsrc_path=rsrc_path,
                rsrc_size=rsrc_size,
                temp_path=temp_path,
            )

    return PreparedFile(rel_path, src_path, src_st, temp_path=temp_path)


def _prepare_regular(
    rel_path: str,
    src_path: str,
    st: os.stat_result,
    tmp_dir: str,
    idx: int,
    allow_compress: bool,
    min_size: int,
    exclude_prefixes: tuple[str, ...],
) -> PreparedFile:
    if not allow_compress:
        return PreparedFile(rel_path, src_path, st)
    if st.st_nlink != 1 or st.st_size < min_size:
        return PreparedFile(rel_path, src_path, st)
    if (st.st_mode & 0o6000) != 0:
        return PreparedFile(rel_path, src_path, st)
    flags = getattr(st, "st_flags", 0)
    if (flags & ~ALLOWED_COMPRESS_FLAGS) != 0:
        return PreparedFile(rel_path, src_path, st)
    norm = rel_path[2:] if rel_path.startswith("./") else rel_path.lstrip("/")
    if len(os.fsencode(norm)) > MAX_COMPRESS_REL_PATH_BYTES:
        return PreparedFile(rel_path, src_path, st)
    if _path_excluded(norm, exclude_prefixes):
        return PreparedFile(rel_path, src_path, st)
    if _has_user_resource_fork(src_path):
        return PreparedFile(rel_path, src_path, st)

    # Reuse already-compressed source files only if already in a probed LZVN type (7 or 8);
    # macOS-only codecs (e.g. type 14 LZBitmap) fall through to ditto transcoding below.
    if flags & UF_COMPRESSED:
        reused = _inspect_compressed(src_path, st, rel_path, src_path, temp_path=None)
        if reused.mode is not None:
            return reused

    tmp_path = os.path.join(tmp_dir, f"f_{idx}")
    try:
        res = subprocess.run(
            [
                "/usr/bin/ditto",
                "--hfsCompression",
                "--nopreserveHFSCompression",
                "--noclone",
                src_path,
                tmp_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if res.returncode != 0 or not os.path.exists(tmp_path):
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            return PreparedFile(rel_path, src_path, st, ditto_failed=True)
        return _inspect_compressed(tmp_path, st, rel_path, src_path, temp_path=tmp_path)
    except OSError:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return PreparedFile(rel_path, src_path, st, ditto_failed=True)


def _write_prepared_regular(out: BinaryIO, pf: PreparedFile) -> tuple[int, int, int, int, int, int]:
    """Write PreparedFile to tar.

    Returns (compressed, type7, type8, logical_bytes, payload_bytes, cleanup_errs).
    """
    cleanup_errs = 0
    cleaned = False

    def _cleanup_temp() -> None:
        nonlocal cleanup_errs, cleaned
        if cleaned:
            return
        cleaned = True
        if pf.temp_path and os.path.exists(pf.temp_path):
            try:
                os.unlink(pf.temp_path)
            except OSError:
                cleanup_errs += 1

    try:
        if pf.mode == "inline" and pf.decmpfs_xattr is not None:
            payload = pf.decmpfs_xattr
            _write_entry_header(
                out,
                pf.rel_path,
                pf.st,
                b"0",
                len(payload),
                extra_pax={
                    "MACOSONIPAD.decmpfs.v": "1",
                    "MACOSONIPAD.decmpfs.mode": "inline",
                    "MACOSONIPAD.decmpfs.lsize": str(pf.st.st_size),
                },
            )
            out.write(payload)
            pad = (-len(payload)) % 512
            if pad:
                out.write(b"\x00" * pad)
            _cleanup_temp()
            return 1, 1 if pf.ctype == 7 else 0, 0, pf.st.st_size, len(payload), cleanup_errs

        if pf.mode == "rsrc" and pf.decmpfs_xattr is not None and pf.rsrc_path is not None:
            _write_entry_header(
                out,
                pf.rel_path,
                pf.st,
                b"0",
                pf.rsrc_size,
                extra_pax={
                    "MACOSONIPAD.decmpfs.v": "1",
                    "MACOSONIPAD.decmpfs.mode": "rsrc",
                    "MACOSONIPAD.decmpfs.hdr": pf.decmpfs_xattr.hex(),
                    "MACOSONIPAD.decmpfs.lsize": str(pf.st.st_size),
                },
            )
            _stream_file(out, pf.rsrc_path, pf.rsrc_size)
            _cleanup_temp()
            return 1, 0, 1 if pf.ctype == 8 else 0, pf.st.st_size, pf.rsrc_size, cleanup_errs

        _write_entry_header(out, pf.rel_path, pf.st, b"0", pf.st.st_size)
        _stream_file(out, pf.src_path, pf.st.st_size)
        _cleanup_temp()
        return 0, 0, 0, pf.st.st_size, pf.st.st_size, cleanup_errs
    finally:
        _cleanup_temp()


def _raise_walk_error(err: OSError) -> None:
    raise err


def pack_directory(
    src_dir: Path,
    out_tar: Path,
    compress: bool,
    workers: int,
    min_size: int,
    exclude_prefixes: tuple[str, ...],
    tmp_root: Path | None = None,
) -> None:
    if not src_dir.is_dir():
        raise RuntimeError(f"Source directory does not exist: {src_dir}")
    src_resolved = src_dir.resolve()
    out_resolved = out_tar.resolve()
    if out_resolved == src_resolved or src_resolved in out_resolved.parents:
        raise RuntimeError(f"Output tar {out_tar} must not be inside source directory {src_dir}")
    if tmp_root is not None:
        tmp_resolved = tmp_root.resolve()
        if tmp_resolved == src_resolved or src_resolved in tmp_resolved.parents:
            raise RuntimeError(f"--tmp-root {tmp_root} must not be inside source directory {src_dir}")
    root = str(src_resolved)
    hardlinks: dict[tuple[int, int], str] = {}
    total_regular = 0
    total_compressed = 0
    total_t7 = 0
    total_t8 = 0
    ditto_failures = 0
    cleanup_failures = 0
    skipped_special = 0
    logical_bytes = 0
    payload_bytes = 0

    tmp_dir = tempfile.mkdtemp(
        prefix="macosonipad_decmpfs_",
        dir=str(tmp_root) if tmp_root is not None else None,
    )
    part_path: Path | None = None
    published = False
    try:
        if compress:
            _verify_tmp_apfs_compression(tmp_dir)

        out_tar.parent.mkdir(parents=True, exist_ok=True)
        part_fd, part_name = tempfile.mkstemp(
            prefix=f".{out_tar.name}.",
            suffix=".part",
            dir=str(out_tar.parent),
        )
        part_path = Path(part_name)
        with os.fdopen(part_fd, "wb", buffering=IO_CHUNK) as out:
            if compress:
                _write_pax_block(
                    out,
                    b"g",
                    b"PaxHeaders.0/macosonipad-decmpfs",
                    {
                        "MACOSONIPAD.decmpfs.archive": "1",
                        "MACOSONIPAD.decmpfs.archive_id": secrets.token_hex(16),
                    },
                )

            max_window = max(4, workers * 2)
            with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
                pending: deque[tuple[Future[PreparedFile], int]] = deque()
                pending_bytes = 0
                file_idx = 0

                def consume_one() -> None:
                    nonlocal total_compressed, total_t7, total_t8, ditto_failures
                    nonlocal cleanup_failures, logical_bytes, payload_bytes, pending_bytes
                    fut, fsize = pending.popleft()
                    pending_bytes -= fsize
                    pf = fut.result()
                    if pf.ditto_failed:
                        ditto_failures += 1
                    c, t7, t8, lb, pb, cerr = _write_prepared_regular(out, pf)
                    total_compressed += c
                    total_t7 += t7
                    total_t8 += t8
                    logical_bytes += lb
                    payload_bytes += pb
                    cleanup_failures += cerr

                def drain_all() -> None:
                    while pending:
                        consume_one()

                for dirpath, dirnames, filenames in os.walk(
                    root, topdown=True, followlinks=False, onerror=_raise_walk_error
                ):
                    dirnames.sort()
                    filenames.sort()
                    rel_dir = os.path.relpath(dirpath, root)
                    if rel_dir != ".":
                        drain_all()
                        dst = os.lstat(dirpath)
                        _write_entry_header(out, "./" + rel_dir, dst, b"5", 0)

                    real_dirnames: list[str] = []
                    for dname in dirnames:
                        dpath = os.path.join(dirpath, dname)
                        dst = os.lstat(dpath)
                        if stat.S_ISLNK(dst.st_mode):
                            drain_all()
                            rel = "./" + (dname if rel_dir == "." else f"{rel_dir}/{dname}")
                            _write_entry_header(out, rel, dst, b"2", 0, link_target=os.readlink(dpath))
                        else:
                            real_dirnames.append(dname)
                    dirnames[:] = real_dirnames

                    for fname in filenames:
                        fpath = os.path.join(dirpath, fname)
                        rel = "./" + (fname if rel_dir == "." else f"{rel_dir}/{fname}")
                        fst = os.lstat(fpath)

                        if stat.S_ISLNK(fst.st_mode):
                            drain_all()
                            _write_entry_header(out, rel, fst, b"2", 0, link_target=os.readlink(fpath))
                            continue

                        if not stat.S_ISREG(fst.st_mode):
                            skipped_special += 1
                            continue

                        if fst.st_nlink > 1:
                            key = (fst.st_dev, fst.st_ino)
                            prev = hardlinks.get(key)
                            if prev is not None:
                                drain_all()
                                _write_entry_header(out, rel, fst, b"1", 0, link_target=prev)
                                continue
                            hardlinks[key] = rel
                            drain_all()
                            total_regular += 1
                            pf = PreparedFile(rel, fpath, fst)
                            c, t7, t8, lb, pb, cerr = _write_prepared_regular(out, pf)
                            total_compressed += c
                            total_t7 += t7
                            total_t8 += t8
                            logical_bytes += lb
                            payload_bytes += pb
                            cleanup_failures += cerr
                            continue

                        while pending and (
                            len(pending) >= max_window
                            or (pending_bytes + fst.st_size) > MAX_PENDING_BYTES
                        ):
                            consume_one()

                        total_regular += 1
                        file_idx += 1
                        fut = pool.submit(
                            _prepare_regular,
                            rel,
                            fpath,
                            fst,
                            tmp_dir,
                            file_idx,
                            compress,
                            min_size,
                            exclude_prefixes,
                        )
                        pending.append((fut, fst.st_size))
                        pending_bytes += fst.st_size

                drain_all()

            out.write(b"\x00" * 1024)
        if total_regular == 0:
            raise RuntimeError(f"Refusing to publish empty archive from {src_dir} (0 regular files)")
        if os.geteuid() == 0:
            sudo_uid = os.environ.get("SUDO_UID")
            sudo_gid = os.environ.get("SUDO_GID")
            if sudo_uid and sudo_gid:
                try:
                    os.chown(part_path, int(sudo_uid), int(sudo_gid))
                except (ValueError, OSError) as e:
                    print(
                        f"[pack_decmpfs_tar] warning: could not restore archive ownership "
                        f"to {sudo_uid}:{sudo_gid}: {e}",
                        file=sys.stderr,
                    )
        os.chmod(part_path, 0o644)
        os.replace(part_path, out_tar)
        published = True
    finally:
        if not published and part_path is not None:
            try:
                part_path.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            shutil.rmtree(tmp_dir)
        except OSError as e:
            print(f"[pack_decmpfs_tar] warning: temp cleanup failed for {tmp_dir}: {e}", file=sys.stderr)

    gb = 1000**3
    saved = max(0, logical_bytes - payload_bytes)
    print(
        f"[pack_decmpfs_tar] packed {total_regular} regular files "
        f"({total_compressed} APFS-compressed: type7={total_t7} type8={total_t8}, "
        f"logical {logical_bytes / gb:.2f} GB -> payload {payload_bytes / gb:.2f} GB, "
        f"saved {saved / gb:.2f} GB)",
        flush=True,
    )
    if compress and total_compressed == 0:
        print(
            "[pack_decmpfs_tar] warning: compression enabled but 0 files compressed",
            file=sys.stderr,
        )
    if ditto_failures or cleanup_failures or skipped_special:
        print(
            f"[pack_decmpfs_tar] notes: ditto_fallbacks={ditto_failures}, "
            f"cleanup_errors={cleanup_failures}, skipped_special={skipped_special}",
            file=sys.stderr,
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="Pack staged rootfs into PAX tar with optional APFS decmpfs")
    ap.add_argument("--check-archive", type=Path, default=None, help="Inspect tar and print compressed or plain")
    ap.add_argument("src_dir", type=Path, nargs="?")
    ap.add_argument("out_tar", type=Path, nargs="?")
    ap.add_argument("--workers", type=int, default=min(8, os.cpu_count() or 4))
    ap.add_argument("--min-size", type=int, default=16384)
    ap.add_argument("--tmp-root", type=Path, default=None, help="APFS directory for temporary compressed copies")
    ap.add_argument("--no-compress", action="store_true")
    ap.add_argument(
        "--exclude-compress-prefix",
        action="append",
        default=None,
        help="Additional relative directory/file prefix to leave uncompressed (repeatable; appended to built-in early-boot exclusions)",
    )
    ap.add_argument(
        "--replace-default-excludes",
        action="store_true",
        help="Replace built-in early-boot exclusions instead of appending --exclude-compress-prefix to them",
    )
    args = ap.parse_args()

    if args.check_archive is not None:
        try:
            print("compressed" if inspect_decmpfs_archive(args.check_archive) else "plain")
            return
        except (OSError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            raise SystemExit(2)

    if args.src_dir is None or args.out_tar is None:
        ap.error("src_dir and out_tar are required unless --check-archive is given")

    base_prefixes = () if args.replace_default_excludes else DEFAULT_EXCLUDE_PREFIXES
    extra_prefixes = tuple(args.exclude_compress_prefix or ())
    seen_prefixes: set[str] = set()
    prefix_list: list[str] = []
    for p in (*base_prefixes, *extra_prefixes):
        norm = p.strip("/")
        if norm and norm not in seen_prefixes:
            seen_prefixes.add(norm)
            prefix_list.append(norm)
    prefixes = tuple(prefix_list)
    pack_directory(
        src_dir=args.src_dir,
        out_tar=args.out_tar,
        compress=not args.no_compress,
        workers=args.workers,
        min_size=args.min_size,
        exclude_prefixes=prefixes,
        tmp_root=args.tmp_root,
    )


if __name__ == "__main__":
    main()
