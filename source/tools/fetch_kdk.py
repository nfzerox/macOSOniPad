#!/usr/bin/env python3
"""Automatically resolve, download, and expand macOS Kernel Debug Kits (KDK)
from https://github.com/dortania/KdkSupportPkg/releases.

Resolution order for a target macOS build (e.g. target build):
  1. Exact GitHub release tag `<build>` on dortania/KdkSupportPkg
  2. Latest release on the same train prefix (e.g. `26C*`) if the exact point
     release KDK has not been published yet
  3. Optional explicit fallback URL (`--fallback-url`)

Usage:
  .venv/bin/python tools/fetch_kdk.py --resolve <MAC_BUILD>
  .venv/bin/python tools/fetch_kdk.py --ensure <MAC_BUILD> --scratch "$SCRATCH_DIR"
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

DORTANIA_API = "https://api.github.com/repos/dortania/KdkSupportPkg/releases"
USER_AGENT = "macOSOniPad-KDK-Fetcher/1.0"


def _http_json(url: str, timeout: int = 20) -> dict | list | None:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError):
        return None


def _pick_dmg_asset(release: dict) -> dict[str, str] | None:
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        url = asset.get("browser_download_url", "")
        if name.endswith(".dmg") and url:
            return {
                "tag": str(release.get("tag_name", "")),
                "name": name,
                "url": url,
                "size": str(asset.get("size", 0)),
            }
    return None


def resolve_kdk_asset(mac_build: str, fallback_url: str = "") -> dict[str, str]:
    """Resolve the best matching KDK .dmg asset on dortania/KdkSupportPkg."""
    # 1. Exact tag match (fastest single API call)
    rel = _http_json(f"{DORTANIA_API}/tags/{mac_build}")
    if isinstance(rel, dict):
        hit = _pick_dmg_asset(rel)
        if hit:
            hit["match"] = "exact"
            return hit

    # 2. Scan recent releases for exact build or same-major train (e.g. 26C*)
    rels = _http_json(f"{DORTANIA_API}?per_page=40")
    if isinstance(rels, list):
        for r in rels:
            if not isinstance(r, dict):
                continue
            tag = str(r.get("tag_name", ""))
            if tag.upper() == mac_build.upper():
                hit = _pick_dmg_asset(r)
                if hit:
                    hit["match"] = "exact"
                    return hit

        m = re.match(r"^(\d+[A-Za-z])", mac_build)
        if m:
            train = m.group(1).upper()
            for r in rels:
                if not isinstance(r, dict):
                    continue
                tag = str(r.get("tag_name", ""))
                if tag.upper().startswith(train):
                    hit = _pick_dmg_asset(r)
                    if hit:
                        hit["match"] = f"train:{train}"
                        return hit

    # 3. Explicit fallback URL from profiles/releases.json or KDK_URL
    if fallback_url:
        return {
            "tag": mac_build,
            "name": fallback_url.rsplit("/", 1)[-1],
            "url": fallback_url,
            "size": "0",
            "match": "fallback_url",
        }

    raise RuntimeError(f"Could not resolve a KDK .dmg for macOS build {mac_build} on dortania/KdkSupportPkg")


def expand_kdk_dmg(dmg_path: Path, dest_dir: Path) -> Path:
    """Mount KDK .dmg read-only and expand its distribution .pkg into dest_dir without sudo."""
    kdk_root = dest_dir / "KDK.pkg/Payload/System/Library"
    alt_root = dest_dir / "Payload/System/Library"
    for cand in (kdk_root, alt_root):
        if (cand / "Extensions").is_dir():
            return cand

    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    mnt = Path(tempfile.mkdtemp(prefix="macosonipad_kdk_mnt_"))
    try:
        subprocess.run(
            ["hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", str(mnt), str(dmg_path)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        pkgs = sorted(p for p in mnt.glob("*.pkg") if not p.name.startswith("._"))
        if not pkgs:
            pkgs = sorted(p for p in mnt.rglob("*.pkg") if not p.name.startswith("._"))
        if not pkgs:
            raise RuntimeError(f"No .pkg found inside {dmg_path}")
        tmp_dest = dest_dir.with_name(dest_dir.name + ".expanding")
        if tmp_dest.exists():
            shutil.rmtree(tmp_dest)
        subprocess.run(["pkgutil", "--expand-full", str(pkgs[0]), str(tmp_dest)], check=True)
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        tmp_dest.rename(dest_dir)
    finally:
        r = subprocess.run(["diskutil", "eject", str(mnt)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode != 0:
            subprocess.run(["hdiutil", "detach", str(mnt), "-force"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        shutil.rmtree(mnt, ignore_errors=True)

    if not (kdk_root / "Extensions").is_dir():
        # Support flat component pkgs where Payload/ sits directly inside dest_dir
        alt_root = dest_dir / "Payload/System/Library"
        if (alt_root / "Extensions").is_dir():
            return alt_root
        raise RuntimeError(f"Expanded KDK missing Extensions/ at {kdk_root}")
    return kdk_root


def ensure_kdk(mac_build: str, scratch_dir: Path, fallback_url: str = "") -> Path:
    """Return an extracted KDK System/Library path, downloading & expanding if absent."""
    # Check existing local KDK first (supports both distribution KDK.pkg/Payload and flat Payload/)
    kdk_dir = scratch_dir / f"kdk_{mac_build}"
    for kdk_root in (kdk_dir / "KDK.pkg/Payload/System/Library", kdk_dir / "Payload/System/Library"):
        if (kdk_root / "Extensions").is_dir():
            return kdk_root

    sys_kdks = Path("/Library/Developer/KDKs")
    if sys_kdks.is_dir():
        for cand in sorted(sys_kdks.glob(f"KDK_*{mac_build}*.kdk/System/Library"), reverse=True):
            if (cand / "Extensions").is_dir():
                return cand

    # Check if .dmg is already downloaded in scratch/ipsw
    ipsw_dir = scratch_dir / "ipsw"
    ipsw_dir.mkdir(parents=True, exist_ok=True)
    existing_dmgs = sorted(
        p for p in ipsw_dir.glob(f"Kernel_Debug_Kit_*_{mac_build}.dmg")
        if p.is_file() and p.stat().st_size > 100_000_000 and not p.name.startswith("._")
    )
    if existing_dmgs:
        print(f"[fetch_kdk] Expanding cached KDK {existing_dmgs[0]} -> {kdk_dir}...", file=sys.stderr)
        return expand_kdk_dmg(existing_dmgs[0], kdk_dir)

    asset = resolve_kdk_asset(mac_build, fallback_url=fallback_url)
    target_tag = asset["tag"] or mac_build
    # If we fell back to a same-train KDK, check if that train KDK is already extracted
    train_dir = scratch_dir / f"kdk_{target_tag}"
    for train_root in (train_dir / "KDK.pkg/Payload/System/Library", train_dir / "Payload/System/Library"):
        if (train_root / "Extensions").is_dir():
            return train_root

    dmg_path = ipsw_dir / asset["name"]
    print(
        f"[fetch_kdk] Downloading KDK {target_tag} ({asset['match']}) from {asset['url']} -> {dmg_path}...",
        file=sys.stderr,
    )
    subprocess.run(
        ["curl", "-fL", "-C", "-", "--progress-bar", asset["url"], "-o", str(dmg_path)],
        check=True,
    )
    print(f"[fetch_kdk] Expanding KDK -> {train_dir}...", file=sys.stderr)
    return expand_kdk_dmg(dmg_path, train_dir)


def main() -> int:
    ap = argparse.ArgumentParser(description="Resolve or download/extract macOS KDK from dortania/KdkSupportPkg")
    ap.add_argument("--resolve", metavar="BUILD", help="Resolve KDK asset JSON for macOS build (e.g. target build)")
    ap.add_argument("--ensure", metavar="BUILD", help="Ensure KDK is downloaded & expanded; prints System/Library path")
    ap.add_argument("--scratch", default="", help="Scratch directory (default: SCRATCH_DIR or config.env)")
    ap.add_argument("--fallback-url", default="", help="Optional fallback KDK .dmg URL")
    args = ap.parse_args()

    if args.resolve:
        info = resolve_kdk_asset(args.resolve, fallback_url=args.fallback_url)
        print(json.dumps(info, indent=2))
        return 0

    if args.ensure:
        if args.scratch:
            scratch = Path(args.scratch)
        else:
            sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
            from patcher.config import get_scratch_dir
            scratch = get_scratch_dir()
        root = ensure_kdk(args.ensure, scratch, fallback_url=args.fallback_url)
        print(str(root))
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
