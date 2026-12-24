#!/usr/bin/env python3
"""Inspect or add release profiles in profiles/releases.json via live Apple/ipsw.me APIs.

Usage:
  .venv/bin/python tools/resolve_release.py --check
  .venv/bin/python tools/resolve_release.py --add-profile macos27.4 [--set-default]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from patcher.boards import RELEASES_JSON, load_release_profile
from tools.fetch_kdk import resolve_kdk_asset
from tools.fetch_tss_ticket import discover_latest_signed_ipsw


def main() -> int:
    ap = argparse.ArgumentParser(description="Check newest signed Apple IPSWs or create a new release profile")
    ap.add_argument("--check", action="store_true", help="Query latest signed IPSWs for macOS + all 5 iPad families")
    ap.add_argument("--add-profile", default=None, help="Add/update a named profile in profiles/releases.json from newest signed IPSWs")
    ap.add_argument("--set-default", action="store_true", help="Also set default_profile when used with --add-profile")
    args = ap.parse_args()

    if not args.check and not args.add_profile:
        args.check = True

    ipsw_bin = os.environ.get("IPSW") or shutil.which("ipsw") or "/opt/homebrew/bin/ipsw"
    data = json.loads(RELEASES_JSON.read_text())
    pname, base = load_release_profile()

    mac_dev = base["macos"].get("lookup_device", "VirtualMac2,1")
    mac_ver, mac_bld, mac_url = discover_latest_signed_ipsw(mac_dev, ipsw_bin=ipsw_bin)
    print(f"  macos          ({mac_dev:13s}): {mac_ver:6s} {mac_bld:8s} {mac_url}")
    kdk_url = ""
    try:
        kdk_info = resolve_kdk_asset(mac_bld)
        kdk_url = kdk_info["url"]
        print(f"  kdk            ({kdk_info['match']:13s}): {kdk_info['tag']:8s} {kdk_url}")
    except RuntimeError as e:
        print(f"  kdk            (unavailable  ): {e}")

    new_fams = {}
    for fam_key, fam_cfg in base["families"].items():
        ldev = fam_cfg["lookup_device"]
        ver, bld, url = discover_latest_signed_ipsw(ldev, ipsw_bin=ipsw_bin)
        print(f"  {fam_key:14s} ({ldev:13s}): {ver:6s} {bld:8s} {url}")
        updated = dict(fam_cfg)
        updated["version"] = ver
        updated["build"] = bld
        updated["url"] = url
        new_fams[fam_key] = updated

    if args.add_profile:
        mac_entry = {
            "version": mac_ver,
            "build": mac_bld,
            "lookup_device": mac_dev,
            "url": mac_url,
        }
        if kdk_url:
            mac_entry["kdk_url"] = kdk_url
        new_prof = {
            "description": f"macOS {mac_ver} ({mac_bld}) paired with newest signed iPadOS bases (auto-resolved)",
            "macos": mac_entry,
            "families": new_fams,
        }
        data["profiles"][args.add_profile] = new_prof
        if args.set_default:
            data["default_profile"] = args.add_profile
        RELEASES_JSON.write_text(json.dumps(data, indent=2) + "\n")
        print(f"\n[OK] Wrote profile '{args.add_profile}' -> {RELEASES_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
