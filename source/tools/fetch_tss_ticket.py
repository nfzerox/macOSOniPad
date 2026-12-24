#!/usr/bin/env python3
"""On-demand Apple TSS ApImg4Ticket (IM4M / SHSH2) fetcher using the NEWEST signed IPSW.

Why decoupled from the kernel base?
  Apple closes signing windows for older iPadOS builds (e.g. older builds) whenever
  newer point releases ship. Our patched iBSS/iBEC chain skips signature checks on
  loaded payloads, so ANY currently-signed ApImg4Ticket for your board's (CPID, BDID,
  ECID, ApNonce) works as the IM4M wrapper.

Zero full IPSW downloads:
  1. Queries api.ipsw.me (fallback: `ipsw download ipsw --device <Product> --latest --urls`)
     for the newest currently-signed IPSW for your board.
  2. Partial-zips ONLY `BuildManifest.plist` (~0.5-2 MB) over HTTP Range via `ipsw extract --remote`.
  3. Sends a direct Apple TSS POST (`gs.apple.com/TSS/controller?action=2`) using stdlib Python
     (no idevicerestore / tsschecker required!) and writes the verified raw `IM4M` ticket.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import secrets
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from patcher.boards import get_board

TSS_URLS = (
    "https://gs.apple.com/TSS/controller?action=2",
    "http://gs.apple.com/TSS/controller?action=2",
)
TSS_CLIENT_VERSION = "libauthinstall-1104.0.9"
IPSW_ME_API = "https://api.ipsw.me/v4/device/{product}?type=ipsw"


def discover_latest_signed_ipsw(product: str, ipsw_bin: str = "ipsw") -> tuple[str, str, str]:
    """Return (version, buildid, url) for the newest currently-signed IPSW of `product`."""
    try:
        req = urllib.request.Request(
            IPSW_ME_API.format(product=product),
            headers={"User-Agent": "macOSOniPad/1.0", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for fw in data.get("firmwares", []):
            if fw.get("signed"):
                return str(fw["version"]), str(fw["buildid"]), str(fw["url"])
    except Exception as exc:
        print(f"  [!] api.ipsw.me lookup failed ({exc}); falling back to `ipsw download --latest --urls`...", file=sys.stderr)

    # Fallback: blacktop/ipsw CLI
    out = subprocess.check_output(
        [ipsw_bin, "download", "ipsw", "--device", product, "--latest", "--urls"],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("https://") and line.endswith(".ipsw"):
            # Extract version/build hint from filename if present
            bn = line.rsplit("/", 1)[-1]
            parts = bn.split("_")
            ver = parts[-3] if len(parts) >= 4 else "latest"
            bld = parts[-2] if len(parts) >= 3 else "latest"
            return ver, bld, line
    raise RuntimeError(f"Could not discover a signed IPSW URL for {product}")


def fetch_remote_build_manifest(ipsw_url: str, cache_dir: Path, ipsw_bin: str = "ipsw") -> Path:
    """Fetch ONLY BuildManifest.plist via HTTP Range partial-zip (zero full IPSW download)."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = sorted(p for p in cache_dir.rglob("BuildManifest.plist") if not p.name.startswith("._"))
    if cached:
        return cached[0]

    subprocess.run(
        [ipsw_bin, "extract", "--remote", "--pattern", r"^BuildManifest\.plist$", "-o", str(cache_dir), ipsw_url],
        check=True,
    )
    cached = sorted(p for p in cache_dir.rglob("BuildManifest.plist") if not p.name.startswith("._"))
    if not cached:
        raise FileNotFoundError(f"BuildManifest.plist not found after remote extract from {ipsw_url}")
    return cached[0]


def query_irecovery_device(irecovery_bin: str = "irecovery") -> dict[str, str]:
    """Query connected DFU/Recovery device parameters via `irecovery -q`."""
    out = subprocess.check_output([irecovery_bin, "-q"], text=True, stderr=subprocess.STDOUT)
    info: dict[str, str] = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info


def _apply_restore_rules(entry: dict[str, Any], params: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    out = dict(entry)
    for rule in rules:
        conds = rule.get("Conditions", {})
        ok = True
        for ck, cv in conds.items():
            if ck in ("ApRawProductionMode", "ApCurrentProductionMode"):
                actual = params.get("ApProductionMode")
            elif ck == "ApRawSecurityMode":
                actual = params.get("ApSecurityMode")
            elif ck == "ApRequiresImage4":
                actual = True
            elif ck == "ApDemotionPolicyOverride":
                actual = params.get("DemotionPolicy")
            elif ck == "ApInRomDFU":
                actual = params.get("ApInRomDFU")
            else:
                actual = params.get(ck)
            if not actual or actual != cv:
                ok = False
                break
        if ok:
            for ak, av in rule.get("Actions", {}).items():
                if av != 255:
                    out[ak] = av
    return out


def build_ap_tss_request(
    manifest: dict[str, Any],
    device_class: str,
    ecid: int,
    apnonce: bytes,
    sepnonce: bytes,
    chip_id: int | None = None,
    board_id: int | None = None,
    security_domain: int = 1,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build an Apple TSS XML plist request for an ApImg4Ticket from BuildManifest.plist."""
    ident = None
    for bi in manifest.get("BuildIdentities", []):
        info = bi.get("Info", {})
        if info.get("DeviceClass", "").lower() == device_class.lower():
            if info.get("RestoreBehavior") == "Erase":
                ident = bi
                break
            if ident is None:
                ident = bi
    if ident is None:
        raise LookupError(f"DeviceClass '{device_class}' not found in BuildManifest.plist")

    ap_chip_id = chip_id if chip_id is not None else int(ident["ApChipID"], 0)
    ap_board_id = board_id if board_id is not None else int(ident["ApBoardID"], 0)
    ap_sdom = int(ident.get("ApSecurityDomain", str(security_domain)), 0)

    params: dict[str, Any] = {
        "ApECID": ecid,
        "ApChipID": ap_chip_id,
        "ApBoardID": ap_board_id,
        "ApSecurityDomain": ap_sdom,
        "ApProductionMode": True,
        "ApSecurityMode": True,
        "ApNonce": apnonce,
        "SepNonce": sepnonce,
        "UniqueBuildID": ident["UniqueBuildID"],
    }

    req: dict[str, Any] = {
        "@HostPlatformInfo": "mac",
        "@VersionInfo": TSS_CLIENT_VERSION,
        "@UUID": str(uuid4()).upper(),
        "@ApImg4Ticket": True,
        "@BBTicket": True,
        "ApECID": ecid,
        "ApChipID": ap_chip_id,
        "ApBoardID": ap_board_id,
        "ApSecurityDomain": ap_sdom,
        "ApProductionMode": True,
        "ApSecurityMode": True,
        "ApNonce": apnonce,
        "SepNonce": sepnonce,
        "UniqueBuildID": ident["UniqueBuildID"],
    }

    # Copy required modern iOS/iPadOS Ap,* manifest tags (matching libauthinstall / pymobiledevice3)
    for k in (
        "Ap,OSLongVersion",
        "Ap,OSReleaseType",
        "Ap,ProductType",
        "Ap,ProductMarketingVersion",
        "Ap,SDKPlatform",
        "Ap,SikaFuse",
        "Ap,Target",
        "Ap,TargetType",
        "NeRDEpoch",
    ):
        if k in ident:
            v = ident[k]
            if isinstance(v, str) and v.startswith("0x"):
                v = int(v, 16)
            req[k] = v
    if "NeRDEpoch" in req:
        req["PermitNeRDPivot"] = b""
    if ident.get("Info", {}).get("RequiresUIDMode"):
        req["UID_MODE"] = False
        req.setdefault("Ap,SikaFuse", 0)

    skipped = {"BasebandFirmware", "SE,UpdatePayload", "BaseSystem", "Diags", "Ap,ExclaveOS"}
    for key, entry in ident.get("Manifest", {}).items():
        if key in skipped or key.startswith("Cryptex1,"):
            continue
        info = entry.get("Info")
        if info is None or info.get("IsFTAB"):
            continue
        if "RestoreRequestRules" not in info:
            continue
        tss_entry = {k: v for k, v in entry.items() if k != "Info"}
        rules = info.get("RestoreRequestRules") or []
        if rules:
            tss_entry = _apply_restore_rules(tss_entry, params, rules)
        if entry.get("Trusted", False) and "Digest" not in tss_entry:
            tss_entry["Digest"] = b""
        req[key] = tss_entry

    return req, ident


def send_tss_request(req_plist: dict[str, Any]) -> dict[str, Any]:
    """POST TSS request to Apple's Tatsu Signing Server and return parsed plist response."""
    payload = plistlib.dumps(req_plist, fmt=plistlib.FMT_XML)
    headers = {
        "Cache-Control": "no-cache",
        "Content-type": 'text/xml; charset="utf-8"',
        "User-Agent": "InetURL/1.0",
    }
    last_err: Exception | None = None
    body: bytes | None = None
    for url in TSS_URLS:
        try:
            r = urllib.request.Request(url, data=payload, headers=headers, method="POST")
            with urllib.request.urlopen(r, timeout=20) as resp:
                body = resp.read()
            break
        except Exception as exc:
            last_err = exc
    if body is None:
        raise RuntimeError(f"TSS POST failed: {last_err}")

    if b"MESSAGE=" not in body or b"REQUEST_STRING=" not in body:
        raise RuntimeError(f"Unexpected TSS response: {body[:300]!r}")
    msg = body.split(b"MESSAGE=", 1)[1].split(b"&", 1)[0].decode("utf-8", errors="replace")
    if msg != "SUCCESS":
        status = body.split(b"STATUS=", 1)[1].split(b"&", 1)[0].decode("utf-8", errors="replace") if b"STATUS=" in body else "?"
        raise RuntimeError(f"Apple TSS rejected request (STATUS={status}, MESSAGE={msg})")
    resp_xml = body.split(b"REQUEST_STRING=", 1)[1]
    return plistlib.loads(resp_xml)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Request a live Apple TSS ApImg4Ticket (IM4M) on-demand from the newest signed IPSW"
    )
    ap.add_argument("--board", default=os.environ.get("BOARD", "j417"), help="Board key (default: j417)")
    ap.add_argument("--out", type=Path, required=True, help="Output path for raw apticket.im4m")
    ap.add_argument("--shsh2-out", type=Path, default=None, help="Optional output path to save full .shsh2 plist")
    ap.add_argument("--ecid", default=None, help="Device ECID (hex 0x... or decimal; auto-read from irecovery if omitted)")
    ap.add_argument("--apnonce", default=None, help="Device ApNonce hex (auto-read from irecovery if omitted)")
    ap.add_argument("--sepnonce", default=None, help="Device SepNonce hex (auto-read from irecovery if omitted)")
    ap.add_argument("--ipsw-url", default=None, help="Override donor IPSW URL (default: newest signed via ipsw.me)")
    ap.add_argument("--manifest", type=Path, default=None, help="Use an existing local BuildManifest.plist")
    ap.add_argument("--cache-dir", type=Path, default=None, help="Cache directory for remote BuildManifest.plist")
    ap.add_argument("--dry-test", action="store_true", help="Use random synthetic ECID/nonces to verify live TSS signing without a device")
    args = ap.parse_args()

    spec = get_board(args.board)
    ipsw_bin = os.environ.get("IPSW") or shutil.which("ipsw") or "/opt/homebrew/bin/ipsw"
    irec_bin = os.environ.get("IRECOVERY") or shutil.which("irecovery") or "/opt/homebrew/bin/irecovery"
    from patcher.config import get_scratch_dir

    scratch = get_scratch_dir()

    # 1. Obtain BuildManifest.plist from the NEWEST currently-signed donor IPSW (zero full download!)
    if args.manifest is not None:
        manifest_path = args.manifest
        donor_label = str(manifest_path)
    else:
        if args.ipsw_url:
            ver, bld, url = "custom", "custom", args.ipsw_url
        else:
            ver, bld, url = discover_latest_signed_ipsw(spec.product, ipsw_bin=ipsw_bin)
        donor_label = f"{spec.product} iPadOS {ver} ({bld})"
        print(f"[*] Newest signed TSS donor for {spec.board} ({spec.product}): iPadOS {ver} ({bld})")
        print(f"    URL: {url}")
        cdir = args.cache_dir or (scratch / "tss-manifests" / f"{spec.product}_{bld}")
        manifest_path = fetch_remote_build_manifest(url, cdir, ipsw_bin=ipsw_bin)
        print(f"    Partial-zipped BuildManifest.plist ({manifest_path.stat().st_size:,} B) -> {manifest_path}")

    manifest = plistlib.loads(manifest_path.read_bytes())

    # 2. Obtain device ECID & nonces (live from irecovery, explicit CLI args, or --dry-test)
    chip_id: int | None = int(spec.chip_id, 0)
    board_id: int | None = int(spec.board_id, 0)
    sdom = 1
    if args.dry_test:
        ecid = int.from_bytes(secrets.token_bytes(8), "big") & 0x000FFFFFFFFFFFFF
        apnonce = secrets.token_bytes(32)
        sepnonce = secrets.token_bytes(20)
        print(f"[*] --dry-test synthetic ECID={ecid:#x}, ApNonce={apnonce.hex()[:16]}...")
    elif args.ecid:
        ecid = int(args.ecid, 0)
        apnonce = bytes.fromhex(args.apnonce) if args.apnonce else secrets.token_bytes(32)
        sepnonce = bytes.fromhex(args.sepnonce) if args.sepnonce else secrets.token_bytes(20)
    else:
        print(f"[*] Querying connected Recovery/DFU device via {irec_bin} -q ...")
        dev = query_irecovery_device(irec_bin)
        if "ECID" not in dev:
            raise RuntimeError(f"No ECID returned by irecovery -q (is the iPad in DFU/Recovery?): {dev}")
        ecid = int(dev["ECID"], 0)
        apnonce = bytes.fromhex(dev["NONC"]) if dev.get("NONC") else secrets.token_bytes(32)
        sepnonce = bytes.fromhex(dev["SNON"]) if dev.get("SNON") else secrets.token_bytes(20)
        if "CPID" in dev:
            chip_id = int(dev["CPID"], 0)
        if "BDID" in dev:
            board_id = int(dev["BDID"], 0)
        if "SDOM" in dev:
            sdom = int(dev["SDOM"], 0)
        print(f"    Device: CPID={chip_id:#x} BDID={board_id:#x} ECID={ecid:#x} ApNonce={apnonce.hex()[:16]}...")

    # 3. Send TSS request directly to Apple
    req_plist, ident = build_ap_tss_request(
        manifest,
        device_class=spec.dt_tag,
        ecid=ecid,
        apnonce=apnonce,
        sepnonce=sepnonce,
        chip_id=chip_id,
        board_id=board_id,
        security_domain=sdom,
    )
    print(f"[*] Requesting ApImg4Ticket from Apple TSS ({donor_label}, {spec.dt_tag})...")
    resp = send_tss_request(req_plist)
    ticket = resp.get("ApImg4Ticket")
    if not isinstance(ticket, (bytes, bytearray)) or b"IM4M" not in ticket[:64]:
        raise RuntimeError("TSS response succeeded but did not contain a valid IM4M ApImg4Ticket")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(ticket)
    print(f"[OK] Saved verified ApImg4Ticket ({len(ticket):,} bytes, IM4M valid) -> {args.out}")
    if args.shsh2_out is not None:
        args.shsh2_out.parent.mkdir(parents=True, exist_ok=True)
        args.shsh2_out.write_bytes(plistlib.dumps(resp, fmt=plistlib.FMT_XML))
        print(f"[OK] Saved full .shsh2 plist -> {args.shsh2_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
