#!/usr/bin/env python3
"""Fetch this iPad's Apple baseband activation ticket (WildcardTicket) over USB.

Runs while the iPad is booted in stock iPadOS with Find My iPad temporarily off:
  1. Verifies USB lockdown connection and checks FMiPAccountExists == False.
  2. Briefly deactivates & re-activates iPadOS via Apple's official Tunnel1
     MobileActivationService handshake (albert.apple.com) so iPadOS returns
     immediately to Activated with zero data loss.
  3. Extracts AccountToken.WildcardTicket (raw ASN.1 DER) and writes it with
     mode 0600 to --out (default: $PERSONAL_DIR/activation_ticket).

Never prints raw device identifiers (UDID/IMEI/ICCID/SNUM/ECID) or ticket bytes.
"""
from __future__ import annotations

import argparse
import base64
import os
import plistlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.request import Request, urlopen

DRM_HANDSHAKE_URL = "https://albert.apple.com/deviceservices/drmHandshake"
DEVICE_ACTIVATION_URL = "https://albert.apple.com/deviceservices/deviceActivation"
USER_AGENT = "iOS Device Activator (MobileActivation-1.0)"


def _post_plist(url: str, body: bytes) -> bytes:
    req = Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/x-apple-plist",
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
        },
        method="POST",
    )
    with urlopen(req, timeout=30) as resp:
        return resp.read()


def _post_activation_info(url: str, activation_info_xml: bytes) -> bytes:
    boundary = "----macOSOniPadActivationBoundary7MA4YWxkTrZu0gW"
    parts = [
        f"--{boundary}\r\n".encode(),
        b'Content-Disposition: form-data; name="activation-info"\r\n\r\n',
        activation_info_xml,
        f"\r\n--{boundary}--\r\n".encode(),
    ]
    payload = b"".join(parts)
    req = Request(
        url,
        data=payload,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": USER_AGENT,
            "Accept": "application/xml, text/xml, */*",
        },
        method="POST",
    )
    with urlopen(req, timeout=30) as resp:
        return resp.read()


def _extract_plist_from_xmlui(xml_bytes: bytes) -> dict:
    start = xml_bytes.find(b"<plist")
    end = xml_bytes.rfind(b"</plist>")
    if start < 0 or end < 0:
        raise RuntimeError(
            "Apple activation server did not return an ActivationRecord plist "
            "(device may still be Activated or Find My iPad is enabled)."
        )
    return plistlib.loads(xml_bytes[start : end + len(b"</plist>")])


def _parse_openstep_or_plist(raw: bytes) -> dict:
    try:
        obj = plistlib.loads(raw)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    proc = subprocess.run(
        ["plutil", "-convert", "xml1", "-o", "-", "-"],
        input=raw,
        capture_output=True,
        check=True,
    )
    obj = plistlib.loads(proc.stdout)
    if not isinstance(obj, dict):
        raise RuntimeError("AccountToken did not decode to a dictionary")
    return obj


def _extract_wildcard_ticket(activation_record: dict) -> bytes:
    account_token = activation_record.get("AccountToken")
    if isinstance(account_token, str):
        account_token = base64.b64decode(account_token)
    if not isinstance(account_token, (bytes, bytearray)) or not account_token:
        raise RuntimeError("ActivationRecord is missing AccountToken")
    token_dict = _parse_openstep_or_plist(bytes(account_token))
    wt = token_dict.get("WildcardTicket")
    if isinstance(wt, str):
        wt = base64.b64decode(wt)
    if not isinstance(wt, (bytes, bytearray)):
        raise RuntimeError("AccountToken is missing WildcardTicket")
    der = bytes(wt)
    if len(der) < 64 or len(der) > 2048 or der[0] != 0x30:
        raise RuntimeError(
            f"Unexpected WildcardTicket format (length={len(der)}, first_byte=0x{der[0]:02x})"
            if der else "Empty WildcardTicket"
        )
    return der


def _write_secure(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ticket.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, data)
        os.close(fd)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Destination path for DER activation_ticket (mode 0600)")
    parser.add_argument("--check", action="store_true", help="Only check USB connection & Find My status; do not deactivate")
    parser.add_argument("--force", action="store_true", help="Overwrite existing ticket file")
    args = parser.parse_args()

    if not args.check and not args.force and args.out.is_file() and args.out.stat().st_size >= 64:
        print(f"[cellular-ticket] Existing ticket already present at {args.out} ({args.out.stat().st_size} bytes).")
        return 0

    try:
        from pymobiledevice3.lockdown import create_using_usbmux
        from pymobiledevice3.services.mobile_activation import MobileActivationService
    except ImportError:
        print(
            "Error: pymobiledevice3 is required in the active Python environment.\n"
            "Install it with: pip install pymobiledevice3",
            file=sys.stderr,
        )
        return 1

    try:
        lockdown = create_using_usbmux()
    except Exception as exc:
        print(
            f"Error: Could not connect to an unlocked iPad in iPadOS over USB ({exc}).\n"
            "Make sure the iPad is booted into stock iPadOS, unlocked, and 'Trust This Computer' is accepted.",
            file=sys.stderr,
        )
        return 1

    all_vals = lockdown.all_values or {}
    product = all_vals.get("ProductType", "unknown")
    hw_model = all_vals.get("HardwareModel", "unknown")
    os_ver = all_vals.get("ProductVersion", "unknown")
    act_state = all_vals.get("ActivationState", "unknown")
    has_baseband = bool(all_vals.get("BasebandVersion") or all_vals.get("BasebandChipID"))

    # FMiPAccountExists lives in com.apple.fmip domain on modern iPadOS
    fmip_exists = None
    try:
        fmip_exists = lockdown.get_value(domain="com.apple.fmip", key="FMiPAccountExists")
    except Exception:
        pass
    if fmip_exists is None:
        fmip_exists = all_vals.get("FMiPAccountExists")

    print(
        f"[cellular-ticket] Connected: {product} ({hw_model}), iPadOS {os_ver}, "
        f"ActivationState={act_state}, Baseband={'present' if has_baseband else 'absent'}, "
        f"FindMy={'ON' if fmip_exists else 'OFF' if fmip_exists is False else 'unknown'}"
    )

    if not has_baseband:
        print("Error: Connected iPad does not report cellular baseband hardware.", file=sys.stderr)
        return 1

    if fmip_exists is True:
        print(
            "[cellular-ticket] Find My iPad is currently ON.\n"
            "Please temporarily turn OFF Find My iPad on the iPad:\n"
            "  Settings -> [Your Name] -> Find My -> Find My iPad -> Off\n"
            "Then re-run this step (you can turn Find My iPad back ON right afterward).",
            file=sys.stderr,
        )
        return 2

    if args.check:
        return 0

    mas = MobileActivationService(lockdown)
    record_bytes: bytes | None = None
    deactivated = False

    try:
        if act_state == "Activated":
            print("[cellular-ticket] Temporarily deactivating iPadOS for fresh activation handshake (~3s)...")
            mas.deactivate()
            deactivated = True
            time.sleep(1.5)

        print("[cellular-ticket] Step 1/3: Requesting Tunnel1 session info & DRM handshake...")
        session_req = mas.create_tunnel1_session_info()
        if isinstance(session_req, dict):
            session_req_bytes = plistlib.dumps(session_req)
        else:
            session_req_bytes = bytes(session_req)
        handshake_resp = _post_plist(DRM_HANDSHAKE_URL, session_req_bytes)

        print("[cellular-ticket] Step 2/3: Requesting Tunnel1 activation record from Apple...")
        act_info = mas.create_tunnel1_activation_info(handshake_resp)
        if isinstance(act_info, dict):
            act_info_bytes = plistlib.dumps(act_info)
        else:
            act_info_bytes = bytes(act_info)
        server_xml = _post_activation_info(DEVICE_ACTIVATION_URL, act_info_bytes)

        wrapper = _extract_plist_from_xmlui(server_xml)
        record = wrapper.get("ActivationRecord") if "ActivationRecord" in wrapper else wrapper
        if not isinstance(record, dict):
            raise RuntimeError("Server response did not contain a valid ActivationRecord dictionary")

        ticket_der = _extract_wildcard_ticket(record)
        record_bytes = plistlib.dumps(record)

        print("[cellular-ticket] Step 3/3: Re-activating iPadOS immediately...")
        mas.activate_with_session(record_bytes)
        deactivated = False

        _write_secure(args.out, ticket_der)
        time.sleep(1.0)
        final_state = lockdown.get_value(key="ActivationState")
        print(
            f"[cellular-ticket] Success! Saved {len(ticket_der)}-byte DER ticket to {args.out} (mode 0600). "
            f"iPadOS state: {final_state}."
        )
        return 0
    except Exception as exc:
        print(f"Error: Cellular activation ticket fetch failed: {exc}", file=sys.stderr)
        if deactivated and record_bytes is not None:
            try:
                mas.activate_with_session(record_bytes)
                print("[cellular-ticket] Restored iPadOS activation state after error.", file=sys.stderr)
            except Exception:
                pass
        elif deactivated:
            print(
                "[cellular-ticket] Note: iPadOS was deactivated before the error; unlock the iPad "
                "with Wi-Fi enabled and complete Apple's automatic re-activation prompt.",
                file=sys.stderr,
            )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
