"""Hardware board registry + declarative release profile resolver for all 20 usbliter8 iPads.

Separates immutable silicon/hardware facts (BOARDS) from software release pairings
(profiles/releases.json + optional RELEASE_PROFILE / IPAD_BUILD / MAC_BUILD env overrides),
so adding a future macOS/iPadOS release only requires adding one profile entry in
profiles/releases.json (zero per-board edits).

Primary target: A12Z (`j417` — iPad Pro 11" 2nd gen Wi-Fi).
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
RELEASES_JSON = REPO_ROOT / "profiles" / "releases.json"


@dataclass(frozen=True)
class BoardSpec:
    board: str            # CLI key, e.g. "j417", "j317x", "j210", "j171a", "j181"
    product: str          # e.g. "iPad8,9"
    name: str             # Human-readable model name
    soc: str              # "A12Z", "A12X", "A12", "A13"
    chip_id: str          # "0x8027", "0x8020", "0x8030"
    board_id: str         # Hex ApBoardID
    family: str           # IPSW family key in profiles/releases.json ("a12z", "a12x", "a12_spring2019", "a12_102", "a13")
    iboot_tag: str        # Filename stem for iBSS.<tag>.raw / iBEC.<tag>.raw
    dt_tag: str           # Filename stem for DeviceTree.<tag>.bin
    gfx_fw: str           # Relative path under extracted IPSW dir, e.g. Firmware/agx/armfw_g11g.im4p
    sio_fw: str           # Relative path under extracted IPSW dir
    metal_plugin: str     # "AGXMetalA12" or "AGXMetalA13"
    connector: str        # "USB-C" or "Lightning"
    ram_gb: int
    aop_fw: str = ""      # Optional relative path under extracted IPSW dir
    isp_fw: str = ""
    ave_fw: str = ""
    ane_fw: str = ""


# Pure hardware facts — zero build numbers, zero CDN URLs, zero versioned folder paths!
BOARDS: dict[str, BoardSpec] = {
    # --- A12Z (PRIMARY TARGET, T8027, USB-C) ---
    "j417":  BoardSpec("j417",  "iPad8,9",  'iPad Pro 11" (2nd gen, Wi-Fi)',          "A12Z", "0x8027", "0x3C", "a12z", "j417",    "j417ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j4x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus_release.im4p"),
    "j418":  BoardSpec("j418",  "iPad8,10", 'iPad Pro 11" (2nd gen, Cellular)',       "A12Z", "0x8027", "0x3E", "a12z", "j417",    "j418ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j4x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus_release.im4p"),
    "j420":  BoardSpec("j420",  "iPad8,11", 'iPad Pro 12.9" (4th gen, Wi-Fi)',        "A12Z", "0x8027", "0x38", "a12z", "j420",    "j420ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j4x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus_release.im4p"),
    "j421":  BoardSpec("j421",  "iPad8,12", 'iPad Pro 12.9" (4th gen, Cellular)',     "A12Z", "0x8027", "0x3A", "a12z", "j420",    "j421ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j4x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus_release.im4p"),
    # --- A12X (T8027, USB-C; pairs with A12Z kernelcache via kernel_from_family) ---
    "j317":  BoardSpec("j317",  "iPad8,1",  'iPad Pro 11" (1st gen, Wi-Fi)',          "A12X", "0x8027", "0x0C", "a12x", "j317",    "j317ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     4, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j317x": BoardSpec("j317x", "iPad8,2",  'iPad Pro 11" (1st gen, Wi-Fi, 1TB/6GB)', "A12X", "0x8027", "0x1C", "a12x", "j317x",   "j317xap", "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j318":  BoardSpec("j318",  "iPad8,3",  'iPad Pro 11" (1st gen, Cellular)',       "A12X", "0x8027", "0x0E", "a12x", "j317",    "j318ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     4, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j318x": BoardSpec("j318x", "iPad8,4",  'iPad Pro 11" (1st gen, Cellular, 1TB)',   "A12X", "0x8027", "0x1E", "a12x", "j317x",   "j318xap", "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j320":  BoardSpec("j320",  "iPad8,5",  'iPad Pro 12.9" (3rd gen, Wi-Fi)',        "A12X", "0x8027", "0x08", "a12x", "j320",    "j320ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     4, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j320x": BoardSpec("j320x", "iPad8,6",  'iPad Pro 12.9" (3rd gen, Wi-Fi, 1TB)',   "A12X", "0x8027", "0x18", "a12x", "j320x",   "j320xap", "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j321":  BoardSpec("j321",  "iPad8,7",  'iPad Pro 12.9" (3rd gen, Cellular)',     "A12X", "0x8027", "0x0A", "a12x", "j320",    "j321ap",  "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     4, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    "j321x": BoardSpec("j321x", "iPad8,8",  'iPad Pro 12.9" (3rd gen, Cellular, 1TB)', "A12X", "0x8027", "0x1A", "a12x", "j320x",   "j321xap", "Firmware/agx/armfw_g11g.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "USB-C",     6, "Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p", "Firmware/isp_bni/adc-petra-j3x.im4p", "Firmware/ave/AppleAVE2FW_H11G.im4p", "Firmware/ane/h11_ane_fw_pontus.im4p"),
    # --- A12 (T8020, Lightning) ---
    "j210":  BoardSpec("j210",  "iPad11,1", "iPad mini (5th gen, Wi-Fi)",             "A12",  "0x8020", "0x14", "a12_spring2019", "j210",    "j210ap",  "Firmware/agx/armfw_g11p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "Lightning", 3),
    "j211":  BoardSpec("j211",  "iPad11,2", "iPad mini (5th gen, Cellular)",          "A12",  "0x8020", "0x16", "a12_spring2019", "j210",    "j211ap",  "Firmware/agx/armfw_g11p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "Lightning", 3),
    "j217":  BoardSpec("j217",  "iPad11,3", "iPad Air (3rd gen, Wi-Fi)",              "A12",  "0x8020", "0x1C", "a12_spring2019", "j217",    "j217ap",  "Firmware/agx/armfw_g11p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "Lightning", 3),
    "j218":  BoardSpec("j218",  "iPad11,4", "iPad Air (3rd gen, Cellular)",           "A12",  "0x8020", "0x1E", "a12_spring2019", "j217",    "j218ap",  "Firmware/agx/armfw_g11p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "Lightning", 3),
    "j171a": BoardSpec("j171a", "iPad11,6", 'iPad 10.2" (8th gen, Wi-Fi)',            "A12",  "0x8020", "0x24", "a12_102",        "ipad11b", "j171aap", "Firmware/agx/armfw_g11p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "Lightning", 3),
    "j172a": BoardSpec("j172a", "iPad11,7", 'iPad 10.2" (8th gen, Cellular)',         "A12",  "0x8020", "0x26", "a12_102",        "ipad11b", "j172aap", "Firmware/agx/armfw_g11p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA12", "Lightning", 3),
    # --- A13 (T8030, Lightning) ---
    "j181":  BoardSpec("j181",  "iPad12,1", 'iPad 10.2" (9th gen, Wi-Fi)',            "A13",  "0x8030", "0x18", "a13", "ipad12p", "j181ap", "Firmware/agx/armfw_g12p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA13", "Lightning", 3),
    "j182":  BoardSpec("j182",  "iPad12,2", 'iPad 10.2" (9th gen, Cellular)',         "A13",  "0x8030", "0x1A", "a13", "ipad12p", "j182ap", "Firmware/agx/armfw_g12p.im4p", "Firmware/SmartIOFirmware_ASCv2.im4p", "AGXMetalA13", "Lightning", 3),
}


def load_release_profile(profile_name: str | None = None) -> tuple[str, dict[str, Any]]:
    data = json.loads(RELEASES_JSON.read_text())
    name = profile_name or os.environ.get("RELEASE_PROFILE") or data["default_profile"]
    profiles = data["profiles"]
    if name not in profiles:
        raise KeyError(f"Unknown release profile '{name}'. Available: {', '.join(sorted(profiles))}")
    return name, profiles[name]


def _family_build(fam_cfg: dict[str, Any], family: str) -> str:
    if family in ("a12z", "a13") and os.environ.get("IPAD_BUILD"):
        return os.environ["IPAD_BUILD"]
    if family in ("a12x", "a12_spring2019", "a12_102") and os.environ.get("LEGACY_IPAD_BUILD"):
        return os.environ["LEGACY_IPAD_BUILD"]
    return fam_cfg["build"]


def _find_extracted_subdir(parent: Path, build: str) -> Path:
    if parent.is_dir():
        matches = sorted(p for p in parent.glob(f"{build}__*") if p.is_dir() and not p.name.startswith("._"))
        if matches:
            return matches[0]
        for p in sorted(parent.iterdir()):
            if p.is_dir() and (p / "BuildManifest.plist").is_file():
                return p
    return parent / f"{build}__extracted"


def _resolve_kernel_path(fw: Path, profile: dict[str, Any], family: str) -> Path:
    fam_cfg = profile["families"][family]
    if "kernel_from_family" in fam_cfg:
        return _resolve_kernel_path(fw, profile, fam_cfg["kernel_from_family"])
    build = _family_build(fam_cfg, family)
    candidates = fam_cfg.get("kernel_candidates", [])
    for pat in candidates:
        rel = pat.format(build=build)
        hits = sorted(p for p in fw.glob(rel) if p.is_file() and not p.name.startswith("._"))
        if hits:
            return hits[0]
    # Fallback to first pattern expanded literally (for helpful error messages)
    first = candidates[0].format(build=build).replace("*", "") if candidates else f"dec/{family}_{build}/kernelcache"
    return fw / first


def get_board(board: str) -> BoardSpec:
    key = board.lower().removesuffix("ap")
    if key not in BOARDS:
        raise KeyError(f"Unknown board '{board}'. Supported: {', '.join(sorted(BOARDS))}")
    return BOARDS[key]


def _parse_hex_id(val: int | str) -> int:
    if isinstance(val, int):
        return val
    s = val.strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    return int(s, 16)


def detect_board_by_ids(chip_id: int | str, board_id: int | str) -> BoardSpec:
    """Resolve an Apple CPID + BDID pair (e.g. 0x8027 + 0x3C) to its exact BoardSpec."""
    want_cpid = _parse_hex_id(chip_id)
    want_bdid = _parse_hex_id(board_id)
    for spec in BOARDS.values():
        if _parse_hex_id(spec.chip_id) == want_cpid and _parse_hex_id(spec.board_id) == want_bdid:
            return spec
    raise KeyError(
        f"Unsupported device CPID=0x{want_cpid:04X} BDID=0x{want_bdid:02X}. "
        f"Supported boards: {', '.join(sorted(BOARDS))}"
    )


def detect_board_by_product(product: str) -> BoardSpec:
    """Resolve an Apple product string (e.g. 'iPad8,11') or hardware model ('J420AP') to BoardSpec."""
    low = product.strip().lower()
    if low.removesuffix("ap") in BOARDS:
        return BOARDS[low.removesuffix("ap")]
    for spec in BOARDS.values():
        if spec.product.lower() == low or spec.dt_tag.lower() == low:
            return spec
    raise KeyError(f"Unknown product/model '{product}'. Supported: {', '.join(sorted(BOARDS))}")


def detect_connected_board() -> tuple[BoardSpec, str] | None:
    """Passively auto-detect a connected supported iPad without disrupting DFU/RP2350 state.

    1. Reads passive IORegistry USB serial strings (`CPID:XXXX ... BDID:XX`) for DFU/Recovery devices
       (never opens the USB device or sends control transfers, safe alongside usbliter8/RP2350).
    2. Falls back to `ideviceinfo -k HardwareModel` / `ProductType` for booted iPadOS devices.
    """
    try:
        out = subprocess.check_output(
            ["/usr/sbin/ioreg", "-p", "IOUSB", "-l", "-w", "0"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        for m in re.finditer(r"CPID:([0-9A-Fa-f]+)\s+CPRV:[0-9A-Fa-f]+\s+CPFM:[0-9A-Fa-f]+\s+SCEP:[0-9A-Fa-f]+\s+BDID:([0-9A-Fa-f]+)", out):
            try:
                spec = detect_board_by_ids(m.group(1), m.group(2))
                return spec, f"USB DFU/Recovery (CPID:0x{int(m.group(1), 16):04X} BDID:0x{int(m.group(2), 16):02X})"
            except KeyError:
                continue
    except Exception:
        pass

    for tool, args in (
        ("ideviceinfo", ["-k", "HardwareModel"]),
        ("ideviceinfo", ["-k", "ProductType"]),
    ):
        try:
            val = subprocess.check_output([tool, *args], text=True, stderr=subprocess.DEVNULL, timeout=3).strip()
            if val:
                return detect_board_by_product(val), f"iPadOS USB ({val})"
        except Exception:
            continue
    return None


def resolve_paths(spec: BoardSpec, scratch_dir: Path, profile_name: str | None = None) -> dict[str, Path]:
    _pname, profile = load_release_profile(profile_name)
    fam_cfg = profile["families"][spec.family]
    build = _family_build(fam_cfg, spec.family)
    fw = scratch_dir / "fw"
    dec = fw / "dec" / fam_cfg["dec_subdir"].format(build=build)
    fw_parent = fw / fam_cfg["fw_subdir"].format(build=build)
    manifest_dir = _find_extracted_subdir(fw_parent, build)
    return {
        "ibss": dec / f"iBSS.{spec.iboot_tag}.raw",
        "ibec": dec / f"iBEC.{spec.iboot_tag}.raw",
        "dtree": dec / f"DeviceTree.{spec.dt_tag}.bin",
        "kernel": _resolve_kernel_path(fw, profile, spec.family),
        "gfx_fw": manifest_dir / spec.gfx_fw,
        "sio_fw": manifest_dir / spec.sio_fw,
        "aop_fw": (manifest_dir / spec.aop_fw) if spec.aop_fw else Path(""),
        "isp_fw": (manifest_dir / spec.isp_fw) if spec.isp_fw else Path(""),
        "ave_fw": (manifest_dir / spec.ave_fw) if spec.ave_fw else Path(""),
        "ane_fw": (manifest_dir / spec.ane_fw) if spec.ane_fw else Path(""),
        "manifest_dir": manifest_dir,
    }


def get_family_release(spec: BoardSpec, profile_name: str | None = None) -> dict[str, Any]:
    pname, profile = load_release_profile(profile_name)
    fam = dict(profile["families"][spec.family])
    fam["build"] = _family_build(fam, spec.family)
    fam["profile"] = pname
    fam["macos"] = dict(profile["macos"])
    if os.environ.get("MAC_BUILD"):
        fam["macos"]["build"] = os.environ["MAC_BUILD"]
    return fam


if __name__ == "__main__":
    import sys

    if len(sys.argv) == 2 and sys.argv[1] == "--list":
        pname, prof = load_release_profile()
        print(f"Release profile: {pname} (macOS {prof['macos']['version']} {prof['macos']['build']})")
        for k, s in BOARDS.items():
            fc = prof["families"][s.family]
            kfam = fc.get("kernel_from_family", s.family)
            kb = prof["families"][kfam]["build"]
            print(f"{k:6s} {s.soc:4s} {s.product:8s} {s.chip_id}/{s.board_id} {s.connector:9s} {s.ram_gb}GB  boot={fc['build']} kern={kb}  {s.name}")
    elif len(sys.argv) == 2 and sys.argv[1] == "--a12z":
        for k, s in BOARDS.items():
            if s.soc == "A12Z":
                print(f"{k:6s} {s.product:8s} CPID={s.chip_id} BDID={s.board_id} iboot={s.iboot_tag:4s} dt={s.dt_tag:6s} {s.ram_gb}GB  {s.name}")
    elif len(sys.argv) == 2 and sys.argv[1] == "--detect":
        res = detect_connected_board()
        if res is None:
            sys.exit(1)
        spec, via = res
        print(json.dumps({**spec.__dict__, "detected_via": via}, indent=2))
    elif len(sys.argv) == 2 and sys.argv[1] == "--detect-board":
        res = detect_connected_board()
        if res is None:
            sys.exit(1)
        print(res[0].board)
    elif len(sys.argv) == 4 and sys.argv[1] == "--from-ids":
        print(detect_board_by_ids(sys.argv[2], sys.argv[3]).board)
    elif len(sys.argv) == 3 and sys.argv[1] == "--from-product":
        print(detect_board_by_product(sys.argv[2]).board)
    elif len(sys.argv) == 3:
        spec = get_board(sys.argv[1])
        paths = {k: str(v) for k, v in resolve_paths(spec, Path(sys.argv[2])).items()}
        rel = get_family_release(spec)
        print(json.dumps({**spec.__dict__, "release": rel, **paths}, indent=2))
    else:
        raise SystemExit(
            "Usage: python -m patcher.boards --list | --a12z | --detect | --detect-board | "
            "--from-ids <CPID> <BDID> | --from-product <PRODUCT> | <board> <scratch_dir>"
        )
