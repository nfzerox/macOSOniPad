#!/usr/bin/env bash
# build-bootset.sh - Build and statically verify a complete macOS on iPad boot set.
#
#   scripts/build-bootset.sh [bootset-name]
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
_ENV_SYSTEM_SPEC="${SYSTEM_SPEC:-}"
_ENV_DATA_SPEC="${DATA_SPEC:-}"
_ENV_PREBOOT_SPEC="${PREBOOT_SPEC:-}"
_ENV_VM_SPEC="${VM_SPEC:-}"
_ENV_ROOT_DEV="${ROOT_DEV:-}"
_ENV_BOOT_ARGS="${BOOT_ARGS:-}"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"
[ -n "$_ENV_SYSTEM_SPEC" ] && SYSTEM_SPEC="$_ENV_SYSTEM_SPEC"
[ -n "$_ENV_DATA_SPEC" ] && DATA_SPEC="$_ENV_DATA_SPEC"
[ -n "$_ENV_PREBOOT_SPEC" ] && PREBOOT_SPEC="$_ENV_PREBOOT_SPEC"
[ -n "$_ENV_VM_SPEC" ] && VM_SPEC="$_ENV_VM_SPEC"
if [ -n "$_ENV_ROOT_DEV" ]; then
    ROOT_DEV="$_ENV_ROOT_DEV"
    BOOT_ARGS="${BOOT_ARGS/rd=disk[0-9]*s[0-9]*/$ROOT_DEV}"
fi
[ -n "$_ENV_BOOT_ARGS" ] && BOOT_ARGS="$_ENV_BOOT_ARGS"
export SYSTEM_SPEC DATA_SPEC PREBOOT_SPEC VM_SPEC

if [ -z "${MACOSONIPAD_CELLULAR:-}" ]; then
    case "${BOARD:-}" in
        j418|j421) MACOSONIPAD_CELLULAR="1" ;;
        *) MACOSONIPAD_CELLULAR="0" ;;
    esac
fi
export MACOSONIPAD_CELLULAR

NAME="${1:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
OUT="$REPO/out/boot/$NAME"
mkdir -p "$OUT"

IB="${IPAD_BUILD:?IPAD_BUILD unset}"
MB="${MAC_BUILD:?MAC_BUILD unset}"
DEC_IPAD="$SCRATCH_DIR/fw/dec/ipad_${IB}"
MAC_FW="$SCRATCH_DIR/fw/mac_${MB}/${MB}__MacOS/Firmware"
G9G12_RETAG="$SCRATCH_DIR/retagged_g9g12_${IB}"

echo "[1/5] Building arm64e+arm64 userspace shims, virtual keyboard & host tools..."
make -C "$REPO/shims" all
if [ -d "$REPO/keyboard" ]; then
    make -C "$REPO/keyboard" SCRATCH_DIR="$SCRATCH_DIR" all >/dev/null
fi
if [ -d "$REPO/rotation_control" ]; then
    make -C "$REPO/rotation_control" all >/dev/null
fi
if [ -d "$REPO/flashlight_control" ]; then
    make -C "$REPO/flashlight_control" all >/dev/null
fi
if [ "$MACOSONIPAD_CELLULAR" = "1" ]; then
    make -C "$REPO/shims" j418-cellular >/dev/null
fi

echo "[2/5] Patching iBSS, iBEC, DeviceTree, TrustCache v2, and KernelCache..."
"$PYTHON" - "$REPO" "$SCRATCH_DIR" "$MAC_FW" "$OUT" "$BOARD" "$BOOT_ARGS" "${SYSTEM_SPEC:-}" "${IBSS_FALLBACK_RAW:-}" "${IBEC_FALLBACK_RAW:-}" "$G9G12_RETAG" "${FILLER_IM4M:-}" "${SYSTEM_UUID:-61706673-7575-6964-0000-766F6C756D07}" <<'PY'
import hashlib
import os
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])

from patcher.boards import get_board, resolve_paths
from patcher.devicetree_patch import patch_devicetree_for_macos
from patcher.iboot_patch import patch_iboot
from patcher.kernel_patches import apply_all_kernel_patches
from patcher.trustcache import merge_trustcaches

repo, scratch_dir, mac_fw, out = map(Path, sys.argv[1:5])
board, bootargs, system_spec, ibss_fb, ibec_fb, g9g12_dir, filler_im4m, system_uuid = sys.argv[5:13]

spec = get_board(board)
paths = resolve_paths(spec, scratch_dir)
print(f"  Target: {spec.board} ({spec.product} — {spec.name}, {spec.soc}/{spec.chip_id}, {spec.connector})")

ibss_src = Path(ibss_fb) if ibss_fb and Path(ibss_fb).is_file() else paths["ibss"]
ibec_src = Path(ibec_fb) if ibec_fb and Path(ibec_fb).is_file() else paths["ibec"]
r_ibss = patch_iboot(ibss_src, out / "iBSS.patched.raw")
r_ibec = patch_iboot(ibec_src, out / "iBEC.patched.raw", bootargs=bootargs)
single_bootargs = f"-s {bootargs}" if "-s " not in f"{bootargs} " else bootargs
patch_iboot(ibec_src, out / "iBEC-single.patched.raw", bootargs=single_bootargs)
r_stick = None
try:
    r_stick = patch_iboot(ibss_src, out / "iBSS-stick.patched.raw", bootargs=bootargs, stick_fsboot=True)
except LookupError as exc:
    print(f"  [!] Skipping iBSS-stick.patched.raw ({ibss_src.name} is not 22G100 iBoot-11881: {exc})")
print(
    f"  iBSS ({ibss_src.name}) img4_cb={r_ibss.img4_cb_off:#x}; "
    f"iBEC ({ibec_src.name}) boot-args={r_ibec.bootargs_site_off:#x} -> {r_ibec.bootargs_cave_off:#x} (+ single-user -s); "
    f"iBSS-stick fsboot patches={len(r_stick.stick_fsboot_patches) if r_stick and r_stick.stick_fsboot_patches else 0}"
)

bmh = None
if filler_im4m and Path(filler_im4m).is_file():
    bmh = hashlib.sha384(Path(filler_im4m).read_bytes()).hexdigest().upper()

dt_changes = patch_devicetree_for_macos(
    paths["dtree"],
    out / "devicetree.raw",
    system_spec=system_spec or None,
    data_spec=os.environ.get("DATA_SPEC") or None,
    preboot_spec=os.environ.get("PREBOOT_SPEC") or None,
    vm_spec=os.environ.get("VM_SPEC") or None,
    single_volume=(os.environ.get("MACOSONIPAD_VOLUME_LAYOUT", "split") != "split"),
    enable_aop=(os.environ.get("MACOSONIPAD_ENABLE_AOP", "1") == "1"),
    enable_macaudio=(os.environ.get("MACOSONIPAD_MACAUDIO", "1") == "1"),
    rw_system=(os.environ.get("MACOSONIPAD_RW_SYSTEM", "1") == "1"),
    boot_uuid=system_uuid or None,
    boot_manifest_hash=bmh,
)
for c in dt_changes:
    print(f"  DT: {c}")

tcs = sorted(p for p in mac_fw.glob("*.trustcache") if not p.name.startswith("._"))
# Also merge this release's iPadOS rootfs/firmware trustcaches so Apple-signed dexts/daemons (e.g. DriverKit-AppleBCMWLAN) are trusted
# (kernel_manifest_dir: stage-rootfs.sh transplants the binaries of the release that supplies the kernelcache)
ipad_fw_dir = paths["kernel_manifest_dir"] / "Firmware"
ipad_tcs = sorted(
    p for p in ipad_fw_dir.glob("*.trustcache")
    if not p.name.startswith("._")
) if ipad_fw_dir.is_dir() else []
tcs.extend(p for p in ipad_tcs if p not in tcs)
extras = [
    repo / "out/shims/libagxa12_macos_glue.dylib",
    repo / "out/shims/agx_metal_proxy",
    repo / "out/shims/AGXMetalA12_x86_64",
    repo / "out/shims/absentd",
    repo / "out/shims/apfs_boot_util",
    repo / "out/shims/set_default_audio",
    repo / "out/shims/mt_probe",
    repo / "out/shims/smc_dump",
    repo / "out/shims/hdiutil_shim",
    repo / "out/shims/ipad_buttond",
    repo / "out/shims/ipad_rotated",
    repo / "out/shims/hid_prefs_sync",
    repo / "out/shims/cameracaptured_h10",
    repo / "out/shims/libAppleCVHWA_ipad.dylib",
    repo / "out/shims/AccessoryiAP2Shim",
    repo / "out/shims/awc_enable",
    repo / "out/shims/pencil_pair",
    repo / "out/shims/pencil_hid_bridge",
    repo / "out/shims/kbd_power",
    repo / "out/shims/trackpad_bridge",
    repo / "out/shims/kpatch_cli",
    repo / "out/shims/libbt_btsync.dylib",
    repo / "out/shims/libbtleserver_stub.dylib",
    repo / "out/shims/libbtleserver_stub_bb.dylib",
    repo / "out/shims/libbtleserver_stub_sl.dylib",
    repo / "out/shims/libbtleserver_stub_vv.dylib",
]
for opt_bin in (
    repo / "out/keyboard/Keyboard.app/Contents/MacOS/Keyboard",
    repo / "out/shims/AURotationShading.component/Contents/MacOS/AURotationShading",
    repo / "out/shims/TouchRotateServiceFilter.plugin/Contents/MacOS/TouchRotateServiceFilter",
    repo / "out/shims/WindowServerTransportAllow.feature/Contents/MacOS/WindowServerTransportAllow",
    repo / "out/rotation_control/Rotation Lock.app/Contents/MacOS/RotationLock",
    repo / "out/rotation_control/Rotation Lock.app/Contents/PlugIns/RotationLockControl.appex/Contents/MacOS/RotationLockControl",
    repo / "out/flashlight_control/Flashlight.app/Contents/MacOS/Flashlight",
    repo / "out/flashlight_control/Flashlight.app/Contents/PlugIns/FlashlightControl.appex/Contents/MacOS/FlashlightControl",
):
    if opt_bin.is_file():
        extras.append(opt_bin)
if os.environ.get("MACOSONIPAD_CELLULAR", "0") == "1":
    for cell_bin in (
        repo / "out/shims/basebandd",
        repo / "out/shims/j418_gestalt_shim.dylib",
        repo / "out/shims/Cellular Data.app/Contents/MacOS/CellularControl",
        repo / "out/shims/Cellular Data.app/Contents/PlugIns/CellularControlWidget.appex/Contents/MacOS/CellularControlWidget",
    ):
        if cell_bin.is_file():
            extras.append(cell_bin)
transplanted_dir = scratch_dir / "transplanted"
if transplanted_dir.is_dir():
    for p in sorted(transplanted_dir.iterdir()):
        if p.is_file() and not p.name.startswith("._"):
            extras.append(p)
extra_cdhashes: list[bytes] = []
mb = os.environ.get("MAC_BUILD", "")
cdhash_candidates = [
    scratch_dir / f"dsc_mac_{mb}" / "patched_dsc_cdhashes.txt",
    Path(g9g12_dir) / f"patched_dsc_cdhashes_{mb}.txt",
    Path(g9g12_dir) / "patched_dsc_cdhashes.txt",
]
for cf in cdhash_candidates:
    if cf.is_file():
        for line in cf.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                extra_cdhashes.append(bytes.fromhex(line.split()[0]))
        if extra_cdhashes:
            break
# Rebuilt non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N CDHashes
aot_sc_cdhash_candidates = [
    scratch_dir / f"aot_sc_{mb}" / "aot_sc_cdhashes.txt",
    scratch_dir / "aot_sc_arm83" / "aot_sc_cdhashes.txt",
]
aot_sc_count = 0
for cf in aot_sc_cdhash_candidates:
    if cf.is_file():
        for line in cf.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                h = bytes.fromhex(line.split()[0])
                if len(h) == 20 and h not in extra_cdhashes:
                    extra_cdhashes.append(h)
                    aot_sc_count += 1
        if aot_sc_count:
            break
if g9g12_dir and Path(g9g12_dir).is_dir():
    for p in sorted(Path(g9g12_dir).iterdir()):
        if not p.is_file() or p.name.startswith("._") or p.name.startswith("patched_dsc_cdhashes"):
            continue
        extras.append(p)
if not extra_cdhashes and mb == "26C62":
    # Deterministic SHA-256 cdhashes of tools/patch_dsc.py-patched 26C62 subcaches (.01, .05, .13, .15)
    extra_cdhashes = [
        bytes.fromhex("4e8d6b9160dfdf09eac65523879760fdbb8e4993"),
        bytes.fromhex("1657f5ab7c909af3ac810c24cf5b848106f408ee"),
        bytes.fromhex("e802bda3981317eba4cf4fb4530c02065e0ecfeb"),
        bytes.fromhex("c83d0be971b623edbbeb001cfa9c9bdb7c5688b0"),
    ]
elif not extra_cdhashes and mb == "26C91":
    # Deterministic SHA-256 cdhashes of tools/patch_dsc.py-patched 26C91 subcaches (.01 [47-bit & 43-bit], .07, .13, .15, .17)
    extra_cdhashes = [
        bytes.fromhex("8c136aa7827ea79ba9835a47d96e269f51ab958d"),
        bytes.fromhex("4cb25bead4cad29283a1b1eaa0f6ca945d918adb"),
        bytes.fromhex("760ab1796be46ac66683e30e54d54691626554b5"),
        bytes.fromhex("9d72595b81714a9709eb4077da683b7245368a69"),
        bytes.fromhex("9c044597a68be6ca9bcf292614135a4648165a6d"),
        bytes.fromhex("f64162785fc5f78cd6056ae27221e452957f1827"),
    ]
# Optionally stage & re-sign host Apple CLT debugserver with task_for_pid-allow for remote LLDB
dbg_src = Path("/Library/Developer/CommandLineTools/Library/PrivateFrameworks/LLDB.framework/Versions/A/Resources/debugserver")
dbg_ent = repo / "shims/debugserver.entitlements"
if dbg_src.is_file() and dbg_ent.is_file():
    import shutil, subprocess
    dbg_out = repo / "out/tools/debugserver"
    dbg_out.parent.mkdir(parents=True, exist_ok=True)
    if not dbg_out.is_file() or dbg_ent.stat().st_mtime > dbg_out.stat().st_mtime:
        shutil.copy(dbg_src, dbg_out)
        subprocess.run(
            ["/usr/bin/codesign", "-f", "-s", "-", "--timestamp=none", "--entitlements", str(dbg_ent), str(dbg_out)],
            check=True,
        )
    for arch in ("arm64e", "arm64"):
        res = subprocess.run(
            ["/usr/bin/codesign", f"--arch={arch}", "-dvvv", str(dbg_out)],
            capture_output=True, text=True,
        )
        if res.returncode == 0:
            for line in (res.stderr + "\n" + res.stdout).splitlines():
                if line.startswith("CDHash="):
                    h = bytes.fromhex(line.split("=", 1)[1].strip())
                    if len(h) == 20 and h not in extra_cdhashes:
                        extra_cdhashes.append(h)
                    break
raw_tc, n_cd = merge_trustcaches(
    tcs,
    extra_binaries=extras,
    extra_cdhashes=extra_cdhashes,
    out_path=out / "trustcache.raw",
)
print(
    f"  TrustCache v2: {n_cd} cdhashes ({len(raw_tc)} bytes, "
    f"incl. {len(extras)} custom/transplanted binaries + {len(extra_cdhashes)} patched DSC subcaches)"
)

_gpu_cores = {"A12Z": 8, "A12X": 7, "A12": 4, "A13": 4}.get(spec.soc)
fk = apply_all_kernel_patches(
    paths["kernel"],
    out / "kernelcache.raw",
    single_volume=(os.environ.get("MACOSONIPAD_VOLUME_LAYOUT", "split") != "split"),
    gpu_core_count=_gpu_cores,
    donor_kc=paths.get("kext_donor"),
)
print(f"  KernelCache ({paths['kernel'].name}): {len(fk.patches)} patches applied, corecrypto FIPS={fk.verify_corecrypto_fips()}")
(out / "BOOTARGS.txt").write_text(bootargs + "\n")
(out / "BOOTARGS-single.txt").write_text(single_bootargs + "\n")
(out / "BOARD.txt").write_text(
    f"{spec.board}\n{paths['gfx_fw']}\n{paths['sio_fw']}\n"
    f"{paths['aop_fw'] if spec.aop_fw else ''}\n"
    f"{paths['isp_fw'] if spec.isp_fw else ''}\n"
    f"{paths['ave_fw'] if spec.ave_fw else ''}\n"
    f"{paths['ane_fw'] if spec.ane_fw else ''}\n"
)
PY

echo "[3/5] Wrapping IMG4 components..."
IM4M="$FILLER_IM4M"
if [ ! -s "$IM4M" ]; then
    echo "  [!] No IM4M found at $IM4M — producing IM4P payloads only (run scripts/make-ticket.sh fetch on Day 1 to wrap IMG4s)."
    "$IPSW" img4 im4p create --type ibec "$OUT/iBEC.patched.raw" -o "$OUT/iBEC.im4p"
    "$IPSW" img4 im4p create --type ibec "$OUT/iBEC-single.patched.raw" -o "$OUT/iBEC-single.im4p"
    "$IPSW" img4 im4p create --type rdtr "$OUT/devicetree.raw" -o "$OUT/devicetree.im4p"
    "$IPSW" img4 im4p create --type rtsc "$OUT/trustcache.raw" -o "$OUT/trustcache.im4p"
    "$IPSW" img4 im4p create --type rkrn --compress lzfse_iboot "$OUT/kernelcache.raw" -o "$OUT/kernelcache.im4p"
else
    # Wrap a kernelcache IM4P+IMG4 whose final byte size is never a multiple of 64
    # (iBoot rejects 64-byte-aligned IMG4 kernelcaches) without mutating kernelcache.raw.
    wrap_kc_non64() {
        local ktype="$1" raw_in="$2" out_im4p="$3" out_img4="$4"
        local src="$raw_in" pad_tmp="" tries=0 sz=0
        while :; do
            "$IPSW" img4 im4p create --type "$ktype" --compress lzfse_iboot "$src" -o "$out_im4p"
            "$IPSW" img4 create --im4p "$out_im4p" --im4m "$IM4M" --output "$out_img4"
            sz="$(stat -f%z "$out_img4")"
            [ $((sz % 64)) -ne 0 ] && break
            tries=$((tries + 1))
            if [ "$tries" -gt 8 ]; then
                [ -n "$pad_tmp" ] && rm -f "$pad_tmp"
                echo "Error: $out_img4 remained 64-byte aligned after $tries pad attempts" >&2
                exit 1
            fi
            if [ -z "$pad_tmp" ]; then
                pad_tmp="$(mktemp "${TMPDIR:-/tmp}/kc-pad.XXXXXX.raw")"
                cp "$raw_in" "$pad_tmp"
                src="$pad_tmp"
            fi
            echo "  [!] $(basename "$out_img4") size ($sz) is a multiple of 64 — padding scratch copy (attempt ${tries}) and re-wrapping"
            # The pad must not compress away; a single zero byte can vanish in LZFSE.
            printf 'q7Z.kW2' >> "$pad_tmp"
        done
        [ -n "$pad_tmp" ] && rm -f "$pad_tmp" || true
    }

    "$IPSW" img4 im4p create --type ibec "$OUT/iBEC.patched.raw" -o "$OUT/iBEC.im4p"
    "$IPSW" img4 create --im4p "$OUT/iBEC.im4p" --im4m "$IM4M" --output "$OUT/iBEC.img4"
    "$IPSW" img4 im4p create --type ibec "$OUT/iBEC-single.patched.raw" -o "$OUT/iBEC-single.im4p"
    "$IPSW" img4 create --im4p "$OUT/iBEC-single.im4p" --im4m "$IM4M" --output "$OUT/iBEC-single.img4"
    "$IPSW" img4 im4p create --type rdtr "$OUT/devicetree.raw" -o "$OUT/devicetree.im4p"
    "$IPSW" img4 create --im4p "$OUT/devicetree.im4p" --im4m "$IM4M" --output "$OUT/devicetree.img4"
    "$IPSW" img4 im4p create --type rtsc "$OUT/trustcache.raw" -o "$OUT/trustcache.im4p"
    "$IPSW" img4 create --im4p "$OUT/trustcache.im4p" --im4m "$IM4M" --output "$OUT/trustcache.img4"
    wrap_kc_non64 rkrn "$OUT/kernelcache.raw" "$OUT/kernelcache.im4p" "$OUT/kernelcache.img4"

    # Also emit fsboot-tagged IMG4s (dtre / trst / krnl) for standalone RP2350 NVMe stick boot
    mkdir -p "$OUT/fsboot"
    "$IPSW" img4 im4p create --type dtre "$OUT/devicetree.raw" -o "$OUT/fsboot/devicetree.im4p"
    "$IPSW" img4 create --im4p "$OUT/fsboot/devicetree.im4p" --im4m "$IM4M" --output "$OUT/fsboot/devicetree.img4"
    "$IPSW" img4 im4p create --type trst "$OUT/trustcache.raw" -o "$OUT/fsboot/StaticTrustCache.im4p"
    "$IPSW" img4 create --im4p "$OUT/fsboot/StaticTrustCache.im4p" --im4m "$IM4M" --output "$OUT/fsboot/StaticTrustCache.img4"
    wrap_kc_non64 krnl "$OUT/kernelcache.raw" "$OUT/fsboot/kernelcache.im4p" "$OUT/fsboot/kernelcache"
    rm -f "$OUT/fsboot"/*.im4p
fi

echo "[4/5] Verifying patched DeviceTree with ipsw dtree..."
"$IPSW" dtree "$OUT/devicetree.raw" | grep -E '(Model:|Board Config:|artwork-device-idiom|partition-style|amfi-allows-trust-cache-load|lp-sip|vol\.fs_spec|vol\.fs_type)'

echo "[5/5] Boot set ready in $OUT"
ls -lh "$OUT"
