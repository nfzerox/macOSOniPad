#!/usr/bin/env bash
# fetch-firmware.sh - Extract required iPadOS and macOS firmware components into
# $SCRATCH_DIR/fw/ for the configured BOARD and RELEASE_PROFILE. Uses local IPSWs
# if present, otherwise pulls only the needed ~90 MB via HTTP range requests.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

FW="$SCRATCH_DIR/fw"
MB="${MAC_BUILD:?MAC_BUILD unset}"
MV="${MAC_VERSION:-$MB}"

# Resolve board + family firmware metadata dynamically from patcher/boards.py & profiles/releases.json
eval "$("$PYTHON" - "$REPO" "$BOARD" <<'PY'
import shlex, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from patcher.boards import BOARDS, get_board, get_family_release, load_release_profile

spec = get_board(sys.argv[2])
fam = get_family_release(spec)
_pname, profile = load_release_profile()
fam_build = fam["build"]
fam_ver = fam["version"]
fam_url = fam["url"]
fw_subdir = fam["fw_subdir"].format(build=fam_build)
dec_subdir = fam["dec_subdir"].format(build=fam_build)

siblings = [b for b in BOARDS.values() if b.family == spec.family]
iboot_tags = sorted({b.iboot_tag for b in siblings})
dt_tags = sorted({b.dt_tag for b in siblings})

paired_fam = fam.get("kernel_from_family", "")
paired_build = paired_ver = paired_url = paired_fw_subdir = paired_dec_subdir = ""
if paired_fam:
    p_cfg = profile["families"][paired_fam]
    paired_build = p_cfg["build"]
    paired_ver = p_cfg["version"]
    paired_url = p_cfg["url"]
    paired_fw_subdir = p_cfg["fw_subdir"].format(build=paired_build)
    paired_dec_subdir = p_cfg["dec_subdir"].format(build=paired_build)

for k, v in [
    ("FAM_NAME", spec.family),
    ("FAM_BUILD", fam_build),
    ("FAM_VER", fam_ver),
    ("FAM_URL", fam_url),
    ("FW_SUBDIR", fw_subdir),
    ("DEC_SUBDIR", dec_subdir),
    ("IBOOT_TAG", spec.iboot_tag),
    ("DEVICE_MODEL_RESOLVED", spec.product),
    ("IBSS_TAGS", " ".join(iboot_tags)),
    ("DT_TAGS", " ".join(dt_tags)),
    ("PAIRED_FAM", paired_fam),
    ("PAIRED_BUILD", paired_build),
    ("PAIRED_VER", paired_ver),
    ("PAIRED_URL", paired_url),
    ("PAIRED_FW_SUBDIR", paired_fw_subdir),
    ("PAIRED_DEC_SUBDIR", paired_dec_subdir),
]:
    print(f"{k}={shlex.quote(v)}")
PY
)"

mkdir -p "$FW/$FW_SUBDIR" "$FW/mac_${MB}" "$FW/dec/$DEC_SUBDIR" "$FW/dec/mac_${MB}"

IPAD_PAT="^(BuildManifest\\.plist|Restore\\.plist|kernelcache\\.release\\.[^/]+|Firmware/dfu/iB(SS|EC)\\.[^/]+\\.RELEASE\\.im4p|Firmware/all_flash/DeviceTree\\.[^/]+\\.im4p|Firmware/agx/[^/]+\\.im4p|Firmware/SmartIO[^/]+\\.im4p|Firmware/AOP/[^/]+\\.im4p|Firmware/isp_bni/[^/]+\\.im4p|Firmware/ave/[^/]+\\.im4p|Firmware/ane/[^/]+\\.im4p|Firmware/[^/]*Multitouch[^/]*\\.im4p|Firmware/.*\\.trustcache)\$"
MAC_PAT="^(BuildManifest\\.plist|kernelcache\\.release\\.mac13g|Firmware/all_flash/DeviceTree\\.j293ap\\.im4p|Firmware/.*\\.trustcache)\$"

# Use local IPAD_IPSW if it matches this board's family build; otherwise pull remotely from FAM_URL
LOCAL_FAM_IPSW=""
if [ "$FAM_NAME" = "a12z" ] && [ -f "${IPAD_IPSW:-}" ]; then
    LOCAL_FAM_IPSW="$IPAD_IPSW"
elif [ -n "${IPAD_IPSW:-}" ] && [ -f "$IPAD_IPSW" ] && [[ "$(basename "$IPAD_IPSW")" == *"_${FAM_BUILD}_"* ]]; then
    LOCAL_FAM_IPSW="$IPAD_IPSW"
fi

if [ -n "$LOCAL_FAM_IPSW" ]; then
    echo "[*] Extracting iPadOS ${FAM_VER} (${FAM_BUILD}, ${FAM_NAME}) firmware from local IPSW..."
    "$IPSW" extract --pattern "$IPAD_PAT" -o "$FW/$FW_SUBDIR" "$LOCAL_FAM_IPSW"
else
    USE_URL="$FAM_URL"
    [ "$FAM_NAME" = "a12z" ] && [ -n "${IPAD_IPSW_URL:-}" ] && USE_URL="$IPAD_IPSW_URL"
    echo "[*] Extracting iPadOS ${FAM_VER} (${FAM_BUILD}, ${FAM_NAME}) firmware remotely..."
    "$IPSW" extract --remote --pattern "$IPAD_PAT" -o "$FW/$FW_SUBDIR" "$USE_URL"
fi

if [ -f "${MAC_IPSW:-}" ]; then
    echo "[*] Extracting macOS ${MV} (${MB}) firmware from local IPSW..."
    "$IPSW" extract --pattern "$MAC_PAT" -o "$FW/mac_${MB}" "$MAC_IPSW"
else
    echo "[*] Extracting macOS ${MV} (${MB}) firmware remotely..."
    "$IPSW" extract --remote --pattern "$MAC_PAT" -o "$FW/mac_${MB}" "$MAC_IPSW_URL"
fi

IPAD_DIR="$(find "$FW/$FW_SUBDIR" -maxdepth 1 -mindepth 1 -type d -name "${FAM_BUILD}__*" ! -name '._*' | head -n 1)"
[ -n "$IPAD_DIR" ] || { echo "Error: Could not find extracted ${FAM_BUILD}__* directory under $FW/$FW_SUBDIR" >&2; exit 1; }
DEC_IPAD="$FW/dec/$DEC_SUBDIR"

echo "[*] Decompressing ${FAM_BUILD} (${FAM_NAME}) kernelcache, iBSS, iBEC, DeviceTrees..."
for kc in "$IPAD_DIR"/kernelcache.release.*; do
    [ -f "$kc" ] || continue
    [[ "$(basename "$kc")" == *.decompressed ]] && continue
    "$IPSW" kernel dec "$kc" -o "$DEC_IPAD"
done
for b in $IBSS_TAGS; do
    [ -f "$IPAD_DIR/Firmware/dfu/iBSS.${b}.RELEASE.im4p" ] && \
        "$IPSW" img4 im4p extract "$IPAD_DIR/Firmware/dfu/iBSS.${b}.RELEASE.im4p" -o "$DEC_IPAD/iBSS.${b}.raw"
    [ -f "$IPAD_DIR/Firmware/dfu/iBEC.${b}.RELEASE.im4p" ] && \
        "$IPSW" img4 im4p extract "$IPAD_DIR/Firmware/dfu/iBEC.${b}.RELEASE.im4p" -o "$DEC_IPAD/iBEC.${b}.raw"
done
for dt in $DT_TAGS; do
    [ -f "$IPAD_DIR/Firmware/all_flash/DeviceTree.${dt}.im4p" ] && \
        "$IPSW" img4 im4p extract "$IPAD_DIR/Firmware/all_flash/DeviceTree.${dt}.im4p" -o "$DEC_IPAD/DeviceTree.${dt}.bin"
done

# If this family pairs its kernelcache from another family (e.g. A12X -> A12Z), ensure that kernelcache is ready too
if [ -n "$PAIRED_FAM" ]; then
    mkdir -p "$FW/$PAIRED_FW_SUBDIR" "$FW/dec/$PAIRED_DEC_SUBDIR"
    if ! ls "$FW/dec/$PAIRED_DEC_SUBDIR"/kernelcache.release.*.decompressed >/dev/null 2>&1; then
        echo "[*] Fetching paired ${PAIRED_FAM} (${PAIRED_VER} ${PAIRED_BUILD}) kernelcache for ${BOARD}..."
        "$IPSW" extract --remote --pattern "^(BuildManifest\\.plist|kernelcache\\.release\\.[^/]+)\$" \
            -o "$FW/$PAIRED_FW_SUBDIR" "$PAIRED_URL"
        P_DIR="$(find "$FW/$PAIRED_FW_SUBDIR" -maxdepth 1 -mindepth 1 -type d -name "${PAIRED_BUILD}__*" ! -name '._*' | head -n 1)"
        if [ -n "$P_DIR" ]; then
            for kc in "$P_DIR"/kernelcache.release.*; do
                [ -f "$kc" ] || continue
                "$IPSW" kernel dec "$kc" -o "$FW/dec/$PAIRED_DEC_SUBDIR"
            done
        fi
    fi
fi

# Auto-fetch proven 22G100 (iPadOS 18.6.2, iBoot-11881.140.96) iBSS/iBEC (~3 MB partial download)
# Note: cellular boards share their Wi-Fi sibling's iBoot image (e.g. j418 -> j417, j421 -> j420).
DEC_22G100="$FW/dec/ipad_22G100"
mkdir -p "$FW/ipad_22G100" "$DEC_22G100"
if [ ! -s "$DEC_22G100/iBSS.${IBOOT_TAG}.raw" ] || [ ! -s "$DEC_22G100/iBEC.${IBOOT_TAG}.raw" ]; then
    echo "[*] Partial-downloading proven 22G100 (iBoot-11881.140.96) iBSS/iBEC for ${BOARD} (tag=${IBOOT_TAG}, ~3 MB)..."
    "$IPSW" download ipsw --device "${DEVICE_MODEL_RESOLVED:-$DEVICE_MODEL}" --version 18.6.2 \
        --pattern "^Firmware/dfu/iB(SS|EC)\\.${IBOOT_TAG}\\.RELEASE\\.im4p\$" \
        --output "$FW/ipad_22G100" -y
    IM4P_DIR="$(find "$FW/ipad_22G100" -type d -name "dfu" ! -path '*/._*' | head -n 1)"
    [ -n "$IM4P_DIR" ] || { echo "Error: 22G100 dfu directory not found under $FW/ipad_22G100" >&2; exit 1; }
    "$IPSW" img4 im4p extract "$IM4P_DIR/iBSS.${IBOOT_TAG}.RELEASE.im4p" -o "$DEC_22G100/iBSS.${IBOOT_TAG}.raw"
    "$IPSW" img4 im4p extract "$IM4P_DIR/iBEC.${IBOOT_TAG}.RELEASE.im4p" -o "$DEC_22G100/iBEC.${IBOOT_TAG}.raw"
fi

echo "[*] Done. Decompressed artifacts in $DEC_IPAD and $DEC_22G100"
