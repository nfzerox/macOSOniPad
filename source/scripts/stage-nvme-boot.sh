#!/usr/bin/env bash
# stage-nvme-boot.sh - Stage personalized macOS fsboot objects onto the iPad's
# macOS Preboot APFS volume (/System/Volumes/Preboot) for standalone RP2350 USB-stick boot.
#
# Usage:
#   scripts/stage-nvme-boot.sh [bootset-name] [options]
#
# Target options (auto-detected if omitted):
#   --ramdisk [DEV]      Stream directly to PREBOOT_SPEC over USB via ipad_ramdiskd (no Wi-Fi/SSH needed)
#   --ssh user@host[:P]  Upload over SSH to a booted macOS iPad (/System/Volumes/Preboot, default port 2222)
#   --dir /path/Preboot  Install into a local Preboot directory
#   --tar /path/out.tar  Write a root:wheel PAX archive (active + ACTIVE_ID) without uploading
#
# Stock iPadOS Preboot (disk1s5) is NEVER touched; patched iBSS-stick.patched.raw
# scans APFS Preboot volumes in reverse and mounts the macOS Preboot volume (e.g. disk1s15).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

SET="${1:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
if [ $# -gt 0 ] && [[ "$1" != --* ]]; then
    shift
fi

TARGET_MODE="auto"
SSH_TARGET="${IPAD_SSH:-}"
SSH_PORT="${IPAD_SSH_PORT:-2222}"
RAMDISK_DEV="${PREBOOT_SPEC:-}"
LOCAL_DIR=""
OUT_TAR=""

while [ $# -gt 0 ]; do
    case "$1" in
        --ssh)
            TARGET_MODE="ssh"
            spec="${2:?--ssh requires user@host[:port]}"
            if [[ "$spec" == *:* ]]; then
                SSH_TARGET="${spec%:*}"
                SSH_PORT="${spec##*:}"
            else
                SSH_TARGET="$spec"
            fi
            if [[ "$SSH_TARGET" != *@* ]]; then
                SSH_TARGET="root@$SSH_TARGET"
            fi
            shift 2
            ;;
        --ramdisk)
            TARGET_MODE="ramdisk"
            if [ $# -ge 2 ] && [[ "$2" != --* ]]; then
                RAMDISK_DEV="$2"
                shift 2
            else
                shift
            fi
            ;;
        --dir)
            TARGET_MODE="dir"
            LOCAL_DIR="${2:?--dir requires a path}"
            shift 2
            ;;
        --tar)
            TARGET_MODE="tar"
            OUT_TAR="${2:?--tar requires an output path}"
            shift 2
            ;;
        *)
            echo "Error: unknown option: $1" >&2
            exit 1
            ;;
    esac
done

BD="$REPO/out/boot/$SET"
[ -s "$BD/fsboot/devicetree.img4" ] || { echo "Error: Missing $BD/fsboot/devicetree.img4 (run scripts/build-bootset.sh $SET first)" >&2; exit 1; }
[ -s "$BD/fsboot/StaticTrustCache.img4" ] || { echo "Error: Missing $BD/fsboot/StaticTrustCache.img4 (run scripts/build-bootset.sh $SET first)" >&2; exit 1; }
[ -s "$BD/fsboot/kernelcache" ] || { echo "Error: Missing $BD/fsboot/kernelcache (run scripts/build-bootset.sh $SET first)" >&2; exit 1; }
[ -s "$APTICKET" ] || { echo "Error: Missing APTicket at $APTICKET" >&2; exit 1; }

# Auto-detect delivery method when no explicit target flag was supplied
if [ "$TARGET_MODE" = "auto" ]; then
    if [ -n "$RAMDISK_DEV" ] && "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1; then
        echo "[*] Auto-detected ipad_ramdiskd over USB — staging directly to $RAMDISK_DEV"
        TARGET_MODE="ramdisk"
    elif [ -n "$SSH_TARGET" ]; then
        TARGET_MODE="ssh"
    else
        # Try discovering the booted iPad's Wi-Fi IP via SBU UART if connected
        if [ -e /dev/cu.debug-console ] && [ -f "$REPO/tools/uart_shell.py" ]; then
            echo "[*] Querying booted iPad Wi-Fi IP over SBU UART..."
            UART_IP="$("$PYTHON" "$REPO/tools/uart_shell.py" exec "ifconfig en0 | awk '/inet /{print \$2; exit}'" --timeout 8 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)"
            if [ -n "$UART_IP" ]; then
                echo "[*] Discovered iPad IP over UART: $UART_IP"
                SSH_TARGET="root@$UART_IP"
                TARGET_MODE="ssh"
            fi
        fi
        if [ "$TARGET_MODE" = "auto" ]; then
            if [ -t 0 ] && [ -t 1 ]; then
                printf 'Enter booted iPad Wi-Fi IP address (or press Enter to abort): '
                read -r user_ip
                if [ -z "$user_ip" ]; then
                    echo "Error: No target specified. Re-run with --ssh root@<IP>:2222 or --ramdisk." >&2
                    exit 1
                fi
                if [[ "$user_ip" == *:* ]]; then
                    SSH_PORT="${user_ip##*:}"
                    user_ip="${user_ip%:*}"
                fi
                if [[ "$user_ip" == *@* ]]; then
                    SSH_TARGET="$user_ip"
                else
                    SSH_TARGET="root@$user_ip"
                fi
                TARGET_MODE="ssh"
            else
                echo "Error: No staging target detected. Pass --ramdisk, --ssh root@<IP>:2222, --dir <PATH>, or --tar <FILE>." >&2
                exit 1
            fi
        fi
    fi
fi

# 96-character hex active directory ID (SHA-384 length required by iBoot get_boot_prefix)
ACTIVE_ID="4d61634f534f6e6950616400000000000000000000000000000000000000000000000000000000000000000000000001"

# Ensure all 6 personalized coprocessor IMG4s are freshly wrapped with the device APTicket
mkdir -p "$PERSONAL_DIR"
IB="${IPAD_BUILD:?IPAD_BUILD unset}"
IPAD_FW="$(find "$SCRATCH_DIR/fw/ipad_${IB}" -maxdepth 1 -mindepth 1 -type d -name "${IB}__*" ! -name '._*' | head -n 1)"
BOOT_BOARD="$(sed -n '1p' "$BD/BOARD.txt")"
GFX_IM4P="$(sed -n '2p' "$BD/BOARD.txt")"
SIO_IM4P="$(sed -n '3p' "$BD/BOARD.txt")"
# Optional lines 4..7 in BOARD.txt carry board-specific AOP/ISP/AVE/ANE firmware paths;
# fall back to A12Z defaults when staging older 3-line bootsets.
BOARD_AOP="$(sed -n '4p' "$BD/BOARD.txt")"
BOARD_ISP="$(sed -n '5p' "$BD/BOARD.txt")"
BOARD_AVE="$(sed -n '6p' "$BD/BOARD.txt")"
BOARD_ANE="$(sed -n '7p' "$BD/BOARD.txt")"
_BT_LINES="$(wc -l < "$BD/BOARD.txt" | tr -d ' ')"
if [ "$_BT_LINES" -ge 4 ]; then
    AOP_IM4P="${AOP_IM4P:-$BOARD_AOP}"
    ISP_IM4P="${ISP_IM4P:-$BOARD_ISP}"
    AVE_IM4P="${AVE_IM4P:-$BOARD_AVE}"
    ANE_IM4P="${ANE_IM4P:-$BOARD_ANE}"
else
    AOP_IM4P="${AOP_IM4P:-$IPAD_FW/Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p}"
    ISP_IM4P="${ISP_IM4P:-$IPAD_FW/Firmware/isp_bni/adc-petra-j4x.im4p}"
    AVE_IM4P="${AVE_IM4P:-$IPAD_FW/Firmware/ave/AppleAVE2FW_H11G.im4p}"
    ANE_IM4P="${ANE_IM4P:-$IPAD_FW/Firmware/ane/h11_ane_fw_pontus_release.im4p}"
fi

echo "[*] Wrapping personalized coprocessor IMG4s for $BOOT_BOARD..."
"$IPSW" img4 create --im4p "$GFX_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/gfx-${BOOT_BOARD}.img4" >/dev/null
"$IPSW" img4 create --im4p "$SIO_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/sio-${BOOT_BOARD}.img4" >/dev/null
[ -n "$AOP_IM4P" ] && [ -f "$AOP_IM4P" ] && "$IPSW" img4 create --im4p "$AOP_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/aop-${BOOT_BOARD}.img4" >/dev/null
[ -n "$ISP_IM4P" ] && [ -f "$ISP_IM4P" ] && "$IPSW" img4 create --im4p "$ISP_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/isp-${BOOT_BOARD}.img4" >/dev/null
[ -n "$AVE_IM4P" ] && [ -f "$AVE_IM4P" ] && "$IPSW" img4 create --im4p "$AVE_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/ave-${BOOT_BOARD}.img4" >/dev/null
[ -n "$ANE_IM4P" ] && [ -f "$ANE_IM4P" ] && "$IPSW" img4 create --im4p "$ANE_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/ane-${BOOT_BOARD}.img4" >/dev/null

STAGE="$(mktemp -d)"
chmod 0755 "$STAGE"
TMP_TAR=""
cleanup() {
    rm -rf "$STAGE"
    [ -n "$TMP_TAR" ] && rm -f "$TMP_TAR" || true
}
trap cleanup EXIT

mkdir -p \
    "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD" \
    "$STAGE/$ACTIVE_ID/System/Library/Caches/com.apple.kernelcaches"

printf '%s' "$ACTIVE_ID" > "$STAGE/active"
cp "$BD/fsboot/devicetree.img4"           "$STAGE/$ACTIVE_ID/usr/standalone/firmware/devicetree.img4"
cp "$BD/fsboot/StaticTrustCache.img4"     "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/StaticTrustCache.img4"
cp "$BD/fsboot/kernelcache"               "$STAGE/$ACTIVE_ID/System/Library/Caches/com.apple.kernelcaches/kernelcache"
cp "$PERSONAL_DIR/gfx-${BOOT_BOARD}.img4" "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/GFX.img4"
cp "$PERSONAL_DIR/sio-${BOOT_BOARD}.img4" "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/SIO.img4"
[ -f "$PERSONAL_DIR/aop-${BOOT_BOARD}.img4" ] && cp "$PERSONAL_DIR/aop-${BOOT_BOARD}.img4" "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/AOP.img4"
[ -f "$PERSONAL_DIR/isp-${BOOT_BOARD}.img4" ] && cp "$PERSONAL_DIR/isp-${BOOT_BOARD}.img4" "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/ISP.img4"
[ -f "$PERSONAL_DIR/ave-${BOOT_BOARD}.img4" ] && cp "$PERSONAL_DIR/ave-${BOOT_BOARD}.img4" "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/AVE.img4"
[ -f "$PERSONAL_DIR/ane-${BOOT_BOARD}.img4" ] && cp "$PERSONAL_DIR/ane-${BOOT_BOARD}.img4" "$STAGE/$ACTIVE_ID/usr/standalone/firmware/FUD/ANE.img4"
chmod -R a+rX "$STAGE"

echo "[*] Staged NVMe fsboot payload ($(du -sh "$STAGE" | awk '{print $1}')):"
(cd "$STAGE" && find . -type f | sort | while read -r f; do printf '    %s (%s)\n' "$f" "$(du -h "$f" | awk '{print $1}')"; done)

build_root_wheel_tar() {
    local out_tar="$1"
    # Build a clean PAX tarball containing ONLY 'active' and '$ACTIVE_ID/**' (never '.')
    # with explicit root:wheel (0:0) ownership and 0755/0644 permissions, so extracting onto
    # /System/Volumes/Preboot never alters the mountpoint's own 0755 root:wheel permissions.
    "$PYTHON" - "$STAGE" "$ACTIVE_ID" "$out_tar" <<'PY'
import os, sys, tarfile
from pathlib import Path

stage = Path(sys.argv[1])
active_id = sys.argv[2]
out_tar = Path(sys.argv[3])

def _normalize(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "wheel"
    ti.mode = 0o755 if ti.isdir() else 0o644
    return ti

with tarfile.open(out_tar, "w", format=tarfile.PAX_FORMAT) as tf:
    tf.add(stage / "active", arcname="active", filter=_normalize)
    tf.add(stage / active_id, arcname=active_id, recursive=True, filter=_normalize)
PY
}

case "$TARGET_MODE" in
    tar)
        mkdir -p "$(dirname "$OUT_TAR")"
        build_root_wheel_tar "$OUT_TAR"
        echo "[OK] Wrote NVMe fsboot archive: $OUT_TAR ($(du -h "$OUT_TAR" | awk '{print $1}'))"
        ;;
    dir)
        echo "[*] Installing into local Preboot directory $LOCAL_DIR..."
        mkdir -p "$LOCAL_DIR"
        TMP_TAR="$(mktemp "${TMPDIR:-/tmp}/nvme-fsboot.XXXXXX.tar")"
        build_root_wheel_tar "$TMP_TAR"
        tar -C "$LOCAL_DIR" -xf "$TMP_TAR"
        chmod 0755 "$LOCAL_DIR"
        echo "[OK] Staged NVMe fsboot files into $LOCAL_DIR"
        ;;
    ramdisk)
        [ -n "$RAMDISK_DEV" ] || { echo "Error: PREBOOT_SPEC not set — pass --ramdisk /dev/disk1sN" >&2; exit 1; }
        echo "[*] Streaming NVMe fsboot payload over USB via ipad_ramdiskd -> $RAMDISK_DEV..."
        TMP_TAR="$(mktemp "${TMPDIR:-/tmp}/nvme-fsboot.XXXXXX.tar")"
        build_root_wheel_tar "$TMP_TAR"
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$TMP_TAR" --existing-dev "$RAMDISK_DEV" --no-config-update
        printf '%s (%s via ramdisk)\n' "$SET" "$RAMDISK_DEV" > "$PERSONAL_DIR/.nvme_stick_staged"
        [ -f "$PERSONAL_DIR/.macos_installed" ] || printf '%s (Data=%s Preboot=%s VM=%s)\n' "${SYSTEM_SPEC:-/dev/disk1s8}" "${DATA_SPEC:-/dev/disk1s9}" "$RAMDISK_DEV" "${VM_SPEC:-/dev/disk1s11}" > "$PERSONAL_DIR/.macos_installed"
        echo "[OK] Staged NVMe fsboot files onto $RAMDISK_DEV via ipad_ramdiskd!"
        ;;
    ssh)
        echo "[*] Uploading NVMe fsboot files to $SSH_TARGET:$SSH_PORT:/System/Volumes/Preboot..."
        TMP_TAR="$(mktemp "${TMPDIR:-/tmp}/nvme-fsboot.XXXXXX.tar")"
        build_root_wheel_tar "$TMP_TAR"
        ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" \
            'tar --no-same-owner -C /System/Volumes/Preboot -xf - && chown root:wheel /System/Volumes/Preboot && chmod 0755 /System/Volumes/Preboot && chown -Rh root:wheel /System/Volumes/Preboot/active /System/Volumes/Preboot/'"$ACTIVE_ID"' && sync && ls -ld /System/Volumes/Preboot && ls -lh /System/Volumes/Preboot/active /System/Volumes/Preboot/'"$ACTIVE_ID"'/usr/standalone/firmware/FUD/ /System/Volumes/Preboot/'"$ACTIVE_ID"'/System/Library/Caches/com.apple.kernelcaches/' \
            < "$TMP_TAR"
        printf '%s (%s:%s)\n' "$SET" "$SSH_TARGET" "$SSH_PORT" > "$PERSONAL_DIR/.nvme_stick_staged"
        [ -f "$PERSONAL_DIR/.macos_installed" ] || printf '%s (Data=%s Preboot=%s VM=%s)\n' "${SYSTEM_SPEC:-/dev/disk1s8}" "${DATA_SPEC:-/dev/disk1s9}" "${PREBOOT_SPEC:-/dev/disk1s10}" "${VM_SPEC:-/dev/disk1s11}" > "$PERSONAL_DIR/.macos_installed"
        echo "[OK] Staged NVMe fsboot files onto live iPad /System/Volumes/Preboot!"
        ;;
esac
