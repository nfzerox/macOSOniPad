#!/usr/bin/env bash
# boot.sh - Tethered boot of macOS on iPad via Waveshare RP2350-USB-A (usbliter8 passthrough).
#
#   scripts/boot.sh <bootset-name>
#
# Preconditions:
#   1. Target iPad in DFU (via macvdmtool dfu / Tamarin-C / a12z-autodfu) attached to RP2350-USB-A.
#   2. RP2350-USB-A running usbliter8-t8027 passthrough firmware (optionally with CUSTOM_DEMOTE=1).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

SET="${1:?usage: $0 <bootset-name> [--ramdisk <ramdisk.img4>]}"
shift
RAMDISK_IMG4=""
while [ $# -gt 0 ]; do
    case "$1" in
        --ramdisk) RAMDISK_IMG4="${2:?--ramdisk requires path to ramdisk.img4}"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
BD="$REPO/out/boot/$SET"
if [ -z "$RAMDISK_IMG4" ] && [ -f "$BD/ramdisk.img4" ]; then
    RAMDISK_IMG4="$BD/ramdisk.img4"
fi
IB="${IPAD_BUILD:?IPAD_BUILD unset}"
IPAD_FW="$(find "$SCRATCH_DIR/fw/ipad_${IB}" -maxdepth 1 -mindepth 1 -type d -name "${IB}__*" ! -name '._*' | head -n 1)"
SEND_IBSS="${SEND_IBSS:-$REPO/tools/send_ibss.py}"

[ -f "$BD/iBSS.patched.raw" ] || { echo "Missing $BD/iBSS.patched.raw — run scripts/build-bootset.sh"; exit 1; }
[ -f "$SEND_IBSS" ] || { echo "Missing send-ibss.py at $SEND_IBSS"; exit 1; }

wait_mode() {
    local want="$1" secs="$2" i=0 m=""
    while [ "$i" -lt "$secs" ]; do
        m="$("$IRECOVERY" -q 2>/dev/null | sed -n 's/^MODE: *//p' | head -1 || true)"
        [ "$m" = "$want" ] && return 0
        sleep 1; i=$((i + 1))
    done
    echo "Error: timed out waiting for mode $want (last: ${m:-none})" >&2
    return 1
}

echo "[1/6] Uploading patched iBSS to pwned DFU..."
if [ "${MACOSONIPAD_AUTO_SERIAL:-1}" = "1" ] && [ -n "${MACVDMTOOL:-}" ] && [ -x "$MACVDMTOOL" ]; then
    echo "  [*] Enabling USB-C SBU serial mode via $MACVDMTOOL..."
    if [ "$(id -u)" -eq 0 ]; then
        "$MACVDMTOOL" serial || echo "  [!] macvdmtool serial returned non-zero (continuing boot)" >&2
    else
        sudo -n "$MACVDMTOOL" serial 2>/dev/null || sudo "$MACVDMTOOL" serial || echo "  [!] macvdmtool serial returned non-zero (continuing boot)" >&2
    fi
fi
"$PYTHON" "$SEND_IBSS" "$BD/iBSS.patched.raw" --pwned-timeout 120
wait_mode Recovery 45

if [ ! -s "$APTICKET" ]; then
    echo "[1.5/6] First boot on this iPad: fetching per-device APTicket in iBSS..."
    "$REPO/scripts/make-ticket.sh" fetch
    if [ -f "$BD/ramdisk.raw.dmg" ]; then
        echo "[*] Wrapping ramdisk IMG4s with your fresh APTicket..."
        "$REPO/scripts/build-ramdisk.sh" "$SET"
    else
        echo "[*] Wrapping IMG4s (including iBEC.img4) with your fresh APTicket..."
        "$REPO/scripts/build-bootset.sh" "$SET"
    fi
fi

[ -f "$BD/iBEC.img4" ] || { echo "Error: missing $BD/iBEC.img4 after build-bootset.sh" >&2; exit 1; }
echo "[2/6] Uploading patched iBEC (with macOS boot-args) and jumping via 'go'..."
"$IRECOVERY" -f "$BD/iBEC.img4"
"$IRECOVERY" -c go
sleep 4
wait_mode Recovery 60

echo "[3/6] Uploading DeviceTree + merged macOS TrustCache v2..."
"$IRECOVERY" -f "$BD/devicetree.img4"
"$IRECOVERY" -c devicetree
"$IRECOVERY" -f "$BD/trustcache.img4"
"$IRECOVERY" -c firmware

if [ -n "$RAMDISK_IMG4" ]; then
    [ -f "$RAMDISK_IMG4" ] || { echo "Error: missing ramdisk $RAMDISK_IMG4" >&2; exit 1; }
    echo "[3.5/6] Uploading SSH Ramdisk ($RAMDISK_IMG4)..."
    "$IRECOVERY" -f "$RAMDISK_IMG4"
    "$IRECOVERY" -c ramdisk
fi

echo "[4/6] Loading personalized GPU (gfxf) and SIO (siof) coprocessor firmware..."
mkdir -p "$PERSONAL_DIR"
if [ -f "$BD/BOARD.txt" ]; then
    BOOT_BOARD="$(sed -n '1p' "$BD/BOARD.txt")"
    GFX_IM4P="$(sed -n '2p' "$BD/BOARD.txt")"
    SIO_IM4P="$(sed -n '3p' "$BD/BOARD.txt")"
    BOARD_AOP="$(sed -n '4p' "$BD/BOARD.txt")"
    BOARD_ISP="$(sed -n '5p' "$BD/BOARD.txt")"
    BOARD_AVE="$(sed -n '6p' "$BD/BOARD.txt")"
    BOARD_ANE="$(sed -n '7p' "$BD/BOARD.txt")"
    _BT_LINES="$(wc -l < "$BD/BOARD.txt" | tr -d ' ')"
else
    BOOT_BOARD="$BOARD"
    GFX_IM4P="$IPAD_FW/Firmware/agx/armfw_g11g.im4p"
    SIO_IM4P="$IPAD_FW/Firmware/SmartIOFirmware_ASCv2.im4p"
    BOARD_AOP=""
    BOARD_ISP=""
    BOARD_AVE=""
    BOARD_ANE=""
    _BT_LINES=0
fi
"$IPSW" img4 create --im4p "$GFX_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/gfx-${BOOT_BOARD}.img4"
"$IRECOVERY" -f "$PERSONAL_DIR/gfx-${BOOT_BOARD}.img4"
"$IRECOVERY" -c firmware
sleep 1

"$IPSW" img4 create --im4p "$SIO_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/sio-${BOOT_BOARD}.img4"
"$IRECOVERY" -f "$PERSONAL_DIR/sio-${BOOT_BOARD}.img4"
"$IRECOVERY" -c firmware
sleep 1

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
if [ "${MACOSONIPAD_LOAD_AOP:-1}" = "1" ] && [ -n "$AOP_IM4P" ] && [ -f "$AOP_IM4P" ]; then
    echo "  [*] Loading personalized AOP firmware ($AOP_IM4P)..."
    "$IPSW" img4 create --im4p "$AOP_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/aop-${BOOT_BOARD}.img4"
    "$IRECOVERY" -f "$PERSONAL_DIR/aop-${BOOT_BOARD}.img4"
    "$IRECOVERY" -c firmware
    sleep 1
fi

if [ "${MACOSONIPAD_LOAD_ISP:-1}" = "1" ] && [ -n "$ISP_IM4P" ] && [ -f "$ISP_IM4P" ]; then
    echo "  [*] Loading personalized ISP firmware ($ISP_IM4P)..."
    "$IPSW" img4 create --im4p "$ISP_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/isp-${BOOT_BOARD}.img4"
    "$IRECOVERY" -f "$PERSONAL_DIR/isp-${BOOT_BOARD}.img4"
    "$IRECOVERY" -c firmware
    sleep 1
fi

if [ "${MACOSONIPAD_LOAD_AVE:-1}" = "1" ] && [ -n "$AVE_IM4P" ] && [ -f "$AVE_IM4P" ]; then
    echo "  [*] Loading personalized AVE2 firmware ($AVE_IM4P)..."
    "$IPSW" img4 create --im4p "$AVE_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/ave-${BOOT_BOARD}.img4"
    "$IRECOVERY" -f "$PERSONAL_DIR/ave-${BOOT_BOARD}.img4"
    "$IRECOVERY" -c firmware
    sleep 1
fi

if [ "${MACOSONIPAD_LOAD_ANE:-1}" = "1" ] && [ -n "$ANE_IM4P" ] && [ -f "$ANE_IM4P" ]; then
    echo "  [*] Loading personalized ANE firmware ($ANE_IM4P)..."
    "$IPSW" img4 create --im4p "$ANE_IM4P" --im4m "$APTICKET" --output "$PERSONAL_DIR/ane-${BOOT_BOARD}.img4"
    "$IRECOVERY" -f "$PERSONAL_DIR/ane-${BOOT_BOARD}.img4"
    "$IRECOVERY" -c firmware
    sleep 1
fi

echo "[5/6] Uploading patched kernelcache.img4 last (after firmware uploads overwrite load buffer)..."
"$IRECOVERY" -f "$BD/kernelcache.img4"

echo "[6/6] Executing bootx -> macOS on iPad! Watch SBU UART (/dev/cu.debug-console) for verbose logs."
"$IRECOVERY" -c bootx
