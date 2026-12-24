#!/usr/bin/env bash
# install-internal.sh - Safe internal NVMe APFS dual-boot installer for macOS on iPad.
#
# Creates a dedicated unencrypted APFS volume (`macOS-iPad`, space-shared inside the iPad's
# existing APFS container) without ever mounting or modifying stock iPadOS volumes.
#
# Workflow:
#   1. Starts `da_block_mount` allowing only `$MACOS_VOLNAME` to mount on the host Mac.
#   2. User boots iPad into Linux USB-gadget mass-storage mode (exposing iPad NVMe over USB-C).
#   3. Identifies the external iPad APFS container, creates `$MACOS_VOLNAME` (reserve 45g / quota 65g).
#   4. Records the exact internal slice (`disk1s<N>`) in config.env (`ROOT_DEV` & `SYSTEM_SPEC`).
#   5. Stages macOS + AGXMetalA12 + BCM4378B1 + shims onto `/Volumes/$MACOS_VOLNAME`.
#   6. Unmounts, ejects, stops `da_block_mount`, and rebuilds the bootset with the exact internal slice.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

VOLNAME="${MACOS_VOLNAME:-macOS-iPad}"
RESERVE="${MACOS_RESERVE:-45g}"
QUOTA="${MACOS_QUOTA:-65g}"

echo "[1/6] Building da_block_mount & shims..."
make -C "$REPO/shims" all

BLOCKER="$REPO/out/tools/da_block_mount"
[ -x "$BLOCKER" ] || { echo "Error: $BLOCKER not built"; exit 1; }

echo "[2/6] Starting DiskArbitration mount blocker (ALLOW_VOLNAME=$VOLNAME)..."
ALLOW_VOLNAME="$VOLNAME" "$BLOCKER" &
BLOCKER_PID=$!
cleanup() {
    if kill -0 "$BLOCKER_PID" 2>/dev/null; then
        kill "$BLOCKER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT
sleep 1

echo ""
echo "============================================================================"
echo "  da_block_mount is active (PID $BLOCKER_PID)."
echo "  Stock iPadOS APFS volumes are protected and will not be mounted by macOS."
echo ""
echo "  Attach the target iPad exposing its internal NVMe over USB gadget"
echo "  (e.g. via a12z-linux USB mass storage gadget), then press Return."
echo "============================================================================"
read -r _

echo "[3/6] Detecting external APFS containers..."
diskutil list external physical
echo ""
read -r -p "Enter the iPad APFS container disk identifier (e.g. disk6, not the host boot disk): " CONTAINER
CONTAINER="${CONTAINER#/dev/}"
[[ "$CONTAINER" =~ ^disk[0-9]+$ ]] || { echo "Invalid disk identifier: $CONTAINER" >&2; exit 1; }

# Safety check: refuse internal host Mac disks
if diskutil info "$CONTAINER" | grep -qi "Internal:.*Yes"; then
    echo "Safety abort: $CONTAINER is an internal host Mac disk." >&2
    exit 1
fi
if ! diskutil info "$CONTAINER" | grep -qi "APFS Container"; then
    echo "Safety abort: $CONTAINER is not an APFS container." >&2
    exit 1
fi

echo "[4/6] Creating unencrypted APFS volume '$VOLNAME' on $CONTAINER (reserve=$RESERVE, quota=$QUOTA)..."
diskutil apfs addVolume "$CONTAINER" APFS "$VOLNAME" -reserve "$RESERVE" -quota "$QUOTA"

# Resolve exact APFS slice number (e.g. disk6s7 -> slice 7 -> /dev/disk1s7 on iPad!)
HOST_DEV="$(diskutil info "$VOLNAME" | awk '/Device Identifier:/ {print $3}')"
SLICE="${HOST_DEV##*s}"
[[ "$SLICE" =~ ^[0-9]+$ ]] || { echo "Could not parse APFS slice from $HOST_DEV" >&2; exit 1; }
IPAD_SLICE="disk1s${SLICE}"
MNT="$(diskutil info "$VOLNAME" | awk -F': *' '/Mount Point:/ {print $2}')"
[ -d "$MNT" ] || { echo "Error: $VOLNAME did not mount cleanly (got '$MNT')" >&2; exit 1; }

echo "  Created host device $HOST_DEV -> iPad internal device /dev/$IPAD_SLICE (mounted at $MNT)"

# Persist exact internal dual-boot slice into config.env
CFG="$REPO/config.env"
[ -f "$CFG" ] || cp "$REPO/config.env.example" "$CFG"
"$PYTHON" - "$CFG" "$IPAD_SLICE" <<'PY'
import re, sys
from pathlib import Path

cfg = Path(sys.argv[1])
slc = sys.argv[2]
txt = cfg.read_text()
txt = re.sub(r'^ROOT_DEV=.*$', f'ROOT_DEV="rd={slc}"', txt, flags=re.M)
if re.search(r'^SYSTEM_SPEC=', txt, flags=re.M):
    txt = re.sub(r'^SYSTEM_SPEC=.*$', f'SYSTEM_SPEC="/dev/{slc}"', txt, flags=re.M)
else:
    txt += f'\nSYSTEM_SPEC="/dev/{slc}"\n'
cfg.write_text(txt)
print(f"  Updated {cfg}: ROOT_DEV=rd={slc}, SYSTEM_SPEC=/dev/{slc}")
PY

BOOTSET="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
echo "[5/6] Staging macOS ${MAC_VERSION:-27.3.1} (${MAC_BUILD:-26C91}) + AGXMetalA12 + BCM4378B1 + shims onto $MNT..."
sudo "$REPO/scripts/stage-rootfs.sh" "$MNT"

echo "[6/6] Syncing, unmounting $MNT, ejecting $CONTAINER, and rebuilding bootset..."
sync
diskutil unmount "$MNT"
diskutil eject "$CONTAINER" || true
kill "$BLOCKER_PID" 2>/dev/null || true

"$REPO/scripts/build-bootset.sh" "$BOOTSET"
echo ""
echo "Done. Internal dual-boot volume /dev/$IPAD_SLICE ('$VOLNAME') is staged and bootset is built."
echo "Boot with: ./start.sh boot $BOOTSET"
