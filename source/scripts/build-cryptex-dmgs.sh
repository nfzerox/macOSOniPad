#!/usr/bin/env bash
# build-cryptex-dmgs.sh - Build AuthAPFS-sealed Cryptex1 App & OS DMGs + 208-byte raw root hashes
# for native APFS grafting (`SYS_graftdmg` -> `AppleAPFSGraft`) under /System/Volumes/Preboot.
#
# Usage:
#   scripts/build-cryptex-dmgs.sh <os_payload_dir> <out_dir>
#
# Produces in <out_dir>:
#   app.dmg, app.dmg.root_hash   (unmodified Apple-sealed Cryptex1,AppOS from MAC_IPSW)
#   os.dmg,  os.dmg.root_hash    (AuthAPFS-sealed SystemCryptex built from <os_payload_dir>)
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

OS_SRC="${1:?usage: build-cryptex-dmgs.sh <os_payload_dir> <out_dir>}"
OUT_DIR="${2:?usage: build-cryptex-dmgs.sh <os_payload_dir> <out_dir>}"
mkdir -p "$OUT_DIR"

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/macosonipad_cryptex_build.XXXXXX")"
MNT_OS="$TMP_WORK/os_mnt"
DEV_OS=""
mkdir -p "$MNT_OS"

cleanup() {
    if [ -n "$DEV_OS" ]; then
        diskutil eject "$DEV_OS" >/dev/null 2>&1 || hdiutil detach "$DEV_OS" -force >/dev/null 2>&1 || true
    fi
    rm -rf "$TMP_WORK"
}
trap cleanup EXIT

echo "[1/2] Extracting unmodified Apple-sealed Cryptex1,AppOS (app.dmg + raw root_hash)..."
APP_DMG_NAME="$("$PYTHON" - "$MAC_IPSW" <<'PY'
import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    bm = plistlib.loads(zf.read("BuildManifest.plist"))
for ident in bm.get("BuildIdentities", []):
    m = ident.get("Manifest", {})
    if "Cryptex1,AppOS" in m:
        print(m["Cryptex1,AppOS"]["Info"]["Path"])
        sys.exit(0)
sys.exit(1)
PY
)"
[ -n "$APP_DMG_NAME" ] || { echo "Error: Cryptex1,AppOS not found in $MAC_IPSW" >&2; exit 1; }

unzip -o -j "$MAC_IPSW" "$APP_DMG_NAME" "Firmware/${APP_DMG_NAME}.root_hash" -d "$TMP_WORK" >/dev/null
mv "$TMP_WORK/$(basename "$APP_DMG_NAME")" "$OUT_DIR/app.dmg"
"$IPSW" img4 im4p extract "$TMP_WORK/$(basename "$APP_DMG_NAME").root_hash" -o "$OUT_DIR/app.dmg.root_hash" >/dev/null

echo "[2/2] Building AuthAPFS-sealed SystemCryptex (os.dmg + raw root_hash)..."
SRC_MB="$(du -sm "$OS_SRC" | awk '{print $1}')"
DMG_MB=$((SRC_MB + 140))
rm -f "$OUT_DIR/os.dmg" "$OUT_DIR/os.dmg.root_hash"
dd if=/dev/zero of="$OUT_DIR/os.dmg" bs=1m count="$DMG_MB" 2>/dev/null
/System/Library/Filesystems/apfs.fs/Contents/Resources/newfs_apfs -D -v SystemCryptex "$OUT_DIR/os.dmg" >/dev/null

DEV_OS="$(diskutil image attach --noMount "$OUT_DIR/os.dmg" 2>/dev/null | awk '/\/dev\/disk/{print $1; exit}' || true)"
if [ -z "$DEV_OS" ]; then
    DEV_OS="$(hdiutil attach -nomount "$OUT_DIR/os.dmg" | awk '{print $1; exit}')"
fi
[ -n "$DEV_OS" ] || { echo "Error: failed to attach $OUT_DIR/os.dmg" >&2; exit 1; }
sleep 1
# Locate the SystemCryptex volume strictly inside the APFS container backed by $DEV_OS
# (never match an unrelated SystemCryptex volume elsewhere on the host Mac).
DEV_BASE="${DEV_OS#/dev/}"
VOL_OS="$(diskutil apfs list | awk -v base="$DEV_BASE" '
    /^\|-- Container / { in_c = 0 }
    /APFS Physical Store Disk:/ && index($0, base) { in_c = 1 }
    in_c && /APFS Volume Disk/ { dev = $5 }
    in_c && /Name:/ && /SystemCryptex/ { print dev; exit }
')"
[ -n "$VOL_OS" ] || { echo "Error: failed to locate synthesized SystemCryptex volume for $DEV_OS" >&2; exit 1; }

diskutil mount -mountPoint "$MNT_OS" "/dev/$VOL_OS" >/dev/null
if [ "$(id -u)" -eq 0 ]; then
    /usr/sbin/vsdbutil -a "$MNT_OS" >/dev/null 2>&1 || true
fi
rsync -aH "$OS_SRC/" "$MNT_OS/"
if [ "$(id -u)" -eq 0 ]; then
    chown -Rh 0:0 "$MNT_OS/"
fi
sync
diskutil unmount "/dev/$VOL_OS" >/dev/null

/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_prepare_cryptex -p -M "$OUT_DIR/os.dmg.root_hash" "/dev/$VOL_OS"
diskutil eject "$DEV_OS" >/dev/null 2>&1 || hdiutil detach "$DEV_OS" -force >/dev/null
DEV_OS=""

chmod 644 "$OUT_DIR/app.dmg" "$OUT_DIR/app.dmg.root_hash" "$OUT_DIR/os.dmg" "$OUT_DIR/os.dmg.root_hash"
echo "[OK] Sealed Cryptex1 DMGs ready in $OUT_DIR:"
ls -lh "$OUT_DIR/app.dmg" "$OUT_DIR/app.dmg.root_hash" "$OUT_DIR/os.dmg" "$OUT_DIR/os.dmg.root_hash"
