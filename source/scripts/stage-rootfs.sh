#!/usr/bin/env bash
# stage-rootfs.sh - End-to-end offline stager for macOS on iPadOS hardware
# with transplanted iPadOS AGXMetalA12/G9G12 GPU stack, Wi-Fi/BT firmware
# (A12Z: BCM4378B1, A12X: BCM4377B2), patched arm64e dyld_shared_cache, and
# native bring-up shims.
#
#   sudo scripts/stage-rootfs.sh /Volumes/macOS-iPad [--skip-base-copy] [--no-sudo-check]
#
# Options:
#   --skip-base-copy  Skip copying the base macOS FS DMG (re-apply overlays/drivers only)
#   --minimal-test    Copy only critical boot/GPU/Wi-Fi/launchd subtrees (for fast offline CI/smoke tests)
#   --no-sudo-check   Allow running without root (for non-root sparseimage offline testing)
set -euo pipefail
export COPYFILE_DISABLE=1
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

TARGET="${1:?usage: sudo $0 /Volumes/<TargetAPFSVolume> [--skip-base-copy] [--minimal-test] [--no-sudo-check]}"
shift
SKIP_BASE=0
MINIMAL_TEST=0
NO_SUDO_CHECK=0
while [ $# -gt 0 ]; do
    case "$1" in
        --skip-base-copy) SKIP_BASE=1 ;;
        --minimal-test)   MINIMAL_TEST=1 ;;
        --no-sudo-check)  NO_SUDO_CHECK=1 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

[ -d "$TARGET" ] || { echo "Error: target mountpoint $TARGET does not exist"; exit 1; }
if [ "$NO_SUDO_CHECK" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "Error: must run with sudo to preserve ownership/permissions (or pass --no-sudo-check for offline smoke tests)"
    exit 1
fi

IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1

maybe_chown() {
    if [ "$IS_ROOT" -eq 1 ]; then
        chown "$@"
    fi
}

echo "[1/9] Building up-to-date arm64e shims & helpers (incremental make)..."
make -C "$REPO/shims" all

# --- Locate or decrypt IPAD_BUILD & MAC_BUILD FS DMGs + Cryptex1,AppOS ---
IB="${IPAD_BUILD:?IPAD_BUILD unset}"
MB="${MAC_BUILD:?MAC_BUILD unset}"
IV="${IPAD_VERSION:-$IB}"
MV="${MAC_VERSION:-$MB}"
DMG_IPAD_DIR="$SCRATCH_DIR/dmg/ipad_${IB}"
DMG_MAC_DIR="$SCRATCH_DIR/dmg/mac_${MB}"
DMG_APP_DIR="$SCRATCH_DIR/dmg/mac_${MB}_app"
DMG_SYSOS_DIR="$SCRATCH_DIR/dmg/mac_${MB}_sysos"
DMG_ROSETTA_DIR="$SCRATCH_DIR/dmg/mac_${MB}_rosetta"
mkdir -p "$DMG_IPAD_DIR" "$DMG_MAC_DIR" "$DMG_APP_DIR" "$DMG_SYSOS_DIR" "$DMG_ROSETTA_DIR"

find_plain_dmg() {
    find "$1" -maxdepth 2 -type f -name '*.dmg' ! -name '._*' 2>/dev/null | head -n 1 || true
}

IPAD_FS_DMG="$(find_plain_dmg "$DMG_IPAD_DIR")"
if [ -z "$IPAD_FS_DMG" ]; then
    echo "[*] Extracting & decrypting iPadOS ${IV} (${IB}) FS DMG..."
    "$IPSW" extract --dmg fs "$IPAD_IPSW" -o "$DMG_IPAD_DIR"
    AEA="$(find "$DMG_IPAD_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
    [ -n "$AEA" ] && "$IPSW" fw aea -o "$DMG_IPAD_DIR" "$AEA"
    IPAD_FS_DMG="$(find_plain_dmg "$DMG_IPAD_DIR")"
fi

MAC_FS_DMG="$(find_plain_dmg "$DMG_MAC_DIR")"
if [ -z "$MAC_FS_DMG" ]; then
    echo "[*] Extracting & decrypting macOS ${MV} (${MB}) FS DMG..."
    "$IPSW" extract --dmg fs "$MAC_IPSW" -o "$DMG_MAC_DIR"
    AEA="$(find "$DMG_MAC_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
    [ -n "$AEA" ] && "$IPSW" fw aea -o "$DMG_MAC_DIR" "$AEA"
    MAC_FS_DMG="$(find_plain_dmg "$DMG_MAC_DIR")"
fi

APP_CRYPTEX_DMG="$(find_plain_dmg "$DMG_APP_DIR")"
if [ -z "$APP_CRYPTEX_DMG" ]; then
    echo "[*] Extracting macOS ${MV} (${MB}) Cryptex1,AppOS (Safari/WebKit) DMG..."
    APP_DMG_NAME="$("$PYTHON" - "$MAC_IPSW" <<'PY'
import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    bm = plistlib.loads(z.read("BuildManifest.plist"))
for bi in bm["BuildIdentities"]:
    m = bi.get("Manifest", {})
    if "Cryptex1,AppOS" in m:
        print(m["Cryptex1,AppOS"]["Info"]["Path"])
        break
PY
)"
    unzip -j -o "$MAC_IPSW" "$APP_DMG_NAME" -d "$DMG_APP_DIR" >/dev/null
    APP_CRYPTEX_DMG="$(find_plain_dmg "$DMG_APP_DIR")"
fi

SYSOS_CRYPTEX_DMG="$(find_plain_dmg "$DMG_SYSOS_DIR")"
if [ -z "$SYSOS_CRYPTEX_DMG" ]; then
    echo "[*] Extracting & decrypting macOS ${MV} (${MB}) arm64e Cryptex1,SystemOS (DriverKit DSC + iOSSupport + usr/lib)..."
    SYSOS_DMG_NAME="$("$PYTHON" - "$MAC_IPSW" <<'PY'
import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    bm = plistlib.loads(z.read("BuildManifest.plist"))
# Prefer arm64e (non-x1) board such as j274ap (M1 Mac mini) or vma2macosap
chosen = None
for bi in bm["BuildIdentities"]:
    dc = bi.get("Info", {}).get("DeviceClass", "")
    m = bi.get("Manifest", {})
    if "Cryptex1,SystemOS" in m:
        p = m["Cryptex1,SystemOS"]["Info"]["Path"]
        if dc in ("j274ap", "j313ap", "vma2macosap"):
            chosen = p
            break
        if chosen is None:
            chosen = p
print(chosen or "")
PY
)"
    if [ -n "$SYSOS_DMG_NAME" ]; then
        unzip -j -o "$MAC_IPSW" "$SYSOS_DMG_NAME" -d "$DMG_SYSOS_DIR" >/dev/null
        AEA="$(find "$DMG_SYSOS_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
        if [ -n "$AEA" ]; then
            "$IPSW" fw aea -o "$DMG_SYSOS_DIR" "$AEA"
            rm -f "$AEA"
        fi
        SYSOS_CRYPTEX_DMG="$(find_plain_dmg "$DMG_SYSOS_DIR")"
    fi
fi

STAGE_ROSETTA_CRYPTEX="${MACOSONIPAD_STAGE_ROSETTA_CRYPTEX:-1}"
ROSETTA_CRYPTEX_DMG=""
if [ "$STAGE_ROSETTA_CRYPTEX" -eq 1 ] && [ "$MINIMAL_TEST" -eq 0 ]; then
    ROSETTA_CRYPTEX_DMG="$(find_plain_dmg "$DMG_ROSETTA_DIR")"
    if [ -z "$ROSETTA_CRYPTEX_DMG" ]; then
        echo "[*] Extracting macOS ${MV} (${MB}) Cryptex1,RosettaOS (x86_64/AOT shared caches) DMG..."
        ROSETTA_DMG_NAME="$("$PYTHON" - "$MAC_IPSW" <<'PY'
import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    bm = plistlib.loads(z.read("BuildManifest.plist"))
for bi in bm["BuildIdentities"]:
    m = bi.get("Manifest", {})
    if "Cryptex1,RosettaOS" in m:
        print(m["Cryptex1,RosettaOS"]["Info"]["Path"])
        break
PY
)"
        if [ -n "$ROSETTA_DMG_NAME" ]; then
            unzip -j -o "$MAC_IPSW" "$ROSETTA_DMG_NAME" -d "$DMG_ROSETTA_DIR" >/dev/null
            AEA="$(find "$DMG_ROSETTA_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
            if [ -n "$AEA" ]; then
                "$IPSW" fw aea -o "$DMG_ROSETTA_DIR" "$AEA"
                rm -f "$AEA"
            fi
            ROSETTA_CRYPTEX_DMG="$(find_plain_dmg "$DMG_ROSETTA_DIR")"
        fi
    fi
fi

MAC_MNT="/tmp/macosonipad_stage_mac_$$"
IPAD_MNT="/tmp/macosonipad_stage_ipad_$$"
APP_MNT="/tmp/macosonipad_stage_app_$$"
SYSOS_MNT="/tmp/macosonipad_stage_sysos_$$"
ROSETTA_MNT="/tmp/macosonipad_stage_rosetta_$$"
ATTACHED_MAC=0
ATTACHED_IPAD=0
ATTACHED_APP=0
ATTACHED_SYSOS=0
ATTACHED_ROSETTA=0

cleanup() {
    [ "$ATTACHED_MAC" -eq 1 ] && hdiutil detach "$MAC_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_IPAD" -eq 1 ] && hdiutil detach "$IPAD_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_APP" -eq 1 ] && hdiutil detach "$APP_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_SYSOS" -eq 1 ] && hdiutil detach "$SYSOS_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_ROSETTA" -eq 1 ] && hdiutil detach "$ROSETTA_MNT" -force >/dev/null 2>&1 || true
    rmdir "$MAC_MNT" "$IPAD_MNT" "$APP_MNT" "$SYSOS_MNT" "$ROSETTA_MNT" 2>/dev/null || true
}
trap cleanup EXIT

# BOARD_FW: firmware directory of the board's own iPadOS release (from scripts/fetch-firmware.sh).
# BOARD_FS: root of the files that iPadOS ships per board (Wi-Fi/Bluetooth firmware, audio tuning, camera
# setup). For the A12Z boards that is the iPadOS file system mounted below. It has nothing for A12X, so
# fetch-firmware.sh puts the files of an A12X board into BOARD_FW (BOARD_FS_OWN=1).
eval "$("$PYTHON" - "$REPO" "${BOARD:-j417}" "$SCRATCH_DIR" <<'PY'
import shlex, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from patcher.boards import get_board, resolve_paths
spec = get_board(sys.argv[2])
paths = resolve_paths(spec, Path(sys.argv[3]))
print(f"BOARD_FW={shlex.quote(str(paths['manifest_dir']))}")
print(f"BOARD_DIR=J{spec.board[1:]}")  # j320x -> J320x, as iPadOS spells it
print(f"BOARD_FS_OWN={int(paths['manifest_dir'] != paths['kernel_manifest_dir'])}")
PY
)"
BOARD_FS="$IPAD_MNT"
if [ "$BOARD_FS_OWN" -eq 1 ]; then
    BOARD_FS="$BOARD_FW"
    if [ ! -e "$BOARD_FS/.board-files-${BOARD}" ]; then
        echo "Error: the iPadOS files of ${BOARD} are missing in $BOARD_FS (run scripts/fetch-firmware.sh)" >&2
        exit 1
    fi
fi

echo "[2/9] Mounting decrypted ${MB}, ${MB} AppOS+SystemOS+RosettaOS Cryptexes, and ${IB} FS DMGs read-only..."
mkdir -p "$MAC_MNT" "$IPAD_MNT" "$APP_MNT" "$SYSOS_MNT" "$ROSETTA_MNT"
OWNERS_ARGS=()
[ "$IS_ROOT" -eq 1 ] && OWNERS_ARGS=(-owners on)
hdiutil attach -readonly -nobrowse ${OWNERS_ARGS[@]+"${OWNERS_ARGS[@]}"} -mountpoint "$MAC_MNT" "$MAC_FS_DMG" >/dev/null
ATTACHED_MAC=1
hdiutil attach -readonly -nobrowse ${OWNERS_ARGS[@]+"${OWNERS_ARGS[@]}"} -mountpoint "$IPAD_MNT" "$IPAD_FS_DMG" >/dev/null
ATTACHED_IPAD=1
hdiutil attach -readonly -nobrowse ${OWNERS_ARGS[@]+"${OWNERS_ARGS[@]}"} -mountpoint "$APP_MNT" "$APP_CRYPTEX_DMG" >/dev/null
ATTACHED_APP=1
if [ -n "$SYSOS_CRYPTEX_DMG" ]; then
    hdiutil attach -readonly -nobrowse ${OWNERS_ARGS[@]+"${OWNERS_ARGS[@]}"} -mountpoint "$SYSOS_MNT" "$SYSOS_CRYPTEX_DMG" >/dev/null
    ATTACHED_SYSOS=1
fi
if [ -n "$ROSETTA_CRYPTEX_DMG" ]; then
    hdiutil attach -readonly -nobrowse ${OWNERS_ARGS[@]+"${OWNERS_ARGS[@]}"} -mountpoint "$ROSETTA_MNT" "$ROSETTA_CRYPTEX_DMG" >/dev/null
    ATTACHED_ROSETTA=1
fi

# --- Copy macOS base rootfs ---
if [ "$SKIP_BASE" -eq 0 ]; then
    if [ "$MINIMAL_TEST" -eq 1 ]; then
        echo "[3/9] Minimal offline smoke test copy of boot-critical ${MB} subtrees into $TARGET..."
        mkdir -p "$TARGET/sbin" "$TARGET/bin" "$TARGET/usr/sbin" "$TARGET/usr/libexec" \
                 "$TARGET/usr/share/firmware/wifi" "$TARGET/usr/share/firmware/bluetooth" \
                 "$TARGET/System/Library/Extensions" \
                 "$TARGET/System/Library/PrivateFrameworks" \
                 "$TARGET/System/Library/Filesystems/apfs.fs/Contents/Resources" \
                 "$TARGET/System/Library/DriverExtensions" \
                 "$TARGET/System/Library/LaunchDaemons" \
                 "$TARGET/System/Library/CoreServices" \
                 "$TARGET/System/Volumes" "$TARGET/System/Cryptexes" \
                 "$TARGET/private/etc" "$TARGET/private/var/db" "$TARGET/private/tmp"
        cp "$MAC_MNT/sbin/launchd" "$TARGET/sbin/launchd"
        chmod 755 "$TARGET/sbin/launchd"
        cp "$MAC_MNT/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util" \
           "$TARGET/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util"
        chmod 755 "$TARGET/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util"
        cp "$MAC_MNT/System/Library/LaunchDaemons/com.apple.WindowServer.plist" \
           "$TARGET/System/Library/LaunchDaemons/"
        cp "$MAC_MNT/System/Library/LaunchDaemons/com.apple.loginwindow.plist" \
           "$TARGET/System/Library/LaunchDaemons/"
        rsync -aH "$MAC_MNT/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/" \
                  "$TARGET/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/"
        ln -sfn ../../System/Volumes/Preboot/Cryptexes/OS "$TARGET/System/Cryptexes/OS"
        ln -sfn private/etc "$TARGET/etc"
        ln -sfn private/var "$TARGET/var"
        ln -sfn private/tmp "$TARGET/tmp"
    else
        echo "[3/9] Copying macOS ${MV} (${MB}) arm64e rootfs into $TARGET (stripping M2-M6 AGX bloat, keeping Rosetta runtime)..."
        RSYNC_EXTRA=()
        if rsync --info=help >/dev/null 2>&1; then
            RSYNC_EXTRA=(--info=progress2)
        else
            RSYNC_EXTRA=(--stats)
        fi
        RSYNC_RC=0
        rsync -aH "${RSYNC_EXTRA[@]}" \
            --exclude='/.file' \
            --exclude='/System/Library/Extensions/AGXMetalG14*' \
            --exclude='/System/Library/Extensions/AGXMetalG15*' \
            --exclude='/System/Library/Extensions/AGXMetalG16*' \
            --exclude='/System/Library/Extensions/AGXMetalG17*' \
            --exclude='/System/Library/Extensions/AGXMetalG18*' \
            --exclude='/System/Library/Extensions/AGXMetalG19*' \
            --exclude='/System/x86Support/*' \
            --exclude='/dev/*' \
            "$MAC_MNT/" "$TARGET/" || RSYNC_RC=$?
        if [ "$RSYNC_RC" -ne 0 ]; then
            if [ "$NO_SUDO_CHECK" -eq 1 ] && [ "$RSYNC_RC" -eq 23 ]; then
                echo "  [!] Non-root rsync skipped root-only template files (rc=23); continuing..."
            else
                exit "$RSYNC_RC"
            fi
        fi

        # Populate the writable macOS Data skeleton (/private/etc, /private/var, /Library,
        # /Applications, /Users, /Volumes, /usr/local, CoreTypes Library, etc.) from
        # /System/Library/Templates/Data/ since single-volume iPadOS APFS has no firmlinks.
        if [ -d "$MAC_MNT/System/Library/Templates/Data" ]; then
            echo "[3b/9] Populating macOS Data skeleton from /System/Library/Templates/Data/..."
            TPL_RC=0
            rsync -aH "$MAC_MNT/System/Library/Templates/Data/" "$TARGET/" || TPL_RC=$?
            if [ "$TPL_RC" -ne 0 ]; then
                if [ "$NO_SUDO_CHECK" -eq 1 ] && [ "$TPL_RC" -eq 23 ]; then
                    echo "  [!] Non-root rsync skipped root-only Data template files (rc=23); continuing..."
                else
                    exit "$TPL_RC"
                fi
            fi
        fi
    fi
else
    echo "[3/9] Skipping base rootfs copy (--skip-base-copy)."
fi

# --- Single-volume firmlink-free layout + Cryptexes (OS DSC + App Safari/WebKit) ---
echo "[4/9] Configuring single-volume APFS layout, AppOS Cryptex (Safari/WebKit), & patched ${MB} DSC..."
STAGE_USER="${IPAD_MACOS_USER:-mac}"
STAGE_FULLNAME="${IPAD_MACOS_FULLNAME:-Mac}"
mkdir -p "$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld" \
         "$TARGET/System/Volumes/Preboot/Cryptexes/App" \
         "$TARGET/System/Cryptexes" \
         "$TARGET/usr/local/libexec" \
         "$TARGET/Library/LaunchDaemons" "$TARGET/Library/Preferences" \
         "$TARGET/private/var/root/.ssh" "$TARGET/private/var/db/dslocal/nodes/Default/users" \
         "$TARGET/private/var/db/powerlog" \
         "$TARGET/private/tmp" "$TARGET/Users/$STAGE_USER" "$TARGET/dev"

# Single-volume Data layout (iPadOS apfs.kext lacks macOS volume-group firmlinks).
# IMPORTANT: /System/Volumes/Data MUST be a real directory, NOT a symlink to /!
# If it is a symlink to /, LaunchServices BindingManager hashes file:///System/Volumes/Data/
# to the same LinkBinding as file:///, crashing Finder in LinkBinding.mm:150 (_linkedBinding != this).
rm -rf "$TARGET/System/Volumes/Data"
mkdir -p "$TARGET/System/Volumes/Data"
for d in Applications Library Users private var etc tmp opt cores home; do
    if [ -e "$TARGET/$d" ]; then
        ln -sfn "/$d" "$TARGET/System/Volumes/Data/$d"
    fi
done
mkdir -p "$TARGET/System/Library/AssetsV2" "$TARGET/System/Library/PreinstalledAssetsV2"
for rel in System/Library/Assets System/Library/PreinstalledAssets System/Library/AssetsV2 \
           System/Library/PreinstalledAssetsV2 System/Library/Caches System/Library/Preferences \
           System/Library/Speech System/Library/CoreServices/CoreTypes.bundle/Contents/Library \
           usr/local usr/libexec/cups usr/share/snmp pkg; do
    if [ -e "$TARGET/$rel" ]; then
        mkdir -p "$TARGET/System/Volumes/Data/$(dirname "$rel")"
        ln -sfn "/$rel" "$TARGET/System/Volumes/Data/$rel"
    fi
done
# Remove self-referential /.VolumeIcon.icns -> System/Volumes/Data/.VolumeIcon.icns
if [ -L "$TARGET/.VolumeIcon.icns" ]; then
    rm -f "$TARGET/.VolumeIcon.icns"
fi
chmod 1777 "$TARGET/private/tmp"

# Stage Cryptex1,AppOS (Safari.app, Web App.app, WebKit/Safari agents)
rsync -aH "$APP_MNT/" "$TARGET/System/Volumes/Preboot/Cryptexes/App/"
# Stage Cryptex1,SystemOS non-DSC runtime (DriverKit DSC, iOSSupport Catalyst frameworks, usr/lib)
if [ "$ATTACHED_SYSOS" -eq 1 ]; then
    rsync -aH --exclude='/System/Library/dyld/*' "$SYSOS_MNT/" "$TARGET/System/Volumes/Preboot/Cryptexes/OS/"
fi
# Stage Cryptex1,RosettaOS (x86_64 dyld_shared_cache + AOT shared caches for Rosetta 2; optional, ~16.5 GB)
if [ "$ATTACHED_ROSETTA" -eq 1 ]; then
    ln -sfn ../../System/Volumes/Preboot/Cryptexes/Rosetta "$TARGET/System/Cryptexes/Rosetta"
    echo "  [*] Staging Cryptex1,RosettaOS (x86_64 + AOT shared caches)..."
    mkdir -p "$TARGET/System/Volumes/Preboot/Cryptexes/Rosetta"
    rsync -aH "$ROSETTA_MNT/" "$TARGET/System/Volumes/Preboot/Cryptexes/Rosetta/"
else
    rm -rf "$TARGET/System/Volumes/Preboot/Cryptexes/Rosetta"
    rm -f "$TARGET/System/Cryptexes/Rosetta"
fi
ln -sfn ../../System/Volumes/Preboot/Cryptexes/OS "$TARGET/System/Cryptexes/OS"
ln -sfn ../../System/Volumes/Preboot/Cryptexes/App "$TARGET/System/Cryptexes/App"
mkdir -p "$TARGET/private/preboot"
ln -sfn /System/Volumes/Preboot/Cryptexes "$TARGET/private/preboot/Cryptexes"

# Install arm64e dyld_shared_cache & patch subcaches .01 (OSAtomicFifo+IOSurface) + .05 (IOGPU+IOAccel)
DSC_DIR="$SCRATCH_DIR/dsc_mac_${MB}/${MB}__MacOS"
TARGET_DYLD="$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"
RETAG_CACHE="$SCRATCH_DIR/retagged_g9g12_${IB}"
mkdir -p "$RETAG_CACHE"

if [ ! -f "$DSC_DIR/dyld_shared_cache_arm64e" ]; then
    FOUND_MAC_DSC="$(find "$SCRATCH_DIR/dsc_mac_${MB}" -maxdepth 2 -type f -name 'dyld_shared_cache_arm64e' 2>/dev/null | head -n 1 || true)"
    if [ -n "$FOUND_MAC_DSC" ]; then
        DSC_DIR="$(dirname "$FOUND_MAC_DSC")"
    elif [ "$ATTACHED_SYSOS" -eq 1 ] && [ -f "$SYSOS_MNT/System/Library/dyld/dyld_shared_cache_arm64e" ]; then
        echo "[*] Copying macOS ${MV} (${MB}) arm64e dyld_shared_cache from mounted Cryptex1,SystemOS DMG..."
        DSC_TMP="$SCRATCH_DIR/dsc_mac_${MB}/.tmp_${MB}_$$"
        rm -rf "$DSC_TMP"
        mkdir -p "$DSC_TMP"
        for f in "$SYSOS_MNT"/System/Library/dyld/dyld_shared_cache_arm64e*; do
            base="$(basename "$f")"
            [[ "$base" == ._* ]] && continue
            [[ "$base" == *.symbols ]] && continue
            cp "$f" "$DSC_TMP/$base"
        done
        rm -rf "$DSC_DIR"
        mv "$DSC_TMP" "$DSC_DIR"
    else
        echo "[*] Extracting macOS ${MV} (${MB}) arm64e dyld_shared_cache..."
        mkdir -p "$SCRATCH_DIR/dsc_mac_${MB}"
        "$IPSW" extract --dyld --dyld-arch arm64e --device Macmini9,1 "$MAC_IPSW" -o "$SCRATCH_DIR/dsc_mac_${MB}"
        FOUND_MAC_DSC="$(find "$SCRATCH_DIR/dsc_mac_${MB}" -maxdepth 2 -type f -name 'dyld_shared_cache_arm64e' 2>/dev/null | head -n 1 || true)"
        [ -n "$FOUND_MAC_DSC" ] && DSC_DIR="$(dirname "$FOUND_MAC_DSC")"
    fi
fi
if [ "$MINIMAL_TEST" -eq 1 ]; then
    echo "  [--minimal-test] Copying subcaches .01, .05, .07, .13, .15, & .17 to exercise tools/patch_dsc.py end-to-end..."
    cp "$DSC_DIR/dyld_shared_cache_arm64e" "$TARGET_DYLD/dyld_shared_cache_arm64e"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.01" "$TARGET_DYLD/dyld_shared_cache_arm64e.01"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.05" "$TARGET_DYLD/dyld_shared_cache_arm64e.05"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.07" "$TARGET_DYLD/dyld_shared_cache_arm64e.07"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.13" "$TARGET_DYLD/dyld_shared_cache_arm64e.13"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.15" "$TARGET_DYLD/dyld_shared_cache_arm64e.15"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.17" "$TARGET_DYLD/dyld_shared_cache_arm64e.17"
else
    for f in "$DSC_DIR"/dyld_shared_cache_arm64e*; do
        base="$(basename "$f")"
        [[ "$base" == ._* ]] && continue
        [[ "$base" == *.symbols ]] && continue
        cp "$f" "$TARGET_DYLD/$base"
    done
fi
_DSC_ISA_FLAGS=()
case "${BOARD:-j417}" in
    j417|j418|j420|j421|j317|j318|j320|j321) ;; # T8027 (A12X/A12Z) uses 47-bit VA (T0SZ=17) -> keep stock 47-bit ISA_MASK
    *) _DSC_ISA_FLAGS=(--narrow-isa-mask) ;;    # T8020 (A12) uses 39-bit VA -> narrow ISA_MASK to 43-bit
esac
"$PYTHON" "$REPO/tools/patch_dsc.py" "$TARGET_DYLD" --ref-dsc "$DSC_DIR/dyld_shared_cache_arm64e" --cdhash-out "$SCRATCH_DIR/dsc_mac_${MB}/patched_dsc_cdhashes.txt" ${_DSC_ISA_FLAGS[@]+"${_DSC_ISA_FLAGS[@]}"}
cp "$SCRATCH_DIR/dsc_mac_${MB}/patched_dsc_cdhashes.txt" "$RETAG_CACHE/patched_dsc_cdhashes_${MB}.txt"
rm -rf "$TARGET/System/Library/dyld"
ln -sfn ../Volumes/Preboot/Cryptexes/OS/System/Library/dyld "$TARGET/System/Library/dyld"

# --- Install stock-launchd-compatible helpers (ZERO DYLD_INSERT_LIBRARIES!) ---
echo "[5/9] Installing apfs_boot_util, absentd, and set_default_audio (keeping stock unmodified /sbin/launchd as PID 1)..."
install -m 755 "$REPO/out/shims/absentd" "$TARGET/usr/local/libexec/absentd"

# hdiutil attach: the legacy disk image driver of iPadOS only has the in-kernel drive (shims/hdiutil_shim.m)
[ -x "$REPO/out/shims/hdiutil_shim" ] || make -C "$REPO/shims" all
if [ -f "$TARGET/usr/bin/hdiutil" ] && [ ! -f "$TARGET/usr/bin/hdiutil.orig" ]; then
    mv "$TARGET/usr/bin/hdiutil" "$TARGET/usr/bin/hdiutil.orig"
fi
if [ -f "$TARGET/usr/bin/hdiutil.orig" ]; then
    install -m 755 "$REPO/out/shims/hdiutil_shim" "$TARGET/usr/bin/hdiutil"
    maybe_chown root:wheel "$TARGET/usr/bin/hdiutil" "$TARGET/usr/bin/hdiutil.orig"
fi

mkdir -p "$TARGET/usr/local/bin" "$TARGET/usr/local/lib"
TRANSPLANTED_DIR="$SCRATCH_DIR/transplanted"
mkdir -p "$TRANSPLANTED_DIR"
install -m 755 "$REPO/out/shims/set_default_audio" "$TARGET/usr/local/bin/set_default_audio"
install -m 755 "$REPO/out/shims/mt_probe" "$TARGET/usr/local/bin/mt_probe"
install -m 755 "$REPO/out/shims/smc_dump" "$TARGET/usr/local/bin/smc_dump"
install -m 755 "$REPO/out/shims/ipad_buttond" "$TARGET/usr/local/bin/ipad_buttond"
install -m 755 "$REPO/out/shims/ipad_rotated" "$TARGET/usr/local/bin/ipad_rotated"
install -m 755 "$REPO/out/shims/hid_prefs_sync" "$TARGET/usr/local/bin/hid_prefs_sync"
install -m 755 "$REPO/out/shims/awc_enable" "$TARGET/usr/local/bin/awc_enable"
install -m 755 "$REPO/out/shims/pencil_pair" "$TARGET/usr/local/bin/pencil_pair"
install -m 755 "$REPO/out/shims/pencil_hid_bridge" "$TARGET/usr/local/bin/pencil_hid_bridge"
install -m 755 "$REPO/out/shims/kbd_power" "$TARGET/usr/local/bin/kbd_power"
install -m 755 "$REPO/out/shims/trackpad_bridge" "$TARGET/usr/local/bin/trackpad_bridge"
install -m 755 "$REPO/out/shims/libbt_btsync.dylib" "$TARGET/usr/local/lib/libbt_btsync.dylib"
install -m 755 "$REPO/out/shims/libbtleserver_stub.dylib" "$TARGET/usr/local/lib/libbtleserver_stub.dylib"
install -m 755 "$REPO/out/shims/libbtleserver_stub_bb.dylib" "$TARGET/usr/local/lib/libbtleserver_stub_bb.dylib"
install -m 755 "$REPO/out/shims/libbtleserver_stub_sl.dylib" "$TARGET/usr/local/lib/libbtleserver_stub_sl.dylib"
install -m 755 "$REPO/out/shims/libbtleserver_stub_vv.dylib" "$TARGET/usr/local/lib/libbtleserver_stub_vv.dylib"
if [ -f "$REPO/out/shims/cameracaptured_h10" ]; then
    install -m 755 "$REPO/out/shims/cameracaptured_h10" "$TARGET/usr/local/bin/cameracaptured_h10"
    cp "$REPO/out/shims/cameracaptured_h10" "$TRANSPLANTED_DIR/cameracaptured_h10"
fi
if [ -f "$REPO/out/shims/libAppleCVHWA_ipad.dylib" ]; then
    install -m 755 "$REPO/out/shims/libAppleCVHWA_ipad.dylib" "$TARGET/usr/local/lib/libAppleCVHWA_ipad.dylib"
    cp "$REPO/out/shims/libAppleCVHWA_ipad.dylib" "$TRANSPLANTED_DIR/libAppleCVHWA_ipad.dylib"
fi
if [ -d "$REPO/out/shims/AURotationShading.component" ]; then
    rm -rf "$TARGET/System/Library/Components/AURotationShading.component"
    ditto "$REPO/out/shims/AURotationShading.component" "$TARGET/System/Library/Components/AURotationShading.component"
    maybe_chown -R root:wheel "$TARGET/System/Library/Components/AURotationShading.component"
    cp "$REPO/out/shims/AURotationShading.component/Contents/MacOS/AURotationShading" "$TRANSPLANTED_DIR/AURotationShading"
fi
if [ -d "$REPO/out/shims/TouchRotateServiceFilter.plugin" ]; then
    mkdir -p "$TARGET/System/Library/HIDPlugins/ServiceFilters"
    rm -rf "$TARGET/System/Library/HIDPlugins/ServiceFilters/TouchRotateServiceFilter.plugin"
    ditto "$REPO/out/shims/TouchRotateServiceFilter.plugin" "$TARGET/System/Library/HIDPlugins/ServiceFilters/TouchRotateServiceFilter.plugin"
    maybe_chown -R root:wheel "$TARGET/System/Library/HIDPlugins/ServiceFilters/TouchRotateServiceFilter.plugin"
    cp "$REPO/out/shims/TouchRotateServiceFilter.plugin/Contents/MacOS/TouchRotateServiceFilter" "$TRANSPLANTED_DIR/TouchRotateServiceFilter"
fi
if [ -d "$REPO/out/shims/WindowServerTransportAllow.feature" ]; then
    mkdir -p "$TARGET/System/Library/CoreAccessories/PlugIns/Features"
    rm -rf "$TARGET/System/Library/CoreAccessories/PlugIns/Features/WindowServerTransportAllow.feature"
    ditto "$REPO/out/shims/WindowServerTransportAllow.feature" "$TARGET/System/Library/CoreAccessories/PlugIns/Features/WindowServerTransportAllow.feature"
    maybe_chown -R root:wheel "$TARGET/System/Library/CoreAccessories/PlugIns/Features/WindowServerTransportAllow.feature"
    cp "$REPO/out/shims/WindowServerTransportAllow.feature/Contents/MacOS/WindowServerTransportAllow" "$TRANSPLANTED_DIR/WindowServerTransportAllow"
fi
if [ -d "$REPO/rotation_control" ]; then
    make -C "$REPO/rotation_control" all >/dev/null
fi
if [ -d "$REPO/out/rotation_control/Rotation Lock.app" ]; then
    mkdir -p "$TARGET/System/Library/CoreServices"
    rm -rf "$TARGET/System/Library/CoreServices/RotationLock.app" "$TARGET/System/Library/CoreServices/Rotation Lock.app" "$TARGET/Library/Application Support/macOSOniPad/Rotation Lock.app"
    ditto "$REPO/out/rotation_control/Rotation Lock.app" "$TARGET/System/Library/CoreServices/Rotation Lock.app"
    maybe_chown -R root:wheel "$TARGET/System/Library/CoreServices/Rotation Lock.app"
    cp "$REPO/out/rotation_control/Rotation Lock.app/Contents/MacOS/RotationLock" "$TRANSPLANTED_DIR/RotationLock"
    cp "$REPO/out/rotation_control/Rotation Lock.app/Contents/PlugIns/RotationLockControl.appex/Contents/MacOS/RotationLockControl" "$TRANSPLANTED_DIR/RotationLockControl"
fi
if [ -d "$REPO/flashlight_control" ]; then
    make -C "$REPO/flashlight_control" all >/dev/null
fi
if [ -d "$REPO/out/flashlight_control/Flashlight.app" ]; then
    mkdir -p "$TARGET/System/Library/CoreServices"
    rm -rf "$TARGET/System/Library/CoreServices/Flashlight.app"
    ditto "$REPO/out/flashlight_control/Flashlight.app" "$TARGET/System/Library/CoreServices/Flashlight.app"
    maybe_chown -R root:wheel "$TARGET/System/Library/CoreServices/Flashlight.app"
    cp "$REPO/out/flashlight_control/Flashlight.app/Contents/MacOS/Flashlight" "$TRANSPLANTED_DIR/Flashlight"
    cp "$REPO/out/flashlight_control/Flashlight.app/Contents/PlugIns/FlashlightControl.appex/Contents/MacOS/FlashlightControl" "$TRANSPLANTED_DIR/FlashlightControl"
fi

VOLUME_LAYOUT="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
CRYPTEX_MODE="${MACOSONIPAD_CRYPTEX:-native}"

APFS_BU="$TARGET/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util"
if [ -f "$APFS_BU" ] && [ ! -f "${APFS_BU}.orig" ]; then
    mv "$APFS_BU" "${APFS_BU}.orig"
fi
install -m 755 "$REPO/out/shims/apfs_boot_util" "$APFS_BU"

# Ensure stock /sbin/launchd is untouched (restore if a previous run installed launchd_wrapper)
if [ -f "$TARGET/sbin/launchd.real" ]; then
    mv "$TARGET/sbin/launchd.real" "$TARGET/sbin/launchd"
fi
rm -f "$TARGET/usr/local/lib/libmacos_compat.dylib" "$TARGET/Library/LaunchDaemons/local.a12z.compat-env.plist" "$TARGET/Library/LaunchDaemons/local.macosonipad.compat-env.plist"

# Never overwrite /usr/libexec/mobileactivationd with absentd: absentd sleeps forever in
# dispatch_main() without closing its Mach service port, causing synchronous XPC callers
# such as lskdd (MediaToolbox PKDGetSystemCPC in Music.app and TV.app) to block 30s x 4 = 120s.
# Keeping stock mobileactivationd on disk and retiring its LaunchDaemon plist (alongside
# disabled.plist) prevents launchd from registering its MachServices/LaunchEvents and
# crash-looping on missing BootPolicy.kext, so findmydeviced (system_profiler) and lskdd
# (TV.app / Music.app) get an immediate rejection (<0.3s) with zero timeouts or hangs.
if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.mobileactivationd.plist" ]; then
    mv "$TARGET/System/Library/LaunchDaemons/com.apple.mobileactivationd.plist" \
       "$TARGET/System/Library/LaunchDaemons/com.apple.mobileactivationd.plist.disabled"
fi
# launchd ignores disabled.plist for this one ("service label is in force-enabled list"). Its cleanup service would
# mount the Update volume of iPadOS read-write, rewrite the update records there, and may even erase it.
if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.mobile.softwareupdated.plist" ]; then
    mv "$TARGET/System/Library/LaunchDaemons/com.apple.mobile.softwareupdated.plist" \
       "$TARGET/System/Library/LaunchDaemons/com.apple.mobile.softwareupdated.plist.disabled"
fi
ABSENT_DAEMONS=()
if [ "$CRYPTEX_MODE" != "native" ]; then
    ABSENT_DAEMONS+=("$TARGET/usr/libexec/cryptexd")
else
    echo "  [*] Native Cryptex mode: preserving stock macOS /usr/libexec/cryptexd and /usr/libexec/mobileactivationd"
fi
for d in ${ABSENT_DAEMONS[@]+"${ABSENT_DAEMONS[@]}"}; do
    if [ -f "$d" ] && [ ! -f "${d}.orig" ]; then
        mv "$d" "${d}.orig"
        cp "$TARGET/usr/local/libexec/absentd" "$d"
        chmod 755 "$d"
    fi
done

# --- Transplant, uncache (LC_DYLD_CHAINED_FIXUPS), & retag ALL 4 iPadOS (${IB}) G9G12 Metal binaries ---
echo "[6/9] Uncaching & retagging iPadOS ${IV} (${IB}) G9G12 Metal GPU stack..."
IPAD_DSC="$(find "$SCRATCH_DIR/dsc_ipad_${IB}" -maxdepth 2 -type f -name 'dyld_shared_cache_arm64e' 2>/dev/null | head -n 1 || true)"
if [ -z "$IPAD_DSC" ] || [ ! -f "$IPAD_DSC" ]; then
    echo "[*] Extracting iPadOS ${IV} (${IB}) arm64e dyld_shared_cache..."
    mkdir -p "$SCRATCH_DIR/dsc_ipad_${IB}"
    IPAD_DEV_ARG="${DEVICE_MODEL_RESOLVED:-${DEVICE_MODEL:-}}"
    if [ -n "$IPAD_DEV_ARG" ]; then
        "$IPSW" extract --dyld --dyld-arch arm64e --device "$IPAD_DEV_ARG" "$IPAD_IPSW" -o "$SCRATCH_DIR/dsc_ipad_${IB}" \
            || "$IPSW" extract --dyld --dyld-arch arm64e "$IPAD_IPSW" -o "$SCRATCH_DIR/dsc_ipad_${IB}"
    else
        "$IPSW" extract --dyld --dyld-arch arm64e "$IPAD_IPSW" -o "$SCRATCH_DIR/dsc_ipad_${IB}"
    fi
    IPAD_DSC="$(find "$SCRATCH_DIR/dsc_ipad_${IB}" -maxdepth 2 -type f -name 'dyld_shared_cache_arm64e' 2>/dev/null | head -n 1 || true)"
fi
[ -f "${IPAD_DSC:-}" ] || { echo "Error: Failed to locate extracted iPadOS arm64e dyld_shared_cache under $SCRATCH_DIR/dsc_ipad_${IB}" >&2; exit 1; }

# dyld_info of older Command Line Tools cannot read these binaries ("imports_count exceeds max of 0")
has_export() {
    { xcrun dyld_info -exports "$1" || true; nm -gU "$1" || true; } 2>/dev/null | grep -w "$2" >/dev/null
}

extract_and_retag() {
    local dsc_img="$1"
    local name="$2"
    local dest="$3"
    shift 3
    local need_build=0
    if [ ! -f "$RETAG_CACHE/$name" ]; then
        need_build=1
    elif ! xcrun dyld_info -validate_only "$RETAG_CACHE/$name" >/dev/null 2>&1; then
        echo "  [*] Cached $name failed dyld_info -validate_only; rebuilding via uncache_g9g12.sh..."
        need_build=1
    elif ! otool -l "$RETAG_CACHE/$name" | grep -q "LC_DYLD_CHAINED_FIXUPS"; then
        echo "  [*] Cached $name lacks LC_DYLD_CHAINED_FIXUPS; rebuilding via uncache_g9g12.sh..."
        need_build=1
    fi
    if [ "$need_build" -eq 1 ]; then
        "$REPO/tools/uncache_g9g12.sh" "$IPAD_DSC" "$dsc_img" "$RETAG_CACHE/$name" "$@"
    fi
    mkdir -p "$(dirname "$dest")"
    install -m 755 "$RETAG_CACHE/$name" "$dest"
}

# Derive minimum system version dynamically from the staged macOS SystemVersion.plist
MAC_MIN_VERSION="$(/usr/libexec/PlistBuddy -c 'Print :ProductVersion' "$TARGET/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null | awk -F. '{print $1"."$2}')"
MAC_MIN_VERSION="${MAC_MIN_VERSION:-$(printf '%s' "${MAC_VERSION:-26.0}" | awk -F. '{print $1"."$2}')}"

# 6a. AGXMetalA12.bundle (clean macOS Contents/MacOS + Contents/Frameworks/libagxa12_macos_glue.dylib)
A12_DST="$TARGET/System/Library/Extensions/AGXMetalA12.bundle"
rm -rf "$A12_DST"
mkdir -p "$A12_DST/Contents/MacOS" "$A12_DST/Contents/Frameworks" "$A12_DST/Contents/Resources"
rsync -aH --exclude='_CodeSignature' --exclude='Info.plist' \
      "$IPAD_MNT/System/Library/Extensions/AGXMetalA12.bundle/" "$A12_DST/Contents/Resources/"
cp "$IPAD_MNT/System/Library/Extensions/AGXMetalA12.bundle/Info.plist" "$A12_DST/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleSupportedPlatforms:0 MacOSX" "$A12_DST/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :DTPlatformName macosx" "$A12_DST/Contents/Info.plist" || true
/usr/libexec/PlistBuddy -c "Delete :UIDeviceFamily" "$A12_DST/Contents/Info.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Delete :MinimumOSVersion" "$A12_DST/Contents/Info.plist" 2>/dev/null || true
/usr/libexec/PlistBuddy -c "Add :LSMinimumSystemVersion string $MAC_MIN_VERSION" "$A12_DST/Contents/Info.plist" 2>/dev/null || \
    /usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion $MAC_MIN_VERSION" "$A12_DST/Contents/Info.plist"
install -m 755 "$REPO/out/shims/libagxa12_macos_glue.dylib" \
        "$A12_DST/Contents/Frameworks/libagxa12_macos_glue.dylib"
ln -sfn "/System/Library/Extensions/AGXMetalA12.bundle/Contents/Frameworks/libagxa12_macos_glue.dylib" \
        "$TARGET/usr/lib/libagx.dylib"
# If Rosetta staging is disabled, never reuse a universal (x86_64+arm64e) cached AGXMetalA12:
# the x86_64 slice is only needed by Rosetta, and codesign cannot re-seal a universal binary
# that already carries per-slice signatures (bundle _CodeSignature would be missing).
if [ "${STAGE_ROSETTA_CRYPTEX:-1}" -ne 1 ] && [ -f "$RETAG_CACHE/AGXMetalA12" ] && \
   lipo -info "$RETAG_CACHE/AGXMetalA12" 2>/dev/null | grep -q "x86_64"; then
    echo "  [*] Rosetta disabled but cached AGXMetalA12 is universal; rebuilding thin arm64e..."
    rm -f "$RETAG_CACHE/AGXMetalA12"
fi
extract_and_retag "/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12" \
                  "AGXMetalA12" "$A12_DST/Contents/MacOS/AGXMetalA12" \
                  --add-dylib "@loader_path/../Frameworks/libagxa12_macos_glue.dylib"
if [ -f "$REPO/out/shims/AGXMetalA12_x86_64" ]; then
    if lipo -info "$A12_DST/Contents/MacOS/AGXMetalA12" 2>/dev/null | grep -q "Non-fat"; then
        A12_ARM64E="$A12_DST/Contents/MacOS/AGXMetalA12.arm64e"
        mv "$A12_DST/Contents/MacOS/AGXMetalA12" "$A12_ARM64E"
    else
        A12_ARM64E="$A12_DST/Contents/MacOS/AGXMetalA12.arm64e"
        lipo "$A12_DST/Contents/MacOS/AGXMetalA12" -thin arm64e -output "$A12_ARM64E"
        rm -f "$A12_DST/Contents/MacOS/AGXMetalA12"
    fi
    # Sign both thin slices with the exact same identifier BEFORE lipo so XNU
    # ubc_cs_blob_add accepts concurrent arm64e + x86_64 slices (avoids EALREADY=37).
    A12_X86="$A12_DST/Contents/MacOS/AGXMetalA12.x86_64"
    cp "$REPO/out/shims/AGXMetalA12_x86_64" "$A12_X86"
    /usr/bin/codesign -f -s - -i com.apple.AGXMetalA12 --timestamp=none "$A12_ARM64E"
    /usr/bin/codesign -f -s - -i com.apple.AGXMetalA12 --timestamp=none "$A12_X86"
    lipo -create -segalign x86_64 4000 -segalign arm64e 4000 \
         "$A12_ARM64E" "$A12_X86" \
         -output "$A12_DST/Contents/MacOS/AGXMetalA12"
    rm -f "$A12_ARM64E" "$A12_X86"
fi
# Sign the whole bundle: codesign rejects the binary inside a bundle without sealed resources.
# StaticTrustCache takes the CDHashes of both slices from the copy in $RETAG_CACHE.
/usr/bin/codesign -f -s - -i com.apple.AGXMetalA12 --timestamp=none "$A12_DST"
cp "$A12_DST/Contents/MacOS/AGXMetalA12" "$RETAG_CACHE/AGXMetalA12"

# Native arm64e Metal proxy daemon for Rosetta 2 x86_64 apps + sandbox allowlist.
# Always install the tiny binary + sandbox allowlist on the System volume so Rosetta can be
# enabled later without touching read-only Macintosh HD; only enable the LaunchDaemon plist
# (on writable Data) when Rosetta is selected.
if [ -f "$REPO/out/shims/agx_metal_proxy" ]; then
    install -m 755 "$REPO/out/shims/agx_metal_proxy" "$TARGET/usr/libexec/agx_metal_proxy"
    if [ "$STAGE_ROSETTA_CRYPTEX" -eq 1 ]; then
        mkdir -p "$TARGET/Library/LaunchDaemons"
        install -m 644 "$REPO/shims/com.macosonipad.agx_metal_proxy.plist" \
                "$TARGET/Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist"
    fi
    SYS_SB="$TARGET/System/Library/Sandbox/Profiles/system.sb"
    if [ -f "$SYS_SB" ] && ! grep -q "com.macosonipad.agx_metal_proxy" "$SYS_SB"; then
        "$PYTHON" -c '
import pathlib, sys
p = pathlib.Path(sys.argv[1])
s = p.read_text()
needle = "(global-name \"com.apple.gpumemd.source\"))"
repl = "(global-name \"com.apple.gpumemd.source\")\n         (global-name \"com.macosonipad.agx_metal_proxy\"))"
if needle in s:
    p.write_text(s.replace(needle, repl, 1))
' "$SYS_SB"
    fi
fi

# 6b. AGXCompilerCoreG9G12.framework (keeps agxa_compiler_hash + ds/ shader library!)
# Replace /usr/lib/libc++.1.dylib -> /usr/lib/libagx.dylib (which re-exports libc++.1.dylib
# AND provides the 6 inline-deduplicated libc++ symbols) so zero extra header padding is needed.
rm -rf "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework"
rsync -aH --exclude='_CodeSignature' "$IPAD_MNT/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/" \
          "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/"
extract_and_retag "/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" \
                  "AGXCompilerCoreG9G12" \
                  "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" \
                  --replace-dylib "/usr/lib/libc++.1.dylib=/usr/lib/libagx.dylib"
/usr/bin/codesign -f -s - --timestamp=none "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" >/dev/null 2>&1
cp "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" "$RETAG_CACHE/AGXCompilerCoreG9G12"

# 6c. AGXGPURawCounterG9G12.framework + AGXGPURawCounterBundleG9G12.bundle
rm -rf "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework" \
       "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle"
rsync -aH --exclude='_CodeSignature' "$IPAD_MNT/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/" \
          "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/"
extract_and_retag "/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/AGXGPURawCounterG9G12" \
                  "AGXGPURawCounterG9G12" \
                  "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/AGXGPURawCounterG9G12"
/usr/bin/codesign -f -s - --timestamp=none "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/AGXGPURawCounterG9G12" >/dev/null 2>&1
cp "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/AGXGPURawCounterG9G12" "$RETAG_CACHE/AGXGPURawCounterG9G12"

rsync -aH --exclude='_CodeSignature' "$IPAD_MNT/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/" \
          "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/"
extract_and_retag "/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/AGXGPURawCounterBundleG9G12" \
                  "AGXGPURawCounterBundleG9G12" \
                  "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/AGXGPURawCounterBundleG9G12"
/usr/bin/codesign -f -s - --timestamp=none "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle" >/dev/null 2>&1
cp "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/AGXGPURawCounterBundleG9G12" "$RETAG_CACHE/AGXGPURawCounterBundleG9G12"

# 6d. H10ISP camera stack (H10ISP.mediacapture, H10ISPServices.framework, applecamerad.ipad)
#     and retagged BuiltinAudioPlugin.driver + the media configs of the board
echo "[6d] Staging H10ISP camera stack, BuiltinAudioPlugin.driver, and ${BOARD:-j417} media configs..."
if extract_and_retag "/System/Library/MediaCapture/H10ISP.mediacapture" \
                  "H10ISP.mediacapture" \
                  "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" \
                  --replace-dylib "/System/Library/PrivateFrameworks/AppleCVHWA.framework/AppleCVHWA=/usr/local/lib/libAppleCVHWA_ipad.dylib" \
                  --weaken-dylib "/System/Library/PrivateFrameworks/JasperDepth.framework/JasperDepth"; then
    /usr/bin/codesign -f -s - --timestamp=none "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" >/dev/null 2>&1
    cp "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" "$TRANSPLANTED_DIR/H10ISP.mediacapture"
elif [ "${BOARD:-j417}" = "j217" ] || [ "${BOARD:-j417}" = "j218" ]; then
    echo "  [!] H10ISP.mediacapture uncache failed on A12 (non-empty __auth_stubs); skipping camera mediacapture (optional)."
    rm -f "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture"
else
    # Non-A12 boards keep upstream behavior: continue with codesign/copy.
    /usr/bin/codesign -f -s - --timestamp=none "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" >/dev/null 2>&1
    cp "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" "$TRANSPLANTED_DIR/H10ISP.mediacapture"
fi

H10S_DST="$TARGET/System/Library/PrivateFrameworks/H10ISPServices.framework"
rm -rf "$H10S_DST"
mkdir -p "$H10S_DST/Versions/A"
extract_and_retag "/System/Library/PrivateFrameworks/H10ISPServices.framework/H10ISPServices" \
                  "H10ISPServices" \
                  "$H10S_DST/Versions/A/H10ISPServices"
/usr/bin/codesign -f -s - --timestamp=none "$H10S_DST/Versions/A/H10ISPServices" >/dev/null 2>&1
ln -sfn A "$H10S_DST/Versions/Current"
ln -sfn Versions/Current/H10ISPServices "$H10S_DST/H10ISPServices"
cp "$H10S_DST/Versions/A/H10ISPServices" "$TRANSPLANTED_DIR/H10ISPServices"

if [ ! -f "$RETAG_CACHE/applecamerad.ipad" ] && [ -f "$IPAD_MNT/usr/libexec/applecamerad" ]; then
    CAM_TMP="$(mktemp -d)"
    cp "$IPAD_MNT/usr/libexec/applecamerad" "$CAM_TMP/applecamerad"
    codesign -d --entitlements ":-" "$CAM_TMP/applecamerad" > "$CAM_TMP/ent.plist" 2>/dev/null || true
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" -o "$RETAG_CACHE/applecamerad.ipad" "$CAM_TMP/applecamerad"
    if [ -s "$CAM_TMP/ent.plist" ]; then
        /usr/bin/codesign -f -s - --timestamp=none --entitlements "$CAM_TMP/ent.plist" "$RETAG_CACHE/applecamerad.ipad" >/dev/null 2>&1
    else
        /usr/bin/codesign -f -s - --timestamp=none "$RETAG_CACHE/applecamerad.ipad" >/dev/null 2>&1
    fi
    rm -rf "$CAM_TMP"
fi
if [ -f "$RETAG_CACHE/applecamerad.ipad" ]; then
    cp "$RETAG_CACHE/applecamerad.ipad" "$TRANSPLANTED_DIR/applecamerad.ipad"
    install -m 755 "$RETAG_CACHE/applecamerad.ipad" "$TARGET/usr/local/bin/applecamerad.ipad"
fi

if [ -d "$IPAD_MNT/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver" ]; then
    BAP_DST="$TARGET/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver"
    rm -rf "$BAP_DST"
    mkdir -p "$BAP_DST/Contents/MacOS"
    cp "$IPAD_MNT/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver/Info.plist" "$BAP_DST/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleSupportedPlatforms:0 MacOSX" "$BAP_DST/Contents/Info.plist" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Set :DTPlatformName macosx" "$BAP_DST/Contents/Info.plist" 2>/dev/null || true
    if [ ! -f "$RETAG_CACHE/BuiltinAudioPlugin" ]; then
        BAP_TMP="$(mktemp -d)"
        cp "$IPAD_MNT/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver/BuiltinAudioPlugin" "$BAP_TMP/BuiltinAudioPlugin"
        "$PYTHON" "$REPO/tools/retag_macos_macho.py" -o "$RETAG_CACHE/BuiltinAudioPlugin" "$BAP_TMP/BuiltinAudioPlugin"
        rm -rf "$BAP_TMP"
    fi
    install -m 755 "$RETAG_CACHE/BuiltinAudioPlugin" "$BAP_DST/Contents/MacOS/BuiltinAudioPlugin"
    /usr/bin/codesign -f -s - --timestamp=none "$BAP_DST" >/dev/null 2>&1
    cp "$BAP_DST/Contents/MacOS/BuiltinAudioPlugin" "$TRANSPLANTED_DIR/BuiltinAudioPlugin"
fi

"$PYTHON" "$REPO/tools/patch_media_configs.py" \
    --target "$TARGET" \
    --ipad-root "$IPAD_MNT" \
    --board-root "$BOARD_FS" \
    --transplanted-dir "$TRANSPLANTED_DIR" \
    --board "${BOARD:-j417}"

# 6d-avd. Hardware Video Decoding (H11G / Clover AVD): transplant iPadOS AVD.videodecoder
# into macOS AppleVideoDecoder.bundle (macOS dropped pre-M1 Clover AVD userland).
# Promotes the 4 CMFactoryFunction entry points into LC_DYLD_EXPORTS_TRIE as an MH_BUNDLE.
AVD_DST="$TARGET/System/Library/Video/Plug-Ins/AppleVideoDecoder.bundle"
if [ -d "$AVD_DST/Contents/MacOS" ]; then
    echo "[6d] Transplanting iPadOS H11G/Clover AVD.videodecoder into AppleVideoDecoder.bundle..."
    if [ -f "$RETAG_CACHE/AppleVideoDecoder" ] && \
       ! has_export "$RETAG_CACHE/AppleVideoDecoder" _AppleAVDWrapperHEVCDecoderCreateInstance; then
        rm -f "$RETAG_CACHE/AppleVideoDecoder"
    fi
    if extract_and_retag "/System/Library/VideoDecoders/AVD.videodecoder" \
                      "AppleVideoDecoder" \
                      "$AVD_DST/Contents/MacOS/AppleVideoDecoder" \
                      --make-bundle \
                      --export-symbol _AppleAVDWrapperHEVCDecoderCreateInstance \
                      --export-symbol _AppleAVDWrapperH264DecoderCreateInstance \
                      --export-symbol _AppleAVDWrapperLghrnDecoderCreateInstance \
                      --export-symbol _AppleAVDWrapperFghrnDecoderCreateInstance; then
        # CodeResources is hardlinked across 6,400+ stock macOS bundles (preserved by rsync -aH),
        # and `codesign` writes it in place. Unlink it first so AppleVideoDecoder.bundle gets its own inode.
        rm -rf "$AVD_DST/Contents/_CodeSignature"
        /usr/bin/codesign -f -s - --timestamp=none "$AVD_DST" >/dev/null 2>&1
        cp "$AVD_DST/Contents/MacOS/AppleVideoDecoder" "$RETAG_CACHE/AppleVideoDecoder"
        cp "$AVD_DST/Contents/MacOS/AppleVideoDecoder" "$TRANSPLANTED_DIR/AppleVideoDecoder"
    elif [ "${BOARD:-j417}" = "j217" ] || [ "${BOARD:-j417}" = "j218" ]; then
        echo "  [!] AVD.videodecoder uncache failed on A12; skipping hardware video decoder (optional)."
        rm -f "$AVD_DST/Contents/MacOS/AppleVideoDecoder"
    else
        # Non-A12 boards keep upstream behavior: continue with codesign/copy.
        rm -rf "$AVD_DST/Contents/_CodeSignature"
        /usr/bin/codesign -f -s - --timestamp=none "$AVD_DST" >/dev/null 2>&1
        cp "$AVD_DST/Contents/MacOS/AppleVideoDecoder" "$RETAG_CACHE/AppleVideoDecoder"
        cp "$AVD_DST/Contents/MacOS/AppleVideoDecoder" "$TRANSPLANTED_DIR/AppleVideoDecoder"
    fi
fi

# 6e. Apple Pencil 2 OOB Bluetooth pairing (CoreAccessories plugins + frameworks)
echo "[6e] Staging Apple Pencil 2 OOB Bluetooth pairing plugins (Platform-Bluetooth, OOBBTPairing-iOS)..."
IAP2_DST="$TARGET/System/Library/PrivateFrameworks/AccessoryiAP2Shim.framework"
rm -rf "$IAP2_DST"
mkdir -p "$IAP2_DST/Versions/A"
install -m 755 "$REPO/out/shims/AccessoryiAP2Shim" "$IAP2_DST/Versions/A/AccessoryiAP2Shim"
ln -sfn A "$IAP2_DST/Versions/Current"
ln -sfn Versions/Current/AccessoryiAP2Shim "$IAP2_DST/AccessoryiAP2Shim"

OOBF_DST="$TARGET/System/Library/PrivateFrameworks/AccessoryOOBBTPairing.framework"
rm -rf "$OOBF_DST"
mkdir -p "$OOBF_DST/Versions/A"
extract_and_retag "/System/Library/PrivateFrameworks/AccessoryOOBBTPairing.framework/AccessoryOOBBTPairing" \
                  "AccessoryOOBBTPairing" \
                  "$OOBF_DST/Versions/A/AccessoryOOBBTPairing"
/usr/bin/codesign -f -s - --timestamp=none "$OOBF_DST/Versions/A/AccessoryOOBBTPairing" >/dev/null 2>&1
ln -sfn A "$OOBF_DST/Versions/Current"
ln -sfn Versions/Current/AccessoryOOBBTPairing "$OOBF_DST/AccessoryOOBBTPairing"
cp "$OOBF_DST/Versions/A/AccessoryOOBBTPairing" "$TRANSPLANTED_DIR/AccessoryOOBBTPairing"

PBT_DST="$TARGET/System/Library/CoreAccessories/PlugIns/Platform/Platform-Bluetooth.platform"
rm -rf "$PBT_DST"
mkdir -p "$PBT_DST/Contents/MacOS"
extract_and_retag "/System/Library/CoreAccessories/PlugIns/Platform/Platform-Bluetooth.platform/Platform-Bluetooth" \
                  "Platform-Bluetooth" \
                  "$PBT_DST/Contents/MacOS/Platform-Bluetooth"
cat > "$PBT_DST/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Platform-Bluetooth</string>
  <key>CFBundleIdentifier</key><string>com.apple.accessories.platform.bluetooth</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>Platform-Bluetooth</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>${MAC_MIN_VERSION}</string>
  <key>NSPrincipalClass</key><string>ACCPlatformPluginBluetooth</string>
</dict></plist>
PLIST
/usr/bin/codesign -f -s - --timestamp=none "$PBT_DST/Contents/MacOS/Platform-Bluetooth" >/dev/null 2>&1
cp "$PBT_DST/Contents/MacOS/Platform-Bluetooth" "$TRANSPLANTED_DIR/Platform-Bluetooth"

OOBP_DST="$TARGET/System/Library/CoreAccessories/PlugIns/Features/OOBBTPairing-iOS.feature"
rm -rf "$OOBP_DST"
mkdir -p "$OOBP_DST/Contents/MacOS"
extract_and_retag "/System/Library/CoreAccessories/PlugIns/Features/OOBBTPairing-iOS.feature/OOBBTPairing-iOS" \
                  "OOBBTPairing-iOS" \
                  "$OOBP_DST/Contents/MacOS/OOBBTPairing-iOS"
cat > "$OOBP_DST/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>OOBBTPairing-iOS</string>
  <key>CFBundleIdentifier</key><string>com.apple.accessories.features.oobbtpairing</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>OOBBTPairing-iOS</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>${MAC_MIN_VERSION}</string>
  <key>NSPrincipalClass</key><string>ACCOOBBTPairingFeaturePlugin</string>
</dict></plist>
PLIST
/usr/bin/codesign -f -s - --timestamp=none "$OOBP_DST/Contents/MacOS/OOBBTPairing-iOS" >/dev/null 2>&1
cp "$OOBP_DST/Contents/MacOS/OOBBTPairing-iOS" "$TRANSPLANTED_DIR/OOBBTPairing-iOS"

if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.accessoryd.plist" ]; then
    /usr/libexec/PlistBuddy -c "Add :MachServices:com.apple.accessories.oobbtpairing bool true" \
        "$TARGET/System/Library/LaunchDaemons/com.apple.accessoryd.plist" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Add :MachServices:com.apple.accessories.blepairing bool true" \
        "$TARGET/System/Library/LaunchDaemons/com.apple.accessoryd.plist" 2>/dev/null || true
    # Launch accessoryd at boot so Port-Smart Connector@1 (Magic Keyboard + Trackpad)
    # gets PowerReady + PowerMode=3 immediately without needing detach/re-attach.
    /usr/libexec/PlistBuddy -c "Set :RunAtLoad true" \
        "$TARGET/System/Library/LaunchDaemons/com.apple.accessoryd.plist" 2>/dev/null || \
    /usr/libexec/PlistBuddy -c "Add :RunAtLoad bool true" \
        "$TARGET/System/Library/LaunchDaemons/com.apple.accessoryd.plist" 2>/dev/null || true
fi

BLEF_DST="$TARGET/System/Library/PrivateFrameworks/AccessoryBLEPairing.framework"
rm -rf "$BLEF_DST"
mkdir -p "$BLEF_DST/Versions/A"
extract_and_retag "/System/Library/PrivateFrameworks/AccessoryBLEPairing.framework/AccessoryBLEPairing" \
                  "AccessoryBLEPairing" \
                  "$BLEF_DST/Versions/A/AccessoryBLEPairing"
/usr/bin/codesign -f -s - --timestamp=none "$BLEF_DST/Versions/A/AccessoryBLEPairing" >/dev/null 2>&1
ln -sfn A "$BLEF_DST/Versions/Current"
ln -sfn Versions/Current/AccessoryBLEPairing "$BLEF_DST/AccessoryBLEPairing"
cp "$BLEF_DST/Versions/A/AccessoryBLEPairing" "$TRANSPLANTED_DIR/AccessoryBLEPairing"

BLEP_DST="$TARGET/System/Library/CoreAccessories/PlugIns/Features/BLEPairing-iOS.feature"
rm -rf "$BLEP_DST"
mkdir -p "$BLEP_DST/Contents/MacOS"
extract_and_retag "/System/Library/CoreAccessories/PlugIns/Features/BLEPairing-iOS.feature/BLEPairing-iOS" \
                  "BLEPairing-iOS" \
                  "$BLEP_DST/Contents/MacOS/BLEPairing-iOS"
cat > "$BLEP_DST/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>BLEPairing-iOS</string>
  <key>CFBundleIdentifier</key><string>com.apple.accessories.features.blepairing</string>
  <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
  <key>CFBundleName</key><string>BLEPairing-iOS</string>
  <key>CFBundlePackageType</key><string>BNDL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>${MAC_MIN_VERSION}</string>
  <key>NSPrincipalClass</key><string>ACCBLEPairingFeaturePlugin</string>
</dict></plist>
PLIST
/usr/bin/codesign -f -s - --timestamp=none "$BLEP_DST/Contents/MacOS/BLEPairing-iOS" >/dev/null 2>&1
cp "$BLEP_DST/Contents/MacOS/BLEPairing-iOS" "$TRANSPLANTED_DIR/BLEPairing-iOS"

# 6f. Apple Pencil 2 runtime stack (BTLEServer, bluetoothd BTSync dylib, HID plugins)
echo "[6f] Staging Apple Pencil 2 runtime (BTLEServer, bluetoothd BTSync, HID plugins)..."
if [ -f "$IPAD_MNT/usr/sbin/BTLEServer" ]; then
    if [ -f "$TARGET/usr/sbin/BTLEServer" ] && [ ! -f "$TARGET/usr/sbin/BTLEServer.macos.bak" ]; then
        cp -p "$TARGET/usr/sbin/BTLEServer" "$TARGET/usr/sbin/BTLEServer.macos.bak"
    fi
    BTLES_ENT="$(mktemp)"
    /usr/bin/codesign -d --entitlements :- "$IPAD_MNT/usr/sbin/BTLEServer" 2>/dev/null \
        | awk '/<\?xml/{p=1} p' > "$BTLES_ENT" || true
    # Only rewrite paths that do not resolve natively via macOS framework symlinks/DSC
    # (rewriting all 24 flat paths overflows BTLEServer's Mach-O header padding).
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" \
        --replace-dylib "/System/Library/PrivateFrameworks/AssistantServices.framework/AssistantServices=/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/AssistantServices" \
        --replace-dylib "/System/Library/PrivateFrameworks/CoreAccessories.framework/CoreAccessories=/System/Library/PrivateFrameworks/CoreAccessories.framework/Versions/A/CoreAccessories" \
        --replace-dylib "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth=/System/Library/Frameworks/CoreBluetooth.framework/Versions/A/CoreBluetooth" \
        --replace-dylib "/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices=/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices" \
        --replace-dylib "/System/Library/PrivateFrameworks/CoreUARP.framework/CoreUARP=/System/Library/PrivateFrameworks/CoreUARP.framework/Versions/A/CoreUARP" \
        --replace-dylib "/System/Library/PrivateFrameworks/HID.framework/HID=/System/Library/PrivateFrameworks/HID.framework/Versions/A/HID" \
        --replace-dylib "/System/Library/PrivateFrameworks/UARPKit.framework/UARPKit=/System/Library/PrivateFrameworks/UARPKit.framework/Versions/A/UARPKit" \
        --replace-dylib "/System/Library/PrivateFrameworks/IAPAuthentication.framework/IAPAuthentication=/System/Library/PrivateFrameworks/MFiAuthentication.framework/Versions/A/MFiAuthentication" \
        --replace-dylib "/System/Library/PrivateFrameworks/BulletinBoard.framework/BulletinBoard=/usr/local/lib/libbtleserver_stub_bb.dylib" \
        --replace-dylib "/System/Library/PrivateFrameworks/MediaExperience.framework/MediaExperience=/usr/local/lib/libbtleserver_stub.dylib" \
        --replace-dylib "/System/Library/PrivateFrameworks/StudyLog.framework/StudyLog=/usr/local/lib/libbtleserver_stub_sl.dylib" \
        --replace-dylib "/System/Library/PrivateFrameworks/VisualVoicemail.framework/VisualVoicemail=/usr/local/lib/libbtleserver_stub_vv.dylib" \
        -o "$TARGET/usr/sbin/BTLEServer" "$IPAD_MNT/usr/sbin/BTLEServer"
    if /usr/bin/dyld_info -imports "$TARGET/usr/sbin/BTLEServer" 2>&1 | grep -q "duplicate linked dylib"; then
        echo "Error: BTLEServer has duplicate linked dylibs." >&2
        exit 1
    fi
    if [ -s "$BTLES_ENT" ]; then
        /usr/bin/codesign -f -s - --timestamp=none -i com.apple.BTLEServer --entitlements "$BTLES_ENT" "$TARGET/usr/sbin/BTLEServer" >/dev/null 2>&1
    else
        /usr/bin/codesign -f -s - --timestamp=none -i com.apple.BTLEServer "$TARGET/usr/sbin/BTLEServer" >/dev/null 2>&1
    fi
    rm -f "$BTLES_ENT"
    chmod 755 "$TARGET/usr/sbin/BTLEServer"
    cp "$TARGET/usr/sbin/BTLEServer" "$TRANSPLANTED_DIR/BTLEServer.ipad"
fi

# Keep BTLEServer resident at boot (Apple Pencil 2 HOGP/HID + BTSync daemon).
# Stock macOS com.apple.BTServer.le.plist sets EnablePressuredExit=true with no RunAtLoad/KeepAlive,
# causing Jetsam to kill BTLEServer permanently and drop Apple Pencil until reboot.
BTLES_PLIST="$TARGET/System/Library/LaunchDaemons/com.apple.BTServer.le.plist"
if [ -f "$BTLES_PLIST" ]; then
    /usr/libexec/PlistBuddy -c "Set :RunAtLoad true" "$BTLES_PLIST" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Add :RunAtLoad bool true" "$BTLES_PLIST" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Set :KeepAlive true" "$BTLES_PLIST" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Add :KeepAlive bool true" "$BTLES_PLIST" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Set :EnablePressuredExit false" "$BTLES_PLIST" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Add :EnablePressuredExit bool false" "$BTLES_PLIST" 2>/dev/null || true
fi

# Inject libbt_btsync.dylib into com.apple.bluetoothd.plist (preserves untouched /usr/sbin/bluetoothd cdhash)
BTD_PLIST="$TARGET/System/Library/LaunchDaemons/com.apple.bluetoothd.plist"
if [ -f "$BTD_PLIST" ]; then
    /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" "$BTD_PLIST" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Set :EnvironmentVariables:DYLD_INSERT_LIBRARIES /usr/local/lib/libbt_btsync.dylib" "$BTD_PLIST" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:DYLD_INSERT_LIBRARIES string /usr/local/lib/libbt_btsync.dylib" "$BTD_PLIST"
fi

# J217/J218 macOS 27 on A12: QuartzCore's precompiled default.metallib has no apple5 binary slice,
# so CoreAnimation's precompiled render pipelines fail to load ("Unable to find function ... in
# binary archives") and WindowServer composites nothing. Make WindowServer, loginwindow/SecurityAgent
# and late-spawned GUI daemons ignore precompiled CA pipelines and compile at runtime instead.
case "${BOARD:-j417}" in
j217 | j218)
    WS_PLIST="$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist"
    if [ -f "$WS_PLIST" ]; then
        /usr/libexec/PlistBuddy -c "Delete :EnvironmentVariables" "$WS_PLIST" 2>/dev/null || true
        /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" "$WS_PLIST" 2>/dev/null || true
        # Verified working on A12 (g11p) in v49: skip the precompiled CA pipelines (archive has no
        # applegpu_g11p slice) and force generic shaders so CA runtime-compiles them via MTLCompilerService.
        for _kv in "CA_DISABLE_PRECOMPILED_PIPELINES 1" "CA_FORCE_GENERIC_SHADERS 1"; do
            _k="${_kv%% *}"; _v="${_kv##* }"
            /usr/libexec/PlistBuddy -c "Set :EnvironmentVariables:${_k} ${_v}" "$WS_PLIST" 2>/dev/null || \
                /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:${_k} string ${_v}" "$WS_PLIST"
        done
    fi
    LW_PLIST="$TARGET/System/Library/LaunchDaemons/com.apple.loginwindow.plist"
    if [ -f "$LW_PLIST" ]; then
        /usr/libexec/PlistBuddy -c "Delete :EnvironmentVariables" "$LW_PLIST" 2>/dev/null || true
        /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" "$LW_PLIST" 2>/dev/null || true
        for _kv in "CA_DISABLE_PRECOMPILED_PIPELINES 1" "CA_FORCE_GENERIC_SHADERS 1"; do
            _k="${_kv%% *}"; _v="${_kv##* }"
            /usr/libexec/PlistBuddy -c "Set :EnvironmentVariables:${_k} ${_v}" "$LW_PLIST" 2>/dev/null || \
                /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:${_k} string ${_v}" "$LW_PLIST"
        done
    fi
    mkdir -p "$TARGET/Library/LaunchDaemons"
    cat > "$TARGET/Library/LaunchDaemons/com.macosonipad.caenv.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.macosonipad.caenv</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>/bin/launchctl setenv CA_DISABLE_PRECOMPILED_PIPELINES 1; /bin/launchctl setenv CA_FORCE_GENERIC_SHADERS 1</string>
    </array>
    <key>RunAtLoad</key><true/>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$TARGET/Library/LaunchDaemons/com.macosonipad.caenv.plist"
    chmod 644 "$TARGET/Library/LaunchDaemons/com.macosonipad.caenv.plist"
    ;;
esac

# Stage retagged iPadOS Apple Pencil HID plugins (DM service plugin + session filters)
# Rewrite iOS flat framework paths to macOS Versions/A paths so hidd loads USBPairingModule,
# TetheredInkingModule (Apple Pencil USB-C 0x05AC:0x0421 / 0x004C:0x01E2), and Pencil 2 cleanly.
stage_ipad_hid_plugin() {
    local rel_sub="$1" name="$2"
    local src_dir="$IPAD_MNT/System/Library/HIDPlugins/$rel_sub/${name}.plugin"
    local dst_dir="$TARGET/System/Library/HIDPlugins/$rel_sub/${name}.plugin"
    [ -f "$src_dir/$name" ] || return 0
    rm -rf "$dst_dir"
    mkdir -p "$dst_dir/Contents/MacOS"
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" \
        --replace-dylib "/System/Library/PrivateFrameworks/CoreAccessories.framework/CoreAccessories=/System/Library/PrivateFrameworks/CoreAccessories.framework/Versions/A/CoreAccessories" \
        --replace-dylib "/System/Library/PrivateFrameworks/SymptomDiagnosticReporter.framework/SymptomDiagnosticReporter=/System/Library/PrivateFrameworks/SymptomDiagnosticReporter.framework/Versions/A/SymptomDiagnosticReporter" \
        --replace-dylib "/System/Library/PrivateFrameworks/HID.framework/HID=/System/Library/PrivateFrameworks/HID.framework/Versions/A/HID" \
        --replace-dylib "/System/Library/Frameworks/CoreMotion.framework/CoreMotion=/System/Library/Frameworks/CoreMotion.framework/Versions/A/CoreMotion" \
        --replace-dylib "/System/Library/PrivateFrameworks/CoreMotionAlgorithms.framework/CoreMotionAlgorithms=/System/Library/PrivateFrameworks/CoreMotionAlgorithms.framework/Versions/A/CoreMotionAlgorithms" \
        -o "$dst_dir/Contents/MacOS/$name" "$src_dir/$name"
    cp "$src_dir/Info.plist" "$dst_dir/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Delete :CFBundleSupportedPlatforms" "$dst_dir/Contents/Info.plist" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Add :CFBundleSupportedPlatforms array" "$dst_dir/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Add :CFBundleSupportedPlatforms:0 string MacOSX" "$dst_dir/Contents/Info.plist"
    if [ "$name" = "ApplePencilDMServicePlugin" ]; then
        # Bypass iOS-only DeviceClass switch fallback (iPad=0, iPhone=1, iPod=2, else fail):
        # dynamically locate `mov w8, #0; b store ... mov w8, #1 ... tbz w0, #0, err; mov w8, #2; strb w8, [x19, #9]`
        # and redirect the `tbz w0, #0` fallback to `mov w8, #0` so macOS ("Mac") takes the iPad path.
        "$PYTHON" - "$dst_dir/Contents/MacOS/$name" <<'PY'
import struct, sys
from pathlib import Path

p = Path(sys.argv[1])
b = bytearray(p.read_bytes())
hits = []
for off in range(0x40, len(b) - 12, 4):
    w0, w1, w2 = struct.unpack_from("<III", b, off)
    # tbz w0, #0, <disp14> ; mov w8, #2 ; strb w8, [xR, #9]
    if (w0 & 0xFFF8001F) == 0x36000000 and w1 == 0x52800048 and (w2 & 0xFFFFFC1F) == 0x39002408:
        # Walk back up to 0x60 bytes for `mov w8, #0` (0x52800008)
        mov0 = None
        for back in range(off - 4, max(0, off - 0x60), -4):
            if struct.unpack_from("<I", b, back)[0] == 0x52800008:
                mov0 = back
                break
        if mov0 is not None:
            hits.append((off, mov0))
if len(hits) != 1:
    raise RuntimeError(f"ApplePencilDMServicePlugin: expected 1 DeviceClass switch site, found {len(hits)}: {hits}")
tbz_off, mov0_off = hits[0]
rel = (mov0_off - tbz_off) >> 2
new_tbz = 0x36000000 | ((rel & 0x3FFF) << 5)
struct.pack_into("<I", b, tbz_off, new_tbz)
p.write_bytes(b)
PY
    fi
    /usr/bin/codesign -f -s - --timestamp=none "$dst_dir/Contents/MacOS/$name" >/dev/null 2>&1
    cp "$dst_dir/Contents/MacOS/$name" "$TRANSPLANTED_DIR/$name"
}
stage_ipad_hid_plugin "ServicePlugins" "ApplePencilDMServicePlugin"
stage_ipad_hid_plugin "SessionFilters" "ApplePencilSessionFilter"
stage_ipad_hid_plugin "SessionFilters" "SyncAgentMultitouchSessionFilter"

# Grant /usr/libexec/hidd CoreAccessories transport-client entitlement so ApplePencilDMServicePlugin's
# USBPairingModule can register USB-C Apple Pencil (0x05AC:0x0421) endpoints with accessoryd.
if [ -f "$TARGET/usr/libexec/hidd" ]; then
    HIDD_ENT="$(mktemp)"
    /usr/bin/codesign -d --entitlements :- "$TARGET/usr/libexec/hidd" 2>/dev/null \
        | awk '/<\?xml/{p=1} p' > "$HIDD_ENT" || true
    if [ -s "$HIDD_ENT" ]; then
        /usr/libexec/PlistBuddy -c "Set :com.apple.private.accessories.transport-client true" "$HIDD_ENT" 2>/dev/null || \
            /usr/libexec/PlistBuddy -c "Add :com.apple.private.accessories.transport-client bool true" "$HIDD_ENT"
        /usr/libexec/PlistBuddy -c "Set :com.apple.accessories.transport.allowauth true" "$HIDD_ENT" 2>/dev/null || \
            /usr/libexec/PlistBuddy -c "Add :com.apple.accessories.transport.allowauth bool true" "$HIDD_ENT"
        /usr/bin/codesign -f -s - --timestamp=none -i com.apple.hidd --entitlements "$HIDD_ENT" "$TARGET/usr/libexec/hidd" >/dev/null 2>&1
        cp "$TARGET/usr/libexec/hidd" "$TRANSPLANTED_DIR/hidd"
    fi
    rm -f "$HIDD_ENT"
fi

# --- Transplant iPadOS DriverKit-AppleBCMWLAN.dext, Wi-Fi & Bluetooth firmware ---
echo "[7/9] Transplanting ${IB} DriverKit-AppleBCMWLAN.dext, Wi-Fi & Bluetooth firmware..."
IPAD_WLAN_DEXT="$IPAD_MNT/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"
MAC_WLAN_DEXT="$TARGET/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"

if [ -d "$IPAD_WLAN_DEXT" ]; then
    # Use Apple-signed iPadOS DriverKit-AppleBCMWLAN.dext (exact ABI match for AppleOLYHAL kext,
    # trusted via merged iPadOS Static TrustCache in trustcache.img4)
    rm -rf "$MAC_WLAN_DEXT"
    rsync -aH "$IPAD_WLAN_DEXT/" "$MAC_WLAN_DEXT/"
    # The iPadOS dext posts the iPadOS layout of apple80211_lqm_event_data, but the DriverKit cache is the
    # macOS one: without this patch every Wi-Fi link is dropped after 60 s ("missed beacons timeout").
    if "$PYTHON" "$REPO/tools/patch_wlan_dext.py" "$IPAD_WLAN_DEXT/com.apple.DriverKit-AppleBCMWLAN" \
        -o "$TRANSPLANTED_DIR/com.apple.DriverKit-AppleBCMWLAN"; then
        install -m 755 "$TRANSPLANTED_DIR/com.apple.DriverKit-AppleBCMWLAN" "$MAC_WLAN_DEXT/com.apple.DriverKit-AppleBCMWLAN"
    elif [ "${BOARD:-j417}" = "j217" ] || [ "${BOARD:-j417}" = "j218" ]; then
        echo "  [!] patch_wlan_dext failed on A12 23H250 binary; using stock iPadOS DriverKit-AppleBCMWLAN (60s Wi-Fi drop workaround skipped)."
        rm -f "$TRANSPLANTED_DIR/com.apple.DriverKit-AppleBCMWLAN"
    else
        echo "  [!] patch_wlan_dext failed; aborting (non-A12 boards keep strict behavior)." >&2
        exit 1
    fi
fi

# Patch XprotectService to keep New Gatekeeper enabled while SIP is disabled (0xfef),
# avoiding legacy XPDylibEvaluation rejecting official Apple Xcode.app.
MAC_XPROTECT_SVC="$TARGET/System/Library/PrivateFrameworks/XprotectFramework.framework/Versions/A/XPCServices/XprotectService.xpc/Contents/MacOS/XprotectService"
if [ -f "$MAC_XPROTECT_SVC" ]; then
    "$PYTHON" "$REPO/tools/patch_xprotect_service.py" "$MAC_XPROTECT_SVC" \
        -o "$TRANSPLANTED_DIR/XprotectService"
    install -m 755 "$TRANSPLANTED_DIR/XprotectService" "$MAC_XPROTECT_SVC"
fi

# Keep opendirectoryd from adding a Secure Token (needs the Secure Enclave) when it sets the password of an account:
# it crashes on the way, and accounts made in System Settings cannot log in.
MAC_PLISTFILE="$TARGET/System/Library/OpenDirectory/Modules/PlistFile.bundle/Contents/MacOS/PlistFile"
if [ -f "$MAC_PLISTFILE" ]; then
    "$PYTHON" "$REPO/tools/patch_opendirectory.py" "$MAC_PLISTFILE" -o "$TRANSPLANTED_DIR/PlistFile"
    install -m 755 "$TRANSPLANTED_DIR/PlistFile" "$MAC_PLISTFILE"
fi
for rev in C-4378__s-B0 C-4378__s-B1; do
    if [ -d "$IPAD_WLAN_DEXT/Firmware/$rev" ]; then
        rsync -aH "$IPAD_WLAN_DEXT/Firmware/$rev/" "$TARGET/usr/share/firmware/wifi/$rev/"
    fi
done
# J217/J218 BCM4377 revision-id=3 may probe C-4377__s-B3; mirror B2 when B3 is absent.
case "${BOARD:-j417}" in
j217 | j218)
    if [ -d "$MAC_WLAN_DEXT/Firmware/C-4377__s-B2" ] && [ ! -d "$MAC_WLAN_DEXT/Firmware/C-4377__s-B3" ]; then
        mkdir -p "$MAC_WLAN_DEXT/Firmware/C-4377__s-B3" "$TARGET/usr/share/firmware/wifi/C-4377__s-B3"
        rsync -aH "$MAC_WLAN_DEXT/Firmware/C-4377__s-B2/" "$MAC_WLAN_DEXT/Firmware/C-4377__s-B3/"
        rsync -aH "$MAC_WLAN_DEXT/Firmware/C-4377__s-B2/" "$TARGET/usr/share/firmware/wifi/C-4377__s-B3/"
    fi
    ;;
esac
for pc in "$IPAD_WLAN_DEXT/PlatformConfig/iOS/"*-PlatformConfig.plist; do
    [ -f "$pc" ] || continue
    cp "$pc" "$TARGET/usr/share/firmware/wifi/"
done
if [ -d "$IPAD_MNT/usr/share/firmware/bluetooth" ]; then
    for bt in "$IPAD_MNT/usr/share/firmware/bluetooth"/BCM4378B1_*; do
        [ -f "$bt" ] || continue
        cp "$bt" "$TARGET/usr/share/firmware/bluetooth/"
    done
fi
# Stage retagged iPadOS BlueTool (carries MulanA/MulanB BCM4378B1 PCIe firmware scripts)
# into /usr/local/bin/BlueTool.ipad while keeping stock /usr/sbin/BlueTool and bluetoothd untouched.
if [ ! -f "$RETAG_CACHE/BlueTool.ipad" ] && [ -f "$IPAD_MNT/usr/sbin/BlueTool" ]; then
    BT_TMP="$(mktemp -d)"
    cp "$IPAD_MNT/usr/sbin/BlueTool" "$BT_TMP/BlueTool"
    codesign -d --entitlements ":-" "$BT_TMP/BlueTool" > "$BT_TMP/ent.plist" 2>/dev/null || true
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" -o "$RETAG_CACHE/BlueTool.ipad" "$BT_TMP/BlueTool"
    if [ -s "$BT_TMP/ent.plist" ]; then
        codesign -f -s - --timestamp=none --entitlements "$BT_TMP/ent.plist" "$RETAG_CACHE/BlueTool.ipad"
    else
        codesign -f -s - --timestamp=none "$RETAG_CACHE/BlueTool.ipad"
    fi
    rm -rf "$BT_TMP"
fi
BTM_LD_DIR="$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons"
BTM_LA_DIR="$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchAgents"
mkdir -p "$BTM_LD_DIR" "$BTM_LA_DIR"
if [ -f "$RETAG_CACHE/BlueTool.ipad" ]; then
    install -m 755 "$RETAG_CACHE/BlueTool.ipad" "$TARGET/usr/local/bin/BlueTool.ipad"
    # When native IOBluetoothFamily.kext is ported (MACOSONIPAD_KEXTPORT=1, default),
    # stock macOS bluetoothd loads BCM4378B1 PCIe firmware natively by T+36s.
    # Running BlueTool.ipad -F boot at T+45s issues a destructive PCIe FLR right on top
    # of live bluetoothd, crashing and respawning it. Only enable the LaunchDaemon if
    # MACOSONIPAD_KEXTPORT=0 (manual/diagnostic fallback without ported IOBluetoothFamily).
    if [ "${MACOSONIPAD_KEXTPORT:-1}" = "0" ]; then
        cat > "$BTM_LD_DIR/com.macosonipad.bluetool.plist" <<'BT_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.macosonipad.bluetool</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/BlueTool.ipad</string>
        <string>-F</string>
        <string>boot</string>
    </array>
    <key>RunAtLoad</key><true/>
</dict>
</plist>
BT_PLIST
        chmod 644 "$BTM_LD_DIR/com.macosonipad.bluetool.plist"
        maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.bluetool.plist"
    else
        rm -f "$BTM_LD_DIR/com.macosonipad.bluetool.plist" "$TARGET/Library/LaunchDaemons/com.macosonipad.bluetool.plist"
    fi
fi

# Transplant board audio DSP tunings (A12Z J417-J421, A12X J317-J321, A12 J210-J172A) for AppleHawkingAudio
_BOARD_UP="$(printf '%s' "${BOARD:-j417}" | tr '[:lower:]' '[:upper:]')"
if [ -d "$IPAD_MNT/Library/Audio/Tunings" ]; then
    mkdir -p "$TARGET/Library/Audio/Tunings"
    for bd in "$_BOARD_UP" J417 J418 J420 J421 J317 J318 J320 J321 J210 J211 J217 J218 J171A J172A; do
        if [ -d "$IPAD_MNT/Library/Audio/Tunings/$bd" ]; then
            rsync -aH "$IPAD_MNT/Library/Audio/Tunings/$bd/" "$TARGET/Library/Audio/Tunings/$bd/"
        fi
    done
fi
if [ -d "$IPAD_MNT/System/Library/Audio/Tunings" ]; then
    mkdir -p "$TARGET/System/Library/Audio/Tunings"
    for bd in "$_BOARD_UP" J417 J418 J420 J421 J317 J318 J320 J321 J210 J211 J217 J218 J171A J172A; do
        if [ -d "$IPAD_MNT/System/Library/Audio/Tunings/$bd" ]; then
            rsync -aH "$IPAD_MNT/System/Library/Audio/Tunings/$bd/" "$TARGET/System/Library/Audio/Tunings/$bd/"
        fi
    done
fi
# A12X: the transplanted dext drives the BCM4377B2 of these boards too, but the A12Z file system has
# neither the firmware for it nor the tuning of the board. The dext only accepts files whose relative
# path and checksum it knows, so the directory names must stay as they are.
if [ "$BOARD_FS_OWN" -eq 1 ]; then
    echo "  [*] Adding the ${BOARD} Wi-Fi/Bluetooth firmware and audio tuning from $BOARD_FS..."
    BOARD_WLAN_DEXT="$BOARD_FS/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"
    rsync -aH "$BOARD_WLAN_DEXT/Firmware" "$BOARD_WLAN_DEXT/PlatformConfig" "$MAC_WLAN_DEXT/"
    rsync -aH "$BOARD_WLAN_DEXT/Firmware/" "$BOARD_WLAN_DEXT/PlatformConfig/iOS/" "$TARGET/usr/share/firmware/wifi/"
    rsync -aH "$BOARD_FS/usr/share/firmware/bluetooth/" "$TARGET/usr/share/firmware/bluetooth/"
    for _tun in Library/Audio/Tunings System/Library/Audio/Tunings; do
        mkdir -p "$TARGET/$_tun"
        rsync -aH "$BOARD_FS/$_tun/$BOARD_DIR" "$TARGET/$_tun/"
        maybe_chown -R root:wheel "$TARGET/$_tun/$BOARD_DIR"
    done
    # They belong to the user who ran fetch-firmware.sh
    maybe_chown -R root:wheel "$MAC_WLAN_DEXT" "$TARGET/usr/share/firmware/wifi" "$TARGET/usr/share/firmware/bluetooth"
fi
# Native macOS Sandbox.kext blocks coreaudiod from reading /Library/Audio/Tunings (referenced by
# iPadOS J417 VAD propstrips); permit it in com.apple.audio.coreaudiod.sb so MacAudio speakers/mic work.
COREAUDIOD_SB="$TARGET/System/Library/Sandbox/Profiles/com.apple.audio.coreaudiod.sb"
if [ -f "$COREAUDIOD_SB" ] && ! grep -q '/Library/Audio/Tunings' "$COREAUDIOD_SB"; then
    sed -i '' 's|(subpath "/Library/Audio/Plug-Ins/HAL")|(subpath "/Library/Audio/Plug-Ins/HAL")\
	(subpath "/Library/Audio/Tunings")|' "$COREAUDIOD_SB"
fi

# Native macOS Sandbox.kext blocks WindowServer's HID plugins from opening
# AppleMultitouchTimestampSyncUC and configuring iPadOS AppleMultitouchDevice /
# AppleEmbeddedBluetoothForce properties (which breaks Apple Pencil 2 digitizer
# sync); permit them in com.apple.WindowServer.sb.
WINDOWSERVER_SB="$TARGET/System/Library/Sandbox/Profiles/com.apple.WindowServer.sb"
if [ -f "$WINDOWSERVER_SB" ] && ! grep -q 'AppleMultitouchTimestampSyncUC' "$WINDOWSERVER_SB"; then
    sed -i '' 's|(iokit-registry-entry-class "AppleMultitouchDeviceUserClient")|(iokit-registry-entry-class "AppleMultitouchDeviceUserClient")\
    (iokit-registry-entry-class "AppleMultitouchTimestampSyncUC")\
    (iokit-user-client-class "AppleMultitouchTimestampSyncUC")|' "$WINDOWSERVER_SB"
fi
if [ -f "$WINDOWSERVER_SB" ] && ! grep -q 'AppleEmbeddedBluetoothForce' "$WINDOWSERVER_SB"; then
    sed -i '' 's|(with-filter (iokit-registry-entry-class "AppleEmbeddedBluetoothProximity")|(with-filter (iokit-registry-entry-class "AppleEmbeddedBluetoothForce")\
    (allow iokit-set-properties))\
(with-filter (iokit-registry-entry-class "AppleMultitouchTimestampSyncUC")\
    (allow iokit-set-properties))\
(with-filter (iokit-registry-entry-class "AppleMultitouchDevice")\
    (allow iokit-set-properties))\
(with-filter (iokit-registry-entry-class "AppleEmbeddedBluetoothProximity")|' "$WINDOWSERVER_SB"
fi

if [ -f "$WINDOWSERVER_SB" ] && ! grep -q 'com.apple.accessories.transport-server' "$WINDOWSERVER_SB"; then
    sed -i '' 's|(global-name "com.apple.GameController.gamecontrollerd.driver")|(global-name "com.apple.GameController.gamecontrollerd.driver")\
    (global-name "com.apple.accessories.transport-server")|' "$WINDOWSERVER_SB"
fi

# Apple's own rule file for the HTML -> attributed string helper (stock 27.3.1 and 26.5.2) forgets the
# icon service, which the helper reaches through WebKit's list of sharing services; 27 writes a report
# (ExcUserFault_nsattributedstringagent-*.ips) for every such fault. Allow it as application.sb does.
NSASA_SB="$TARGET/System/Library/Sandbox/Profiles/nsattributedstringagent.sb"
if [ -f "$NSASA_SB" ] && ! grep -q '"com.apple.iconservices"' "$NSASA_SB"; then
    sed -i '' 's|(global-name "com.apple.dock.server")|(global-name "com.apple.dock.server")\
    (global-name "com.apple.iconservices")\
    (global-name "com.apple.iconservices.store")|' "$NSASA_SB"
fi

# Note: AppleKeyStoreUserClient denials in linkd/mlhostd/contextstored/deleted are
# identical to stock macOS (do not patch individual daemon .sb profiles for AKS).

# Always patch tiny System-volume Rosetta binaries (/usr/libexec/rosetta/runtime & oahd-helper,
# ~330 KB total) for 16 KiB AOT layout so Rosetta can be installed later onto writable
# Preboot + Data without ever modifying read-only Macintosh HD.
ROSETTA_SYS_PATCH_ARGS=()
if [ -f "$TARGET/usr/libexec/rosetta/runtime" ]; then
    ROSETTA_SYS_PATCH_ARGS+=(--runtime-bin "$TARGET/usr/libexec/rosetta/runtime")
fi
if [ -f "$TARGET/usr/libexec/rosetta/oahd-helper" ]; then
    ROSETTA_SYS_PATCH_ARGS+=(--oahd-helper "$TARGET/usr/libexec/rosetta/oahd-helper")
fi
if [ "${#ROSETTA_SYS_PATCH_ARGS[@]}" -gt 0 ]; then
    "$PYTHON" "$REPO/tools/patch_rosetta.py" "${ROSETTA_SYS_PATCH_ARGS[@]}"
    [ -f "$TARGET/usr/libexec/rosetta/runtime" ] && cp "$TARGET/usr/libexec/rosetta/runtime" "$TRANSPLANTED_DIR/rosetta_runtime"
    [ -f "$TARGET/usr/libexec/rosetta/oahd-helper" ] && cp "$TARGET/usr/libexec/rosetta/oahd-helper" "$TRANSPLANTED_DIR/oahd-helper"
fi

# Stage Rosetta 2 userspace translator libraries + rebuilt non-NEP aot_shared_cache.0..N
# only when MACOSONIPAD_STAGE_ROSETTA_CRYPTEX=1 (~16.5 GB on iPad; can also be installed
# anytime later via `./start.sh install-rosetta` or the interactive menu).
if [ "$STAGE_ROSETTA_CRYPTEX" -eq 1 ]; then
    if [ -f "/Library/Apple/usr/libexec/oah/libRosettaRuntime" ] && [ -f "/Library/Apple/usr/lib/libRosettaAot.dylib" ]; then
        mkdir -p "$TARGET/Library/Apple/usr/libexec/oah" "$TARGET/Library/Apple/usr/lib" "$TARGET/Library/Apple/usr/share/rosetta"
        install -m 755 "/Library/Apple/usr/libexec/oah/libRosettaRuntime" "$TARGET/Library/Apple/usr/libexec/oah/libRosettaRuntime"
        install -m 755 "/Library/Apple/usr/lib/libRosettaAot.dylib" "$TARGET/Library/Apple/usr/lib/libRosettaAot.dylib"
        if [ -f "/Library/Apple/usr/share/rosetta/rosetta" ]; then
            install -m 644 "/Library/Apple/usr/share/rosetta/rosetta" "$TARGET/Library/Apple/usr/share/rosetta/rosetta"
        fi
        ln -sfn "/usr/libexec/rosetta/runtime" "$TARGET/Library/Apple/usr/libexec/oah/runtime"
        ln -sfn "/usr/libexec/rosetta/translate_tool" "$TARGET/Library/Apple/usr/libexec/oah/translate_tool"
        ln -sfn "/usr/libexec/rosetta/debugserver" "$TARGET/Library/Apple/usr/libexec/oah/debugserver"
        "$PYTHON" "$REPO/tools/patch_rosetta.py" \
            --runtime-lib "$TARGET/Library/Apple/usr/libexec/oah/libRosettaRuntime" \
            --aot-lib "$TARGET/Library/Apple/usr/lib/libRosettaAot.dylib"
        cp "$TARGET/Library/Apple/usr/libexec/oah/libRosettaRuntime" "$TRANSPLANTED_DIR/libRosettaRuntime"
        cp "$TARGET/Library/Apple/usr/lib/libRosettaAot.dylib" "$TRANSPLANTED_DIR/libRosettaAot.dylib"

        # Rebuild (or reuse cached) non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N
        ROSETTA_DYLD_DIR="$TARGET/System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld"
        AOT_SC_CACHE_DIR="$SCRATCH_DIR/aot_sc_${MB}"
        [ ! -f "$AOT_SC_CACHE_DIR/aot_sc_cdhashes.txt" ] && [ -f "$SCRATCH_DIR/aot_sc_arm83/aot_sc_cdhashes.txt" ] && AOT_SC_CACHE_DIR="$SCRATCH_DIR/aot_sc_arm83"
        if [ -f "$ROSETTA_DYLD_DIR/dyld_shared_cache_x86_64" ] && [ -x "/usr/libexec/rosetta/oahd-helper" ]; then
            if [ -f "$AOT_SC_CACHE_DIR/aot_sc_cdhashes.txt" ]; then
                echo "  [*] Reusing cached non-NEP ARMv8.3-A aot_shared_cache from $AOT_SC_CACHE_DIR..."
            else
                echo "  [*] Building non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N (one-time ~3m)..."
                "$PYTHON" "$REPO/tools/patch_rosetta.py" \
                    --build-aot-sc \
                    --dsc-dir "$ROSETTA_DYLD_DIR" \
                    --aot-lib "$TARGET/Library/Apple/usr/lib/libRosettaAot.dylib" \
                    --out-dir "$AOT_SC_CACHE_DIR"
            fi
            if [ -f "$AOT_SC_CACHE_DIR/aot_sc_cdhashes.txt" ]; then
                for f in "$AOT_SC_CACHE_DIR"/aot_shared_cache.*; do
                    [ -f "$f" ] || continue
                    bn="$(basename "$f")"
                    install -m 755 "$f" "$ROSETTA_DYLD_DIR/$bn"
                done
            fi
        fi
    else
        echo "  [!] Host Mac does not have Rosetta 2 installed (/Library/Apple/usr/libexec/oah/libRosettaRuntime missing); skipping Rosetta userspace libraries (install later with ./start.sh install-rosetta)."
    fi
else
    rm -rf "$TARGET/System/Volumes/Preboot/Cryptexes/Rosetta"
    rm -f "$TARGET/System/Cryptexes/Rosetta"
    echo "  [*] Skipping Rosetta 2 staging (MACOSONIPAD_STAGE_ROSETTA_CRYPTEX=0, saves ~16.5 GB; install anytime later with ./start.sh install-rosetta)."
fi

# Expose Cryptex1 OS /usr/lib/*.dylib and missing framework binaries/metallibs
# (e.g. libLaunchServicesSupport.dylib needed by loginwindow, PlugInKitDaemon needed by pkd,
# CoreImage.metallib) because cryptexd is disabled and never overlays Cryptexes/OS onto /.
if [ -d "$TARGET/System/Volumes/Preboot/Cryptexes/OS" ]; then
    # Ensure dyld shared cache files are world-readable (0755) so non-root processes with
    # separate shared_region_id or Cryptexes/App daemons can open them.
    if [ -d "$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld" ]; then
        chmod 755 "$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"/dyld_shared_cache_arm64e* 2>/dev/null || true
    fi
    for dl in "$TARGET/System/Volumes/Preboot/Cryptexes/OS/usr/lib"/*.dylib; do
        [ -e "$dl" ] || continue
        bn="$(basename "$dl")"
        [ -e "$TARGET/usr/lib/$bn" ] || ln -sfn "/System/Cryptexes/OS/usr/lib/$bn" "$TARGET/usr/lib/$bn"
    done
    while IFS= read -r -d '' cf; do
        rel="${cf#$TARGET/System/Volumes/Preboot/Cryptexes/OS}"
        if [ ! -e "$TARGET$rel" ]; then
            mkdir -p "$(dirname "$TARGET$rel")"
            ln -sfn "/System/Cryptexes/OS$rel" "$TARGET$rel"
        fi
    done < <(find "$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/PrivateFrameworks" \
                  "$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks" \
                  "$TARGET/System/Volumes/Preboot/Cryptexes/OS/usr/lib/objc" \
                  -maxdepth 4 -type f \
                  ! -name '*.plist' ! -name '*.strings' ! -name '*.loctable' \
                  ! -name '*.png' ! -name '*.nib' ! -name '*.car' \
                  ! -name '*.js' ! -name '*.css' ! -name '*.html' -print0 2>/dev/null)
fi

# Strip _Cryptex from LaunchAgents/LaunchDaemons (e.g. accountsd -> com.apple.system.app,
# spindump -> com.apple.system.nextos). With cryptexd disabled, launchd spawns those services
# without a mapped dyld shared cache (OS_REASON_DYLD: no dyld cache), blocking Music/Contacts/
# Calendar/etc. on com.apple.accountsd.accountmanager.
for lp in "$TARGET/System/Library/LaunchAgents/com.apple.accountsd.plist" \
          "$TARGET/System/Library/LaunchDaemons/com.apple.spindump.plist"; do
    if [ -f "$lp" ]; then
        plutil -remove _Cryptex "$lp" >/dev/null 2>&1 || true
    fi
done

# Add HideUntilCheckIn on com.apple.iohideventsystem so NXClickTime does not self-deadlock
# before IOHIDEventSystemOpen() checks in. (Do NOT pass -virtualonly: it skips
# sCGXEventTap[0] = paciza(sHIDContinuation) in SkyLight._WSInitialize, crashing
# WindowServer on the first HID event; tools/patch_dsc.py skips legacy IOHIDSystem instead.)
if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist" ]; then
    if grep -q -- '-virtualonly' "$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist"; then
        sed -i '' 's|<string>-virtualonly</string>||g' \
            "$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist"
    fi
    /usr/libexec/PlistBuddy -c "Add :MachServices:com.apple.iohideventsystem:HideUntilCheckIn bool true" \
        "$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Set :MachServices:com.apple.iohideventsystem:HideUntilCheckIn true" \
            "$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist"
fi

# Allow kernelmanagerd to load on iPad DT (needed for DriverKit Wi-Fi com.apple.DriverKit-AppleBCMWLAN.dext)
if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist" ]; then
    plutil -remove LimitLoadToHardware "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist" >/dev/null 2>&1 || true
fi

# --- WindowServer DirectTouch + LaunchDaemons disabled.plist + SetupAssistant skip + SSH ---
echo "[8/9] Configuring PROLED XDR DirectTouch, LaunchDaemons disabled.plist, SetupAssistant skip, & Day-1 SSH..."

# Ensure WindowServer DirectTouchEventType preference is explicitly enabled (PROLED XDR touchscreen)
cat > "$TARGET/Library/Preferences/com.apple.windowserver.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>DirectTouchEventType</key>
    <true/>
    <!-- Draw the pointer with the rest of the screen: its own display plane fails on every hide
         ("failed set_cursor_surface") and showed up as a purple box on an iPad8,9 -->
    <key>CAUseSWCursor</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$TARGET/Library/Preferences/com.apple.windowserver.plist"
chmod 644 "$TARGET/Library/Preferences/com.apple.windowserver.plist"

# Disable broken Display ICC push when iPadOS IOMFB does not advertise IOMFBSupportsICC
cat > "$TARGET/Library/Preferences/com.apple.coreanimation.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CAEnableDisplayICC</key>
    <false/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$TARGET/Library/Preferences/com.apple.coreanimation.plist"
chmod 644 "$TARGET/Library/Preferences/com.apple.coreanimation.plist"

# More sharp sizes in System Settings > Displays. On the 11" panel macOS only offers 1194x834 in HiDPI.
case "${BOARD:-j417}" in
j417 | j418 | j317 | j317x | j318 | j318x)
    DISP_OVR="$TARGET/Library/Displays/Contents/Resources/Overrides/DisplayVendorID-610"
    mkdir -p "$DISP_OVR"
    "$PYTHON" - "$DISP_OVR/DisplayProductID-756e6b6e" <<'PY'
import plistlib, struct, sys
sizes = [(1280, 894), (1344, 938), (1389, 970), (1492, 1042), (1600, 1118), (1792, 1252)]
with open(sys.argv[1], "wb") as f:
    plistlib.dump({
        "DisplayVendorID": 0x610, "DisplayProductID": 0x756E6B6E, "DisplayProductName": "iPad",
        "scale-resolutions": [struct.pack(">III", w * 2, h * 2, 1) for w, h in sizes],
    }, f)
PY
    ;;
esac

# The 12.9" panel (2732x2048, i.e. 1366x1024 in HiDPI) has the same problem: every larger size
# System Settings offers is 1x and blurry. Add HiDPI sizes around 1366x1024.
case "${BOARD:-j417}" in
j420 | j421 | j320 | j320x | j321 | j321x)
    DISP_OVR="$TARGET/Library/Displays/Contents/Resources/Overrides/DisplayVendorID-610"
    mkdir -p "$DISP_OVR"
    "$PYTHON" - "$DISP_OVR/DisplayProductID-756e6b6e" <<'PY'
import plistlib, struct, sys
sizes = [(1440, 1080), (1536, 1152), (1600, 1200), (1728, 1296)]
with open(sys.argv[1], "wb") as f:
    plistlib.dump({
        "DisplayVendorID": 0x610, "DisplayProductID": 0x756E6B6E, "DisplayProductName": "iPad",
        "scale-resolutions": [struct.pack(">III", w * 2, h * 2, 1) for w, h in sizes],
    }, f)
PY
    ;;
esac

# J217/J218 portrait 1668x2224 panel: expose Retina logical sizes (native 1112x834 @2x).
case "${BOARD:-j417}" in
j217 | j218)
    DISP_OVR="$TARGET/Library/Displays/Contents/Resources/Overrides/DisplayVendorID-610"
    mkdir -p "$DISP_OVR"
    "$PYTHON" - "$DISP_OVR/DisplayProductID-756e6b6e" <<'PY'
import plistlib, struct, sys
sizes = [(1112, 834), (1024, 768), (1152, 864), (1280, 960), (1400, 1050), (1600, 1200), (960, 720)]
with open(sys.argv[1], "wb") as f:
    plistlib.dump({
        "DisplayVendorID": 0x610, "DisplayProductID": 0x756E6B6E, "DisplayProductName": "iPad",
        "scale-resolutions": [struct.pack(">III", w * 2, h * 2, 1) for w, h in sizes],
    }, f)
PY
    # Some j217 staging layouts have no /Library/Displays at first boot; WindowServer reads the
    # System/Library copy on-device, so stage both paths with identical contents.
    DISP_OVR_SYS="$TARGET/System/Library/Displays/Contents/Resources/Overrides/DisplayVendorID-610"
    mkdir -p "$DISP_OVR_SYS"
    cp "$DISP_OVR/DisplayProductID-756e6b6e" "$DISP_OVR_SYS/DisplayProductID-756e6b6e"
    maybe_chown root:wheel "$DISP_OVR/DisplayProductID-756e6b6e" "$DISP_OVR_SYS/DisplayProductID-756e6b6e"
    chmod 644 "$DISP_OVR/DisplayProductID-756e6b6e" "$DISP_OVR_SYS/DisplayProductID-756e6b6e"
    ;;
esac

# On case-sensitive internal APFS volumes, macOS daemons sometimes request lowercase .sb profile
# names (e.g. com.apple.scopedbookmarkagent vs com.apple.ScopedBookmarkAgent.sb). Add symlinks.
if [ -d "$TARGET/System/Library/Sandbox/Profiles" ]; then
    for sb in "$TARGET"/System/Library/Sandbox/Profiles/*.sb; do
        [ -e "$sb" ] || continue
        base="$(basename "$sb")"
        low="$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]')"
        if [ "$base" != "$low" ] && [ ! -e "$TARGET/System/Library/Sandbox/Profiles/$low" ]; then
            ln -s "$base" "$TARGET/System/Library/Sandbox/Profiles/$low"
        fi
    done
    # Round Sandbox profile mtimes to exact integer seconds: APFS nanosecond mtimes
    # lose 1 ULP (119 ns) across NSDate/bplist serialization, breaking secinitd's
    # SandboxProfileDataValidationInfo equality check (0% cache hit -> +200 ms per app launch).
    "$PYTHON" -c '
import glob, os, sys
for p in glob.glob(os.path.join(sys.argv[1], "*")):
    if os.path.isfile(p) and not os.path.islink(p):
        s = int(os.stat(p).st_mtime)
        os.utime(p, (s, s))
' "$TARGET/System/Library/Sandbox/Profiles"
fi

# Skip SetupAssistant & Mini-Buddy, stage default admin account + auto-login + SSH drop-in
MACOS_PROD_VER=$(/usr/libexec/PlistBuddy -c "Print :ProductVersion" "$TARGET/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null || echo "${MV}")
MACOS_BUILD_VER=$(/usr/libexec/PlistBuddy -c "Print :ProductBuildVersion" "$TARGET/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null || echo "$MB")
"$PYTHON" "$REPO/tools/stage_account.py" "$TARGET" \
    --username "$STAGE_USER" \
    --full-name "$STAGE_FULLNAME" \
    --password "${IPAD_MACOS_PASSWORD:-123456}" \
    --product-version "$MACOS_PROD_VER" \
    --product-build "$MACOS_BUILD_VER"

# stage_account.py sets user-level com.apple.loginwindow.plist MiniBuddyLaunch=false
# and oneTimeSSMigrationComplete=true so loginwindow never launches MiniBuddy on first login.
# iPadOS kernel kexts publish flat IOCFPlugInTypes paths (e.g. IOHIDFamily.kext/PlugIns/IOHIDLib.plugin),
# whereas macOS stores kext PlugIns under Contents/PlugIns. Add compatibility symlinks so WindowServer
# (MultitouchHID.plugin) and other IOKit CFPlugIn clients resolve them cleanly.
for kext in "$TARGET"/System/Library/Extensions/*.kext; do
    if [ -d "$kext/Contents/PlugIns" ] && [ ! -e "$kext/PlugIns" ]; then
        ln -sfn Contents/PlugIns "$kext/PlugIns"
    fi
done
# Credential-free optional Wi-Fi auto-join / keepalive daemon (only activates if user creates /etc/macosonipad-wifi.conf)
cat > "$TARGET/usr/local/libexec/macosonipad-wifi-keepalive.sh" <<'WIFI_SH'
#!/bin/sh
CONF="/etc/macosonipad-wifi.conf"
[ -f "$CONF" ] || exit 0
. "$CONF"
[ -n "${SSID:-}" ] || exit 0
while true; do
  IP=$(/sbin/ifconfig en0 2>/dev/null | /usr/bin/awk '/inet /{print $2; exit}')
  if [ -z "$IP" ]; then
    WIFI_SSID="$SSID" WIFI_PASS="${PASS:-}" /usr/bin/osascript -l JavaScript -e '
      ObjC.import("Foundation");
      ObjC.import("CoreWLAN");
      var env = $.NSProcessInfo.processInfo.environment;
      var ssid = ObjC.unwrap(env.objectForKey("WIFI_SSID")) || "";
      var pass = ObjC.unwrap(env.objectForKey("WIFI_PASS")) || "";
      var i = $.CWWiFiClient.sharedWiFiClient.interface;
      var e = Ref();
      if (!i.powerOn) i.setPowerError(true, e);
      var n = i.scanForNetworksWithNameError(ssid, e);
      if (n && n.count > 0) i.associateToNetworkPasswordError(n.anyObject, pass.length ? pass : null, e);
    ' >/dev/null 2>&1 || true
    /usr/sbin/ipconfig set en0 DHCP >/dev/null 2>&1 || true
  fi
  sleep 15
done
WIFI_SH
chmod 755 "$TARGET/usr/local/libexec/macosonipad-wifi-keepalive.sh"
maybe_chown root:wheel "$TARGET/usr/local/libexec/macosonipad-wifi-keepalive.sh"
cat > "$BTM_LD_DIR/com.macosonipad.wifi.plist" <<'WIFI_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.macosonipad.wifi</string>
    <key>ProgramArguments</key>
    <array><string>/usr/local/libexec/macosonipad-wifi-keepalive.sh</string></array>
    <key>RunAtLoad</key><false/>
    <key>KeepAlive</key>
    <dict>
        <key>PathState</key>
        <dict>
            <key>/etc/macosonipad-wifi.conf</key><true/>
        </dict>
    </dict>
</dict>
</plist>
WIFI_PLIST
chmod 644 "$BTM_LD_DIR/com.macosonipad.wifi.plist"
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.wifi.plist"

# Zero-overhead WatchPaths LaunchAgent to silence iOS Simulator apsd's 40ms
# SEP-attestation retry loop against virtual SEP (AppleVPKeyStore), which
# otherwise drives Simulator + host diagnosticd at ~160% combined CPU.
# Pure kqueue WatchPaths trigger: 0% CPU and 0 bytes RAM when Simulator is idle.
cat > "$TARGET/usr/local/libexec/macosonipad-sim-apsd-guard.sh" <<'SIM_APSD_SH'
#!/bin/sh
# Disable iOS Simulator com.apple.apsd on booted Simulators (upstream iOS 27.3
# Simulator apsd hardcodes _isIdentityAvailable=YES and retries SEP BAA
# attestation every 40ms on non-SEP/virtual-SEP hosts). Local `simctl push`
# continues to work normally; host apsd and DeviceIdentity remain untouched.
[ -x /usr/bin/xcrun ] || exit 0
/usr/bin/pgrep -q -x launchd_sim || exit 0
ME="$(/usr/bin/id -un)"
for d in /private/var/tmp/com.apple.CoreSimulator.SimDevice.*; do
    [ -d "$d" ] || continue
    [ "$(/usr/bin/stat -f '%Su' "$d" 2>/dev/null)" = "$ME" ] || continue
    # Fast path (<1ms): skip devices where launchd_sim already disabled apsd (incl. shut-down devices)
    if [ -f "$d/disabled.plist" ] && /usr/bin/grep -q 'com.apple.apsd' "$d/disabled.plist" 2>/dev/null; then
        continue
    fi
    udid="${d##*.}"
    # Only touch currently booted devices; retry briefly while a brand-new Simulator finishes bootstrap
    for attempt in 1 2 3 4 5; do
        if [ -f "$d/disabled.plist" ] && /usr/bin/grep -q 'com.apple.apsd' "$d/disabled.plist" 2>/dev/null; then
            break
        fi
        /usr/bin/xcrun simctl list devices booted 2>/dev/null | /usr/bin/grep -q "$udid" || break
        /usr/bin/xcrun simctl spawn "$udid" launchctl disable system/com.apple.apsd >/dev/null 2>&1 || true
        /usr/bin/xcrun simctl spawn "$udid" launchctl bootout system/com.apple.apsd >/dev/null 2>&1 || true
        [ "$attempt" -lt 5 ] && /bin/sleep 3
    done
done
SIM_APSD_SH
chmod 755 "$TARGET/usr/local/libexec/macosonipad-sim-apsd-guard.sh"
maybe_chown root:wheel "$TARGET/usr/local/libexec/macosonipad-sim-apsd-guard.sh"
cat > "$BTM_LA_DIR/com.macosonipad.sim-apsd-guard.plist" <<SIM_APSD_PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.macosonipad.sim-apsd-guard</string>
    <key>ProgramArguments</key>
    <array><string>/usr/local/libexec/macosonipad-sim-apsd-guard.sh</string></array>
    <key>RunAtLoad</key><false/>
    <key>ThrottleInterval</key><integer>10</integer>
    <key>WatchPaths</key>
    <array>
        <string>/private/var/run/com.apple.security.cryptexd/mnt</string>
        <string>/Users/${STAGE_USER}/Library/Developer/CoreSimulator/Devices</string>
    </array>
</dict>
</plist>
SIM_APSD_PLIST
chmod 644 "$BTM_LA_DIR/com.macosonipad.sim-apsd-guard.plist"
maybe_chown root:wheel "$BTM_LA_DIR/com.macosonipad.sim-apsd-guard.plist"

# Strip unattended background ML/proactive LaunchEvents (com.apple.bg.system.task,
# com.apple.xpc.activity, and passive notifyd/distnoted triggers) from background
# intelligence agents while keeping all on-demand MachServices intact.
# On A12Z (H11 ANE), macOS 27's H13+ E5RT/MIL models fall back from ANECompiler to
# CPU/MPSGraph compilation, causing hourly 12-min / 1-2 GB RAM spikes in mediaanalysisd
# and recurring 20-30s E-core bursts in duetexpertd (everydayshortcuts, apppredictionupdate,
# and 450s app-launch prediction refreshes).
"$PYTHON" - "$TARGET" <<'PY'
import os, plistlib, sys
target = sys.argv[1]
for rel in (
    "System/Library/LaunchAgents/com.apple.mediaanalysisd.plist",
    "System/Library/LaunchAgents/com.apple.duetexpertd.plist",
    "System/Library/LaunchAgents/com.apple.knowledgeconstructiond.plist",
    "System/Library/LaunchAgents/com.apple.photoanalysisd.plist",
):
    p = os.path.join(target, rel)
    if not os.path.isfile(p):
        continue
    with open(p, "rb") as f:
        d = plistlib.load(f)
    if "LaunchEvents" in d:
        del d["LaunchEvents"]
        tmp = p + ".macosonipad.tmp"
        with open(tmp, "wb") as f:
            plistlib.dump(d, f, fmt=plistlib.FMT_BINARY)
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)
PY

mkdir -p "$TARGET/private/var/db/com.apple.xpc.launchd"
cat > "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <!-- Enable Day-1 SSH & SBU UART getty console root shell -->
    <key>com.openssh.sshd</key>
    <false/>
    <key>com.apple.getty</key>
    <false/>
    <!-- Strictly minimal disabled set (empirically verified on macOS split-volume):
         Every other stock macOS daemon (including biometrickitd, softwareupdated, findmy*,
         clocksyncd, bridgeOSUpdateProxy, touchbarserver, remoted, devicerecoveryd,
         FDERecoveryAgent, ospredictiond, cryptexd, and AppSSODaemon with kern.bootuuid)
         is kept ENABLED for 1:1 macOS compatibility (disabling biometrickitd caused
         coreauthd + launchd to burn 110% CPU; disabling findmy* broke Disk Utility erase). -->
    <!-- Watchdog disabled via wdt=-1 boot-arg -->
    <key>com.apple.watchdogd</key>
    <true/>
    <!-- Prevent OTA macOS updates from attempting to flash/brick dual-boot APFS -->
    <key>com.apple.mobile.softwareupdated</key>
    <true/>
    <!-- No SEP activation / xART storage on unbooted iPad SEP -->
    <key>com.apple.mobileactivationd</key>
    <true/>
    <key>com.apple.xartstorageremoted</key>
    <true/>
    <!-- RecoveryOS-only daemon -->
    <key>com.apple.DumpPanicRecoveryOS</key>
    <true/>
    <!-- Requires EndpointSecurity (disabled via es_disable=1); xprotectd exit-1 loops without it -->
    <key>com.apple.endpointsecurity.endpointsecurityd</key>
    <true/>
    <key>com.apple.security.xprotectd</key>
    <true/>
</dict>
</plist>
PLIST

if [ "$CRYPTEX_MODE" != "native" ]; then
    /usr/libexec/PlistBuddy -c "Add :com.apple.security.cryptexd bool true" "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Set :com.apple.security.cryptexd true" "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist"
fi

if [ "$VOLUME_LAYOUT" != "split" ]; then
    # mds aborts on single-volume layout (no separate System/Data volumes) and ospredictiond
    # can deadlock dasd without split-volume / battery telemetry.
    for _single_svc in \
        com.apple.ospredictiond \
        com.apple.metadata.mds com.apple.metadata.mds.index com.apple.metadata.mds.scan \
        com.apple.metadata.mds.spindump com.apple.metadata.mds.stores; do
        /usr/libexec/PlistBuddy -c "Add :${_single_svc} bool true" "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist" 2>/dev/null || \
            /usr/libexec/PlistBuddy -c "Set :${_single_svc} true" "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist"
    done
fi

# Stage persistent root SBU UART shell (/bin/dash -i on /dev/console) via BTM LaunchDaemons
# (macOS launchd auto-bootstraps /private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons;
# /bin/dash is Apple-signed and makes zero getpwuid/opendirectoryd calls before interactive prompt)
mkdir -p "$BTM_LD_DIR" "$BTM_LA_DIR"
cat > "$BTM_LD_DIR/com.macosonipad.uartsh.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.uartsh</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/dash</string>
        <string>-i</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin</string>
        <key>HOME</key>
        <string>/var/root</string>
        <key>TERM</key>
        <string>dumb</string>
        <key>PS1</key>
        <string>ipad# </string>
    </dict>
    <key>StandardInPath</key>
    <string>/dev/console</string>
    <key>StandardOutPath</key>
    <string>/dev/console</string>
    <key>StandardErrorPath</key>
    <string>/dev/console</string>
    <key>RunAtLoad</key>
    <false/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.uartsh.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.uartsh.plist"

# Turn off page donation, or the kernel stops compacting its compressed memory and the system hangs after
# an hour or so: with kern.swap_all_apps=1 VM_swapout only empties the queue of donated segments once it
# is larger than kern.memorystatus_swap_trigger_pages (over 1 GB), but with kern.vm_compressor=4 the
# compactor waits as soon as four segments are queued. Only apps donate, so this has to run before login.
cat > "$BTM_LD_DIR/com.macosonipad.vm-donate.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.vm-donate</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/sbin/sysctl</string>
        <string>vm.vm_page_donate_mode=0</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.vm-donate.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.vm-donate.plist"

# Stage Day-1 audio default switcher (polls CoreAudio up to 45 s until real speakers & mic appear)
cat > "$BTM_LD_DIR/com.macosonipad.audio.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.audio</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/set_default_audio</string>
        <string>--wait</string>
        <string>45</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.audio.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.audio.plist"

# Stage H10ISP camera daemons (retagged iPadOS applecamerad + multi-camera CMIO extension shim)
if [ -f "$TARGET/usr/local/bin/applecamerad.ipad" ]; then
    # The TrueDepth sensors only start with patches signed for this very iPad. macOS has no copy of them, iPadOS
    # keeps them on its Preboot volume. applecamerad reads them once, when it first runs after a boot.
    cat > "$TARGET/usr/local/libexec/macosonipad-applecamerad.sh" <<'APPLECAMERAD_SH'
#!/bin/sh
# Copy the TrueDepth sensor patches from the iPadOS Preboot volume, then become applecamerad.
# Without them the front camera has no picture; everything else still works, so no step here may be fatal.
OUT=/private/var/tmp/usr   # applecamerad looks here first
FW=standalone/firmware

copy_patches() {   # copy_patches <mounted Preboot volume>
    src="$1/$(/bin/cat "$1/active" 2>/dev/null)/usr/$FW"
    [ -s "$src/Yonkers/YonkersPatch.DAT" ] || [ -s "$src/Savage/SavagePatch.DAT" ] || return 1
    /bin/rm -rf "$OUT"
    /bin/mkdir "$OUT" || return 1
    for sensor in Yonkers Savage; do
        /bin/mkdir -p "$OUT/$FW/$sensor"
        /bin/cp "$src/$sensor/${sensor}Patch.DAT" "$OUT/$FW/$sensor/" &&
            /usr/bin/logger "macosonipad-applecamerad: copied ${sensor}Patch.DAT from $2"
    done
}

# Our own Preboot volume has the same role. Never touch it, and do nothing before the system has mounted it.
ours=$(/sbin/mount | /usr/bin/awk '$3 == "/System/Volumes/Preboot" { sub("/dev/", "", $1); print $1 }')
if [ -n "$ours" ]; then
    for disk in $(/usr/sbin/ioreg -r -d 1 -c AppleAPFSVolume -l -w0 | /usr/bin/awk '
            /\+-o /                 { if (preboot && bsd) print bsd; preboot = 0; bsd = "" }
            /"BSD Name" = /         { split($0, part, "\""); bsd = part[4] }
            /"Role" = .*"Preboot"/  { preboot = 1 }
            END                     { if (preboot && bsd) print bsd }'); do
        [ "$disk" = "$ours" ] && continue
        mnt=$(/usr/bin/mktemp -d /private/var/run/ipados-preboot.XXXXXX) || break
        if /sbin/mount_apfs -o rdonly,nobrowse,nosuid,nodev,noexec "/dev/$disk" "$mnt"; then
            copy_patches "$mnt" "$disk"
            /sbin/umount -f "$mnt"   # read-only and only used here; without -f it takes 10 s
        fi
        /bin/rmdir "$mnt"
    done
fi

exec /usr/local/bin/applecamerad.ipad
APPLECAMERAD_SH
    maybe_chown root:wheel "$TARGET/usr/local/libexec/macosonipad-applecamerad.sh"
    chmod 755 "$TARGET/usr/local/libexec/macosonipad-applecamerad.sh"
    cat > "$BTM_LD_DIR/com.macosonipad.applecamerad.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.applecamerad</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/libexec/macosonipad-applecamerad.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>MachServices</key>
    <dict>
        <key>com.apple.applecamerad</key><true/>
    </dict>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.applecamerad.plist"
    chmod 644 "$BTM_LD_DIR/com.macosonipad.applecamerad.plist"
fi

if [ -f "$TARGET/usr/local/bin/cameracaptured_h10" ]; then
    cat > "$BTM_LD_DIR/com.macosonipad.cameracaptured.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.cameracaptured</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/cameracaptured_h10</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>StandardErrorPath</key>
    <string>/tmp/cameracaptured_h10.err</string>
    <key>POSIXSpawnType</key>
    <string>Interactive</string>
    <key>MachServices</key>
    <dict>
        <key>com.apple.cameracaptured</key><true/>
    </dict>
    <key>LaunchEvents</key>
    <dict>
        <key>com.apple.cmio.registerassistantservice.system-extensions.matching</key>
        <dict>
            <key>com.apple.cameracaptured</key>
            <dict>
                <key>CMIOExtensionBundleIdentifier</key>
                <string>com.apple.cameracaptured</string>
            </dict>
        </dict>
    </dict>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.cameracaptured.plist"
    chmod 644 "$BTM_LD_DIR/com.macosonipad.cameracaptured.plist"
fi

# Stage Power button sleep/wake + Volume + Power screenshot daemon
cat > "$BTM_LD_DIR/com.macosonipad.ipad-buttond.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.ipad-buttond</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/ipad_buttond</string>
    </array>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/ipad_buttond.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.ipad-buttond.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.ipad-buttond.plist"

# Dynamic auto-rotation daemon (AOP BMI282 accelerometer -> SkyLight display rotation,
# AURotationShading quad-speaker stereo routing, and Apple Pencil orientation sync).
cat > "$BTM_LD_DIR/com.macosonipad.ipad-rotated.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.ipad-rotated</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/ipad_rotated</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/ipad_rotated.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.ipad-rotated.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.ipad-rotated.plist"

# Two things the login account needs and that do not survive staging (a tar carries no ACLs):
# 1. With automatic login, loginwindow creates its Metal device while it is still root (the snapshot for the login
#    transition), and libsystem keeps root's cache folder for the life of the process. Once it runs as the user it may
#    not enter that folder ("Failed to get cache main folder ... errno = 13"), so the lock screen compiled ~45 GPU
#    programs again for every minute of its clock (1.5 s each time). Give the user this one subfolder.
# 2. The "deny delete" entries that createhomedir sets on a home folder; without them Documents, Downloads, Library...
#    can be deleted or renamed by accident.
cat > "$TARGET/usr/local/libexec/macosonipad-login-user.sh" <<'LOGIN_USER_SH'
#!/bin/sh
PATH=/usr/bin:/bin:/usr/sbin:/sbin
u=$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null) || exit 0
id "$u" >/dev/null 2>&1 || exit 0

c=$(getconf DARWIN_USER_CACHE_DIR)
d="${c%/}/com.apple.loginwindow"
if [ -d "$c" ] && [ ! -L "$d" ]; then
    # A group entry: this kernel ignores ACL entries for an account with a random UUID (see stage_account.py).
    chmod +a "group:staff allow search" "$c"
    # What loginwindow stored as root (login window after a logout) would lock the user out again; it is only a cache.
    [ -z "$(find "$d" ! -user "$u" 2>/dev/null | head -n 1)" ] || rm -rf "$d"
    install -d -o "$u" -g staff -m 755 "$d" "$d/com.apple.metal" "$d/com.apple.metalfe"
fi

h=$(dscl . -read "/Users/$u" NFSHomeDirectory 2>/dev/null | sed -n 's/^NFSHomeDirectory: //p')
if [ -d "$h" ] && [ -z "$(ls -led "$h" | sed 1d)" ]; then
    for f in . Desktop Documents Downloads Library Library/Compositions Library/Favorites Library/FontCollections \
             "Library/Input Methods" Library/Preferences Music Pictures Public "Public/Drop Box"; do
        [ ! -d "$h/$f" ] || [ -L "$h/$f" ] || chmod +a "group:everyone deny delete" "$h/$f"
    done
    rights=list,add_file,search,delete,add_subdirectory,delete_child,readattr,writeattr,readextattr,writeextattr
    rights=$rights,readsecurity,writesecurity,chown,file_inherit,directory_inherit
    [ ! -d "$h/Public/Drop Box" ] || chmod +a# 1 "user:$u allow $rights" "$h/Public/Drop Box"
fi
exit 0
LOGIN_USER_SH
chmod 755 "$TARGET/usr/local/libexec/macosonipad-login-user.sh"
maybe_chown root:wheel "$TARGET/usr/local/libexec/macosonipad-login-user.sh"
cat > "$BTM_LD_DIR/com.macosonipad.login-user.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.login-user</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/libexec/macosonipad-login-user.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.login-user.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.login-user.plist"

# J217/J218: TouchRotateServiceFilter defaults to a 270 deg pre-rotation, but SkyLight already
# applies the display rotation. With rotation 270 (Home button right) that double-rotates touch by
# 180 deg. Publish the "pass-through" state (phys_idx=1, hw_idx=0, scale=1) at every boot; notifyd
# state is volatile, so a LaunchDaemon re-applies it and enforces rotation 270.
case "${BOARD:-j417}" in
j217 | j218)
    mkdir -p "$TARGET/Library/LaunchDaemons"
    cat > "$TARGET/usr/local/bin/macosonipad_touchfix.sh" <<'SCRIPT'
#!/bin/sh
# J217/J218: persist 270-deg landscape + TouchRotateServiceFilter pass-through after boot.
# TouchRotateServiceFilter pre-rotates 270 deg, but SkyLight already applies display rotation;
# the magic_v2 state with phys_idx=1, hw_idx=0 and unit scale makes the filter emit raw touch
# coordinates so SkyLight's own rotation aligns touch 1:1.
# NOTE: ipad_rotated republishes display_crop=0 on every standalone display reconfig, so this
# daemon watches the state continuously and restores pass-through whenever it is reset.
LOG=/var/log/macosonipad_touchfix.log
exec >>"$LOG" 2>&1
echo "=== $(date '+%Y-%m-%d %H:%M:%S') bootfix start"
i=0
st=''
while [ $i -lt 120 ]; do
  st=$(/usr/local/bin/ipad_rotated --status 2>/dev/null || true)
  case "$st" in
    *display=0*|*rotation=-1*|'') ;;
    *display=*) break;;
  esac
  sleep 1; i=$((i+1))
done
echo "status: $st"
case "$st" in
  *rotation=270*) echo 'rotation already 270';;
  *) echo 'forcing rotation 270'; /usr/local/bin/ipad_rotated --set 270; sleep 2;;
esac
V=3530822107858468864  # 0x3100000000000000
cur=$(/usr/bin/notifyutil -g com.macosonipad.display_crop 2>/dev/null | awk '{print $2}')
echo "initial display_crop=$cur"
last=''
while true; do
  cur=$(/usr/bin/notifyutil -g com.macosonipad.display_crop 2>/dev/null | awk '{print $2}')
  if [ "$cur" != "$V" ]; then
    /usr/bin/notifyutil -s com.macosonipad.display_crop "$V"
    now=$(/usr/bin/notifyutil -g com.macosonipad.display_crop 2>/dev/null | awk '{print $2}')
    echo "display_crop reset ($cur) -> restored $now"
  fi
  sleep 2
done
SCRIPT
    chmod 755 "$TARGET/usr/local/bin/macosonipad_touchfix.sh"
    cat > "$TARGET/Library/LaunchDaemons/com.macosonipad.touchfix.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.touchfix</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>/usr/local/bin/macosonipad_touchfix.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardErrorPath</key>
    <string>/var/log/macosonipad_touchfix.stderr</string>
</dict>
</plist>

PLIST
    maybe_chown root:wheel "$TARGET/usr/local/bin/macosonipad_touchfix.sh" "$TARGET/Library/LaunchDaemons/com.macosonipad.touchfix.plist"
    chmod 644 "$TARGET/Library/LaunchDaemons/com.macosonipad.touchfix.plist"
    ;;
esac

case "${BOARD:-j417}" in
j217 | j218)
    # J217/J218: the LaunchDaemons can start after login on this 3 GB device. A user LaunchAgent
    # re-applies the touch pass-through state for the first 40 s of the GUI session so touch is
    # correct even during the slow first minutes. Logs must be user-writable (not /var/log).
    mkdir -p "$TARGET/Library/LaunchAgents"
    cat > "$TARGET/usr/local/bin/macosonipad_touchstart.sh" <<'SCRIPT'
#!/bin/sh
LOG=/tmp/macosonipad_touchstart.log
exec >>"$LOG" 2>&1
echo "=== $(date '+%Y-%m-%d %H:%M:%S') touchstart"
V=3530822107858468864
i=0
while [ $i -lt 20 ]; do
  /usr/bin/notifyutil -s com.macosonipad.display_crop "$V"
  sleep 2
  i=$((i+1))
done
echo "=== $(date '+%Y-%m-%d %H:%M:%S') touchstart done"
SCRIPT
    chmod 755 "$TARGET/usr/local/bin/macosonipad_touchstart.sh"
    cat > "$TARGET/Library/LaunchAgents/com.macosonipad.touchstart.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.touchstart</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>/usr/local/bin/macosonipad_touchstart.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>StandardErrorPath</key>
    <string>/tmp/macosonipad_touchstart.stderr</string>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$TARGET/usr/local/bin/macosonipad_touchstart.sh" "$TARGET/Library/LaunchAgents/com.macosonipad.touchstart.plist"
    chmod 644 "$TARGET/Library/LaunchAgents/com.macosonipad.touchstart.plist"
    ;;
esac

# J217/J218: the iPadOS kernel (CONFIG_JETSAM) kills macOS processes by the desktop
# Jetsam bands, but macOS launchd leaves display/input/login processes too low. Raise
# the keys bands (only raise, never lower) and relax the tight hidd/loginwindow soft
# limits, following the refract j81 PR #71 approach. Safe to re-run / already-up-to-date.
case "${BOARD:-j417}" in
j217 | j218)
    if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.jetsamproperties.Mac.plist" ]; then
        "$PYTHON" "$REPO/tools/apply_jetsam_table.py" "$TARGET" || echo "[!] apply_jetsam_table failed"
    fi
    ;;
esac

# Stage event-driven user HID preferences & keyboard modifier-mapping restorer in BTM LaunchAgents
# (suppresses spurious "Background Items Added" notifications while launchd auto-bootstraps it).
# Replaces the old one-shot hardcoded hid-accel script so user Mouse/Scroll/Trackpad/Double-Click
# settings AND per-keyboard modifier remappings (`com.apple.keyboard.modifiermapping.*`) persist
# across reboots, Magic Keyboard detach/re-attach cycles, and WindowServer restarts.
rm -f "$BTM_LD_DIR/com.macosonipad.hid-accel.plist" "$TARGET/Library/LaunchAgents/com.macosonipad.hid-prefs-sync.plist"
mkdir -p "$BTM_LA_DIR"
cat > "$BTM_LA_DIR/com.macosonipad.hid-prefs-sync.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.hid-prefs-sync</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/hid_prefs_sync</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <array>
        <string>Aqua</string>
        <string>LoginWindow</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LA_DIR/com.macosonipad.hid-prefs-sync.plist"
chmod 644 "$BTM_LA_DIR/com.macosonipad.hid-prefs-sync.plist"

# One-time Control Center Rotation Lock default-set seeder (adds Rotation Lock to the
# default Control Center grid on first login; user can freely edit/remove via Edit Controls).
cat > "$BTM_LA_DIR/com.macosonipad.cc-seed.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.cc-seed</string>
    <key>ProgramArguments</key>
    <array>
        <string>/System/Library/CoreServices/Rotation Lock.app/Contents/MacOS/RotationLock</string>
        <string>--seed</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <array>
        <string>Aqua</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LA_DIR/com.macosonipad.cc-seed.plist"
chmod 644 "$BTM_LA_DIR/com.macosonipad.cc-seed.plist"

# One-time Control Center Flashlight default-set seeder (adds Flashlight to the
# default Control Center grid on first login; user can freely edit/remove via Edit Controls).
cat > "$BTM_LA_DIR/com.macosonipad.cc-seed-flashlight.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.cc-seed-flashlight</string>
    <key>ProgramArguments</key>
    <array>
        <string>/System/Library/CoreServices/Flashlight.app/Contents/MacOS/Flashlight</string>
        <string>--seed</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <array>
        <string>Aqua</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LA_DIR/com.macosonipad.cc-seed-flashlight.plist"
chmod 644 "$BTM_LA_DIR/com.macosonipad.cc-seed-flashlight.plist"

# Stage Day-1 touch-mode enabler (MultitouchHID.plugin boots in detection mode 255 until an
# Admin HID client sets InputDetectionMode=0)
cat > "$BTM_LD_DIR/com.macosonipad.touch-enable.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.touch-enable</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/mt_probe</string>
        <string>--touch-mode</string>
        <string>0</string>
        <string>--daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.touch-enable.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.touch-enable.plist"

# Switch on Smart Connector keyboards that wait for the host (Logitech Combo Touch)
cat > "$BTM_LD_DIR/com.macosonipad.kbd-power.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.kbd-power</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/kbd_power</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/private/var/log/kbd_power.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.kbd-power.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.kbd-power.plist"

# Feed standard HID touchpads (Logitech Combo Touch) into a virtual Magic Trackpad 2
cat > "$BTM_LD_DIR/com.macosonipad.trackpad-bridge.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.trackpad-bridge</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/trackpad_bridge</string>
    </array>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/private/var/log/trackpad_bridge.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.trackpad-bridge.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.trackpad-bridge.plist"

# Stage Apple Pencil 2 Scorpius magnetic charging / OOB pairing enabler (runs once at boot)
cat > "$BTM_LD_DIR/com.macosonipad.awc-enable.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.awc-enable</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>i=0; while [ "$i" -lt 120 ]; do if /usr/local/bin/awc_enable &gt;/dev/null 2&gt;&amp;1; then break; fi; i=$((i+1)); sleep 0.5; done; sleep 15; /usr/local/bin/awc_enable &gt;/dev/null 2&gt;&amp;1 || true; sleep 15; /usr/local/bin/awc_enable &gt;/dev/null 2&gt;&amp;1 || true; exit 0</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.awc-enable.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.awc-enable.plist"

# Stage Apple Pencil 2 OOB BLE pairing daemon (answers CoreAccessories ACCBLEPairingProvider on magnetic snap)
cat > "$BTM_LD_DIR/com.macosonipad.pencil-pair.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.pencil-pair</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/pencil_pair</string>
        <string>--daemon</string>
        <string>--enable-awc</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/tmp/pencil_pair.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.pencil-pair.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.pencil-pair.plist"

# Stage Apple Pencil 2 bridge as Aqua + LoginWindow LaunchAgent so CGEventPost
# delivers full 0..1 pressure and tilt directly to AppKit/CoreGraphics apps
# (AppleUserHIDEventDriver leaves collection-parent pressure/tilt at 0).
rm -f "$BTM_LD_DIR/com.macosonipad.pencil-bridge.plist"
mkdir -p "$BTM_LA_DIR"
cat > "$BTM_LA_DIR/com.macosonipad.pencil-bridge.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.pencil-bridge</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/pencil_hid_bridge</string>
        <string>--cgevent</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <array>
        <string>Aqua</string>
        <string>LoginWindow</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/tmp/pencil_hid_bridge.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LA_DIR/com.macosonipad.pencil-bridge.plist"
chmod 644 "$BTM_LA_DIR/com.macosonipad.pencil-bridge.plist"

# Expose /usr/standalone/firmware under /System/Volumes/iSCPreboot/<UUID>/boot/<SHA384(IM4M)>
# and personalize board Multitouch.im4p -> /usr/standalone/firmware/FUD/Multitouch.img4
# so aidearlyboot loads touchscreen + Apple Pencil firmware via /chosen/boot-objects-path.
if [ -f "${APTICKET:-}" ]; then
    BMH="$("$PYTHON" -c 'import hashlib,sys; print(hashlib.sha384(open(sys.argv[1],"rb").read()).hexdigest().upper())' "$APTICKET")"
    ISCPREBOOT_BOOT="$TARGET/System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07/boot/$BMH/usr/standalone"
    mkdir -p "$ISCPREBOOT_BOOT" "$TARGET/usr/standalone/firmware/FUD"
    ln -sfn /usr/standalone/firmware "$ISCPREBOOT_BOOT/firmware"
    MT_IM4P=""
    for _mt_tag in "${BOARD:-j417}" "${IBOOT_TAG:-j417}"; do
        MT_IM4P="$(find "$BOARD_FW" \
            -iname "${_mt_tag}_Multitouch.im4p" ! -name '._*' -size +100k 2>/dev/null | head -n 1 || true)"
        [ -n "$MT_IM4P" ] && break
    done
    if [ -z "$MT_IM4P" ] && [ -f "${IPAD_IPSW:-}" ]; then
        MT_TMP="$(mktemp -d "${TMPDIR:-/tmp}/mt_im4p.XXXXXX")"
        MT_ENTRY=""
        for _mt_tag in "${BOARD:-j417}" "${IBOOT_TAG:-j417}"; do
            MT_ENTRY="$(unzip -Z1 "$IPAD_IPSW" 2>/dev/null | grep -iE "^Firmware/${_mt_tag}_Multitouch\\.im4p$" | head -n 1 || true)"
            [ -n "$MT_ENTRY" ] && break
        done
        if [ -n "$MT_ENTRY" ]; then
            unzip -p "$IPAD_IPSW" "$MT_ENTRY" > "$MT_TMP/$(basename "$MT_ENTRY")"
            MT_IM4P="$MT_TMP/$(basename "$MT_ENTRY")"
        fi
    fi
    if [ -n "$MT_IM4P" ] && [ -s "$MT_IM4P" ]; then
        "$IPSW" img4 create --im4p "$MT_IM4P" --im4m "$APTICKET" \
            --output "$TARGET/usr/standalone/firmware/FUD/Multitouch.img4" >/dev/null
        maybe_chown root:wheel "$TARGET/usr/standalone/firmware/FUD/Multitouch.img4"
        chmod 644 "$TARGET/usr/standalone/firmware/FUD/Multitouch.img4"
        echo "  [OK] Staged personalized FUD/Multitouch.img4 ($(basename "$MT_IM4P"))"
    else
        echo "  [!] Warning: ${BOARD:-j417}_Multitouch.im4p not found; touchscreen firmware will not load via aidearlyboot!" >&2
    fi
    [ -n "${MT_TMP:-}" ] && rm -rf "$MT_TMP" && unset MT_TMP
fi

# Copy host SSH public key (if present) for passwordless root SSH on Day 1
_SSH_DIRS=("$HOME/.ssh")
if [ -n "${SUDO_USER:-}" ]; then
    _SUDO_HOME="$(eval echo "~$SUDO_USER" 2>/dev/null || true)"
    if [ -n "$_SUDO_HOME" ] && [ "$_SUDO_HOME/.ssh" != "$HOME/.ssh" ]; then
        _SSH_DIRS+=("$_SUDO_HOME/.ssh")
    fi
fi
_COPIED_PUB=0
for _sdir in "${_SSH_DIRS[@]}"; do
    for pub in "$_sdir/id_ed25519.pub" "$_sdir/id_ecdsa.pub" "$_sdir/id_rsa.pub"; do
        if [ -f "$pub" ]; then
            mkdir -p "$TARGET/private/var/root/.ssh"
            cp "$pub" "$TARGET/private/var/root/.ssh/authorized_keys"
            maybe_chown -R root:wheel "$TARGET/private/var/root/.ssh"
            chmod 700 "$TARGET/private/var/root/.ssh"
            chmod 600 "$TARGET/private/var/root/.ssh/authorized_keys"
            _COPIED_PUB=1
            break
        fi
    done
    [ "$_COPIED_PUB" -eq 1 ] && break
done

# Stage native Apple-grade virtual keyboard (Keyboard.app) + LaunchAgent + legacy TCC cleanup
if [ -d "$REPO/keyboard" ]; then
    make -C "$REPO/keyboard" SCRATCH_DIR="$SCRATCH_DIR" all >/dev/null
    mkdir -p "$TARGET/Applications" "$TARGET/Library/LaunchAgents" "$TARGET/Library/LaunchDaemons" "$TARGET/usr/local/libexec"
    rm -rf "$TARGET/Applications/iPadKeyboard.app"
    rsync -a --delete "$REPO/out/keyboard/Keyboard.app/" "$TARGET/Applications/Keyboard.app/"
    maybe_chown -R root:wheel "$TARGET/Applications/Keyboard.app"
    chmod -R a+rX "$TARGET/Applications/Keyboard.app"

    # User LaunchAgent (in BTM LaunchAgents to avoid spurious "Background Items Added" popups):
    # Full layout by default, touch-triggered, full-width, smart Return dismiss, automatic floating button.
    # Launched via `/usr/bin/open -W` so RunningBoard/FuseBoard always registers the Mac Catalyst UIKit scene cleanly.
    rm -f "$TARGET/Library/LaunchAgents/com.macosonipad.ipadkeyboard.plist" \
          "$TARGET/Library/LaunchAgents/com.macosonipad.keyboard.plist" \
          "$TARGET/Library/LaunchAgents/com.mac.touchkeyboard.plist" \
          "$BTM_LA_DIR/com.macosonipad.ipadkeyboard.plist" \
          "$BTM_LA_DIR/com.macosonipad.keyboard.plist"
    mkdir -p "$BTM_LA_DIR"
    cat > "$BTM_LA_DIR/com.mac.touchkeyboard.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.mac.touchkeyboard</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/open</string>
        <string>-W</string>
        <string>/Applications/Keyboard.app</string>
        <string>--args</string>
        <string>--trigger=touch</string>
        <string>--width=full</string>
        <string>--layout=full</string>
        <string>--return-dismiss=smart</string>
        <string>--floating-button=auto</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <array>
        <string>Aqua</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$BTM_LA_DIR/com.mac.touchkeyboard.plist"
    chmod 644 "$BTM_LA_DIR/com.mac.touchkeyboard.plist"

    # Keyboard.app (com.mac.touchkeyboard) carries com.apple.private.tcc.allow
    # (kTCCServiceAccessibility, kTCCServiceListenEvent, kTCCServicePostEvent) in TrustCache v2,
    # matching /System/Library/Input Methods/Assistive Control.app so it is pre-authorized
    # with zero prompts and zero Accessibility Live Activity banners.
    rm -f "$TARGET/Library/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist" \
          "$BTM_LD_DIR/com.macosonipad.ipadkeyboard-tcc.plist" \
          "$TARGET/usr/local/libexec/macosonipad-grant-keyboard-tcc.sh"
fi

# Prefer ported native macOS exfat.kext & msdosfs.kext over iPadOS UserFS (lifs)
# so external ExFAT/FAT32 drives avoid lifs error -50 on .app bundle copies and USB stalls.
for _fs_plist in \
    "$TARGET/System/Library/Filesystems/exfat.fs/Contents/Info.plist" \
    "$TARGET/System/Library/Filesystems/msdos.fs/Contents/Info.plist"; do
    if [ -f "$_fs_plist" ]; then
        /usr/libexec/PlistBuddy -c "Set :FSImplementation:0 kext" "$_fs_plist" 2>/dev/null || true
        /usr/libexec/PlistBuddy -c "Set :FSImplementation:1 UserFS" "$_fs_plist" 2>/dev/null || true
    fi
done

# Strip any stray AppleDouble (._*) files that can trigger -67014 unsealed bundle code-signing errors
find "$TARGET" -maxdepth 1 -name '._*' -delete 2>/dev/null || true
find "$TARGET/System" "$TARGET/Library" "$TARGET/Applications" "$TARGET/usr" -name '._*' -delete 2>/dev/null || true

# Match stock macOS Data top-level ownership & modes (admin-writable /Applications)
mkdir -p "$TARGET/Applications" "$TARGET/Users/Shared" "$TARGET/cores" "$TARGET/Library/Caches"
maybe_chown 0:80 "$TARGET/Applications" "$TARGET/Users" "$TARGET/cores" "$TARGET/Library/Caches"
chmod 0775 "$TARGET/Applications" 2>/dev/null || true
chmod 0755 "$TARGET/Users" 2>/dev/null || true
chmod 1775 "$TARGET/cores" 2>/dev/null || true
chmod 1777 "$TARGET/Users/Shared" "$TARGET/Library/Caches" 2>/dev/null || true

# Match stock macOS UF_HIDDEN flags so Finder hides UNIX root directories and
# avoids a duplicate Safari.app alias in /Applications (System Information.app
# lives solely in /System/Applications/Utilities on stock macOS).
[ -L "$TARGET/Applications/Utilities/System Information.app" ] && rm -f "$TARGET/Applications/Utilities/System Information.app"
for _hp in \
    ".vol" "Volumes" "bin" "cores" "dev" "etc" "home" "mnt" "opt" "pkg" "private" "sbin" "sw" "tmp" "usr" "var" \
    "Applications/Safari.app"; do
    if [ -e "$TARGET/$_hp" ] || [ -L "$TARGET/$_hp" ]; then
        chflags -h hidden "$TARGET/$_hp" 2>/dev/null || true
    fi
done

echo "[9/9] Verifying staged artifacts on $TARGET (zero DYLD_INSERT_LIBRARIES)..."
if [ "$BOARD_FS_OWN" -eq 1 ]; then
    for check in "$BOARD_WLAN_DEXT/Firmware"/C-*; do
        _rev="$(basename "$check")"
        for _fw in "$MAC_WLAN_DEXT/Firmware" "$TARGET/usr/share/firmware/wifi"; do
            diff -rq "$check" "$_fw/$_rev" >&2 || {
                echo "Verification failed: Wi-Fi firmware $_rev of ${BOARD} is missing in $_fw" >&2
                exit 1
            }
        done
    done
    for check in "$TARGET/usr/share/firmware/bluetooth"/BCM4377* \
        "$TARGET/Library/Audio/Tunings/$BOARD_DIR/AU" \
        "$TARGET/System/Library/Audio/Tunings/$BOARD_DIR/VAD"/*_speaker_general_mac.dspg \
        "$TARGET/System/Library/PrivateFrameworks/CMCapture.framework/Versions/A/Resources/$BOARD_DIR/CameraSetup.plist"; do
        [ -e "$check" ] || { echo "Verification failed: missing $check" >&2; exit 1; }
    done
fi
for check in \
    "$TARGET/sbin/launchd" \
    "$TARGET/usr/local/libexec/absentd" \
    "$TARGET/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util" \
    "$TARGET/System/Library/Extensions/AGXMetalA12.bundle/Contents/MacOS/AGXMetalA12" \
    "$TARGET/System/Library/Extensions/AGXMetalA12.bundle/Contents/Frameworks/libagxa12_macos_glue.dylib" \
    "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" \
    "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/agxa_compiler_hash" \
    "$TARGET/System/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist" \
    "$TARGET/System/Cryptexes/OS/System/DriverKit/System/Library/dyld/dyld_shared_cache_arm64e" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e.01" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e.05" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e.15" \
    "$TARGET/System/Library/Sandbox/Profiles/com.apple.audio.coreaudiod.sb" \
    "$TARGET/Applications/Keyboard.app/Contents/MacOS/Keyboard" \
    "$BTM_LA_DIR/com.mac.touchkeyboard.plist" \
    "$BTM_LA_DIR/com.macosonipad.hid-prefs-sync.plist" \
    "$TARGET/usr/local/bin/hid_prefs_sync" \
    "$TARGET/usr/local/bin/mt_probe" \
    "$TARGET/usr/local/bin/ipad_buttond" \
    "$TARGET/usr/local/bin/ipad_rotated" \
    "$TARGET/System/Library/CoreServices/Rotation Lock.app/Contents/MacOS/RotationLock" \
    "$TARGET/System/Library/CoreServices/Rotation Lock.app/Contents/PlugIns/RotationLockControl.appex/Contents/MacOS/RotationLockControl" \
    "$BTM_LA_DIR/com.macosonipad.cc-seed.plist" \
    "$TARGET/System/Library/CoreServices/Flashlight.app/Contents/MacOS/Flashlight" \
    "$TARGET/System/Library/CoreServices/Flashlight.app/Contents/PlugIns/FlashlightControl.appex/Contents/MacOS/FlashlightControl" \
    "$BTM_LA_DIR/com.macosonipad.cc-seed-flashlight.plist" \
    "$TARGET/System/Library/Components/AURotationShading.component/Contents/MacOS/AURotationShading" \
    "$TARGET/System/Library/HIDPlugins/ServiceFilters/TouchRotateServiceFilter.plugin/Contents/MacOS/TouchRotateServiceFilter" \
    "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist" \
    "$TARGET/private/var/db/dslocal/nodes/Default/users/${STAGE_USER}.plist" \
    "$TARGET/private/etc/kcpassword" \
    "$TARGET/Library/Preferences/com.apple.loginwindow.plist" \
    "$TARGET/private/var/log/com.apple.xpc.launchd" \
    "$TARGET/private/var/run"; do
    [ -e "$check" ] || { echo "Verification failed: missing $check" >&2; exit 1; }
done
if ls "$TARGET/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/Firmware/C-4377__s-B2/"*.trx >/dev/null 2>&1; then
    :
elif [ -f "$TARGET/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/Firmware/C-4378__s-B0/mulana.trx" ]; then
    :
else
    echo "Verification failed: missing Wi-Fi firmware (neither C-4377__s-B2/*.trx nor C-4378__s-B0/mulana.trx)." >&2
    exit 1
fi
if ! grep -q '/Library/Audio/Tunings' "$TARGET/System/Library/Sandbox/Profiles/com.apple.audio.coreaudiod.sb"; then
    echo "Verification failed: com.apple.audio.coreaudiod.sb missing /Library/Audio/Tunings sandbox rule." >&2
    exit 1
fi
if ! grep -q 'AppleMultitouchTimestampSyncUC' "$TARGET/System/Library/Sandbox/Profiles/com.apple.WindowServer.sb"; then
    echo "Verification failed: com.apple.WindowServer.sb missing AppleMultitouchTimestampSyncUC sandbox rule." >&2
    exit 1
fi
if ! grep -q 'com.apple.accessories.transport-server' "$TARGET/System/Library/Sandbox/Profiles/com.apple.WindowServer.sb"; then
    echo "Verification failed: com.apple.WindowServer.sb missing com.apple.accessories.transport-server sandbox rule." >&2
    exit 1
fi
if ! grep -q '"com.apple.iconservices.store"' "$TARGET/System/Library/Sandbox/Profiles/nsattributedstringagent.sb"; then
    echo "Verification failed: nsattributedstringagent.sb missing com.apple.iconservices sandbox rule." >&2
    exit 1
fi
# 6,400+ stock bundles share one hard-linked CodeResources. If a codesign call above wrote through it,
# every one of them fails Apple's signature check, so test a bundle that nothing here touches.
_stock="$TARGET/System/Library/PrivateFrameworks/AppleAccountUI.framework/PlugIns/AAUIFollowUpExtension_macOS.appex"
if ! codesign -v --no-strict "$_stock" 2>/dev/null; then
    echo "Verification failed: the CodeResources file shared by the stock bundles was overwritten" \
        "(unlink _CodeSignature before codesign)." >&2
    exit 1
fi
if [ -f "$TARGET/System/Library/Video/Plug-Ins/AppleVideoDecoder.bundle/Contents/MacOS/AppleVideoDecoder" ] && \
   ! has_export "$TARGET/System/Library/Video/Plug-Ins/AppleVideoDecoder.bundle/Contents/MacOS/AppleVideoDecoder" _AppleAVDWrapperHEVCDecoderCreateInstance; then
    echo "Verification failed: AppleVideoDecoder.bundle missing exported _AppleAVDWrapperHEVCDecoderCreateInstance." >&2
    exit 1
fi
if [ "$(/usr/libexec/PlistBuddy -c 'Print :MachServices:com.apple.iohideventsystem:HideUntilCheckIn' "$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist" 2>/dev/null)" != "true" ]; then
    echo "Verification failed: com.apple.WindowServer.plist missing MachServices.com.apple.iohideventsystem.HideUntilCheckIn=true." >&2
    exit 1
fi
if [ -f "${APTICKET:-}" ] && [ "$(stat -f%z "$TARGET/usr/standalone/firmware/FUD/Multitouch.img4" 2>/dev/null || echo 0)" -lt 100000 ]; then
    echo "Verification failed: missing or truncated personalized /usr/standalone/firmware/FUD/Multitouch.img4." >&2
    exit 1
fi
if [ -e "$TARGET/usr/local/lib/libmacos_compat.dylib" ] || [ -e "$TARGET/sbin/launchd.real" ]; then
    echo "Verification failed: legacy DYLD_INSERT_LIBRARIES / launchd_wrapper artifact still present." >&2
    exit 1
fi
for g9bin in \
    "$TARGET/System/Library/Extensions/AGXMetalA12.bundle/Contents/MacOS/AGXMetalA12" \
    "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" \
    "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/AGXGPURawCounterG9G12" \
    "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/AGXGPURawCounterBundleG9G12"; do
    xcrun dyld_info -validate_only "$g9bin" >/dev/null || { echo "Verification failed: dyld_info -validate_only failed on $g9bin" >&2; exit 1; }
    otool -l "$g9bin" | grep -q "LC_DYLD_CHAINED_FIXUPS" || { echo "Verification failed: missing LC_DYLD_CHAINED_FIXUPS on $g9bin" >&2; exit 1; }
    codesign -v --strict "$g9bin" || { echo "Verification failed: codesign failed on $g9bin" >&2; exit 1; }
done
echo "  [OK] All critical boot, uncached G9G12 GPU (dyld_info + codesign), Wi-Fi, AppOS Cryptex (Safari), patched DSC, and LaunchDaemon artifacts verified!"
echo "  [*] Run scripts/build-bootset.sh next so TrustCache v2 includes all G9G12 binaries + patched DSC subcaches."

# bash 3.2 of macOS can end with status 0 on an error: tell the caller that this really is the end
[ -z "${STAGE_DONE_FILE:-}" ] || touch "$STAGE_DONE_FILE"
