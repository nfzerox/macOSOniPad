#!/usr/bin/env bash
# stage-rootfs.sh - End-to-end offline stager for a single-volume macOS 27.3 (26C62)
# rootfs with transplanted iPadOS 27.3 (24C69) AGXMetalA12/G9G12 GPU stack, BCM4378B1
# Wi-Fi/BT firmware, arm64e dyld_shared_cache, and native bring-up shims.
#
#   sudo scripts/stage-rootfs.sh /Volumes/macOS-iPad [--skip-base-copy] [--no-sudo-check]
#
# Options:
#   --skip-base-copy  Skip copying the 13 GiB base macOS 26C62 FS DMG (re-apply overlays/drivers only)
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

[ -d "$TARGET" ] || { echo "ERROR: target mountpoint $TARGET does not exist"; exit 1; }
if [ "$NO_SUDO_CHECK" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: must run with sudo to preserve ownership/permissions (or pass --no-sudo-check for offline smoke tests)"
    exit 1
fi

IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1

maybe_chown() {
    if [ "$IS_ROOT" -eq 1 ]; then
        chown "$@"
    fi
}

echo "[1/9] Ensuring scoped arm64e helpers (libagxa12_macos_glue.dylib, absentd, apfs_boot_util) are built..."
if [ ! -x "$REPO/out/shims/apfs_boot_util" ] || [ ! -x "$REPO/out/shims/pencil_hid_bridge" ] || [ ! -x "$REPO/out/shims/kbd_power" ] || [ ! -x "$REPO/out/shims/trackpad_bridge" ] || [ ! -f "$REPO/out/shims/libagxa12_macos_glue.dylib" ]; then
    make -C "$REPO/shims" all
fi

# --- Locate or decrypt IPAD_BUILD (24C69) & MAC_BUILD (26C62) FS DMGs + Cryptex1,AppOS ---
IB="${IPAD_BUILD:-24C69}"
MB="${MAC_BUILD:-26C62}"
DMG_IPAD_DIR="$SCRATCH_DIR/dmg/ipad_${IB}"
DMG_MAC_DIR="$SCRATCH_DIR/dmg/mac_${MB}"
DMG_APP_DIR="$SCRATCH_DIR/dmg/mac_${MB}_app"
DMG_SYSOS_DIR="$SCRATCH_DIR/dmg/mac_${MB}_sysos"
mkdir -p "$DMG_IPAD_DIR" "$DMG_MAC_DIR" "$DMG_APP_DIR" "$DMG_SYSOS_DIR"

find_plain_dmg() {
    find "$1" -maxdepth 2 -type f -name '*.dmg' ! -name '._*' 2>/dev/null | head -n 1 || true
}

IPAD_FS_DMG="$(find_plain_dmg "$DMG_IPAD_DIR")"
if [ -z "$IPAD_FS_DMG" ]; then
    echo "[*] Extracting & decrypting iPadOS 27.3 (${IB}) FS DMG..."
    "$IPSW" extract --dmg fs "$IPAD_IPSW" -o "$DMG_IPAD_DIR"
    AEA="$(find "$DMG_IPAD_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
    [ -n "$AEA" ] && "$IPSW" fw aea -o "$DMG_IPAD_DIR" "$AEA"
    IPAD_FS_DMG="$(find_plain_dmg "$DMG_IPAD_DIR")"
fi

MAC_FS_DMG="$(find_plain_dmg "$DMG_MAC_DIR")"
if [ -z "$MAC_FS_DMG" ]; then
    echo "[*] Extracting & decrypting macOS 27.3 (${MB}) FS DMG..."
    "$IPSW" extract --dmg fs "$MAC_IPSW" -o "$DMG_MAC_DIR"
    AEA="$(find "$DMG_MAC_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
    [ -n "$AEA" ] && "$IPSW" fw aea -o "$DMG_MAC_DIR" "$AEA"
    MAC_FS_DMG="$(find_plain_dmg "$DMG_MAC_DIR")"
fi

APP_CRYPTEX_DMG="$(find_plain_dmg "$DMG_APP_DIR")"
if [ -z "$APP_CRYPTEX_DMG" ]; then
    echo "[*] Extracting macOS 27.3 (${MB}) Cryptex1,AppOS (Safari/WebKit) DMG..."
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
    echo "[*] Extracting & decrypting macOS 27.3 (${MB}) arm64e Cryptex1,SystemOS (DriverKit DSC + iOSSupport + usr/lib)..."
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

MAC_MNT="/tmp/macosonipad_stage_mac_$$"
IPAD_MNT="/tmp/macosonipad_stage_ipad_$$"
APP_MNT="/tmp/macosonipad_stage_app_$$"
SYSOS_MNT="/tmp/macosonipad_stage_sysos_$$"
ATTACHED_MAC=0
ATTACHED_IPAD=0
ATTACHED_APP=0
ATTACHED_SYSOS=0

cleanup() {
    [ "$ATTACHED_MAC" -eq 1 ] && hdiutil detach "$MAC_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_IPAD" -eq 1 ] && hdiutil detach "$IPAD_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_APP" -eq 1 ] && hdiutil detach "$APP_MNT" -force >/dev/null 2>&1 || true
    [ "$ATTACHED_SYSOS" -eq 1 ] && hdiutil detach "$SYSOS_MNT" -force >/dev/null 2>&1 || true
    rmdir "$MAC_MNT" "$IPAD_MNT" "$APP_MNT" "$SYSOS_MNT" 2>/dev/null || true
}
trap cleanup EXIT

echo "[2/9] Mounting decrypted ${MB}, ${MB} AppOS+SystemOS Cryptexes, and ${IB} FS DMGs read-only..."
mkdir -p "$MAC_MNT" "$IPAD_MNT" "$APP_MNT" "$SYSOS_MNT"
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

# --- Copy macOS 27.3 base rootfs ---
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
        echo "[3/9] Copying macOS 27.3 (${MB}) arm64e rootfs into $TARGET (stripping Rosetta/x86/M2-M6 AGX bloat)..."
        RSYNC_RC=0
        rsync -aH --info=progress2 \
            --exclude='/.file' \
            --exclude='/System/Library/Extensions/AGXMetalG14*' \
            --exclude='/System/Library/Extensions/AGXMetalG15*' \
            --exclude='/System/Library/Extensions/AGXMetalG16*' \
            --exclude='/System/Library/Extensions/AGXMetalG17*' \
            --exclude='/System/Library/Extensions/AGXMetalG18*' \
            --exclude='/System/Library/Extensions/AGXMetalG19*' \
            --exclude='/System/x86Support/*' \
            --exclude='/Library/Apple/usr/libexec/oah/*' \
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
mkdir -p "$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld" \
         "$TARGET/System/Volumes/Preboot/Cryptexes/App" \
         "$TARGET/System/Cryptexes" \
         "$TARGET/usr/local/libexec" \
         "$TARGET/Library/LaunchDaemons" "$TARGET/Library/Preferences" \
         "$TARGET/private/var/root/.ssh" "$TARGET/private/var/db/dslocal/nodes/Default/users" \
         "$TARGET/private/tmp" "$TARGET/Users/${IPAD_MACOS_USER:-admin}" "$TARGET/dev"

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
# The kernel only accepts the DriverKit shared cache below /private/preboot/Cryptexes
ln -sfn /System/Volumes/Preboot "$TARGET/private/preboot"

# Stage Cryptex1,AppOS (Safari.app, Web App.app, WebKit/Safari agents)
rsync -aH "$APP_MNT/" "$TARGET/System/Volumes/Preboot/Cryptexes/App/"
# Stage Cryptex1,SystemOS non-DSC runtime (DriverKit DSC, iOSSupport Catalyst frameworks, usr/lib)
if [ "$ATTACHED_SYSOS" -eq 1 ]; then
    rsync -aH --exclude='/System/Library/dyld/*' "$SYSOS_MNT/" "$TARGET/System/Volumes/Preboot/Cryptexes/OS/"
fi
ln -sfn ../../System/Volumes/Preboot/Cryptexes/OS "$TARGET/System/Cryptexes/OS"
ln -sfn ../../System/Volumes/Preboot/Cryptexes/App "$TARGET/System/Cryptexes/App"

# Install arm64e dyld_shared_cache & patch subcaches .01 (OSAtomicFifo+IOSurface) + .05 (IOGPU+IOAccel)
DSC_DIR="$SCRATCH_DIR/dsc_mac_${MB}/${MB}__MacOS"
TARGET_DYLD="$TARGET/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld"
RETAG_CACHE="$SCRATCH_DIR/retagged_g9g12_${IB}"
mkdir -p "$RETAG_CACHE"

if [ ! -f "$DSC_DIR/dyld_shared_cache_arm64e" ]; then
    echo "[*] Extracting macOS 27.3 (${MB}) arm64e dyld_shared_cache..."
    mkdir -p "$SCRATCH_DIR/dsc_mac_${MB}"
    "$IPSW" extract --dyld --dyld-arch arm64e "$MAC_IPSW" -o "$SCRATCH_DIR/dsc_mac_${MB}"
fi
if [ "$MINIMAL_TEST" -eq 1 ]; then
    echo "  [--minimal-test] Copying subcaches .01, .05, & .15 to exercise tools/patch_dsc.py end-to-end..."
    cp "$DSC_DIR/dyld_shared_cache_arm64e" "$TARGET_DYLD/dyld_shared_cache_arm64e"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.01" "$TARGET_DYLD/dyld_shared_cache_arm64e.01"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.05" "$TARGET_DYLD/dyld_shared_cache_arm64e.05"
    cp "$DSC_DIR/dyld_shared_cache_arm64e.15" "$TARGET_DYLD/dyld_shared_cache_arm64e.15"
else
    for f in "$DSC_DIR"/dyld_shared_cache_arm64e*; do
        base="$(basename "$f")"
        [[ "$base" == ._* ]] && continue
        [[ "$base" == *.symbols ]] && continue
        cp "$f" "$TARGET_DYLD/$base"
    done
fi
"$PYTHON" "$REPO/tools/patch_dsc.py" "$TARGET_DYLD" --ref-dsc "$DSC_DIR/dyld_shared_cache_arm64e" --cdhash-out "$RETAG_CACHE/patched_dsc_cdhashes.txt"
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
install -m 755 "$REPO/out/shims/awc_enable" "$TARGET/usr/local/bin/awc_enable"
install -m 755 "$REPO/out/shims/pencil_pair" "$TARGET/usr/local/bin/pencil_pair"
install -m 755 "$REPO/out/shims/pencil_hid_bridge" "$TARGET/usr/local/bin/pencil_hid_bridge"
install -m 755 "$REPO/out/shims/kbd_power" "$TARGET/usr/local/bin/kbd_power"
install -m 755 "$REPO/out/shims/trackpad_bridge" "$TARGET/usr/local/bin/trackpad_bridge"
install -m 755 "$REPO/out/shims/libbt_btsync.dylib" "$TARGET/usr/local/lib/libbt_btsync.dylib"
install -m 755 "$REPO/out/shims/libbtleserver_stub.dylib" "$TARGET/usr/local/lib/libbtleserver_stub.dylib"
if [ -f "$REPO/out/shims/cameracaptured_h10" ]; then
    install -m 755 "$REPO/out/shims/cameracaptured_h10" "$TARGET/usr/local/bin/cameracaptured_h10"
    cp "$REPO/out/shims/cameracaptured_h10" "$TRANSPLANTED_DIR/cameracaptured_h10"
fi
if [ -f "$REPO/out/shims/libAppleCVHWA_ipad.dylib" ]; then
    install -m 755 "$REPO/out/shims/libAppleCVHWA_ipad.dylib" "$TARGET/usr/local/lib/libAppleCVHWA_ipad.dylib"
    cp "$REPO/out/shims/libAppleCVHWA_ipad.dylib" "$TRANSPLANTED_DIR/libAppleCVHWA_ipad.dylib"
fi

VOLUME_LAYOUT="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
CRYPTEX_MODE="${MACOSONIPAD_CRYPTEX:-symlink}"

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

ABSENT_DAEMONS=(
    "$TARGET/usr/libexec/mobileactivationd"
    "$TARGET/System/Library/PrivateFrameworks/MobileActivation.framework/Support/mobactivationd"
)
if [ "$CRYPTEX_MODE" != "native" ]; then
    ABSENT_DAEMONS+=("$TARGET/usr/libexec/cryptexd")
else
    echo "  [*] Native Cryptex mode: preserving stock macOS /usr/libexec/cryptexd"
fi
for d in "${ABSENT_DAEMONS[@]}"; do
    if [ -f "$d" ] && [ ! -f "${d}.orig" ]; then
        mv "$d" "${d}.orig"
        cp "$TARGET/usr/local/libexec/absentd" "$d"
        chmod 755 "$d"
    fi
done

# --- Transplant, uncache (LC_DYLD_CHAINED_FIXUPS), & retag ALL 4 iPadOS 27.3 (${IB}) G9G12 Metal binaries ---
echo "[6/9] Uncaching & retagging iPadOS 27.3 (${IB}) G9G12 Metal GPU stack..."
IPAD_DSC="$SCRATCH_DIR/dsc_ipad_${IB}/${IB}__iPad8,9_10_11_12/dyld_shared_cache_arm64e"
if [ ! -f "$IPAD_DSC" ]; then
    echo "[*] Extracting iPadOS 27.3 (${IB}) arm64e dyld_shared_cache..."
    mkdir -p "$SCRATCH_DIR/dsc_ipad_${IB}"
    "$IPSW" extract --dyld --dyld-arch arm64e "$IPAD_IPSW" -o "$SCRATCH_DIR/dsc_ipad_${IB}"
fi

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
/usr/libexec/PlistBuddy -c "Add :LSMinimumSystemVersion string 27.3" "$A12_DST/Contents/Info.plist" 2>/dev/null || \
    /usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion 27.3" "$A12_DST/Contents/Info.plist"
install -m 755 "$REPO/out/shims/libagxa12_macos_glue.dylib" \
        "$A12_DST/Contents/Frameworks/libagxa12_macos_glue.dylib"
ln -sfn "/System/Library/Extensions/AGXMetalA12.bundle/Contents/Frameworks/libagxa12_macos_glue.dylib" \
        "$TARGET/usr/lib/libagx.dylib"
extract_and_retag "/System/Library/Extensions/AGXMetalA12.bundle/AGXMetalA12" \
                  "AGXMetalA12" "$A12_DST/Contents/MacOS/AGXMetalA12" \
                  --add-dylib "@loader_path/../Frameworks/libagxa12_macos_glue.dylib"
/usr/bin/codesign -f -s - --timestamp=none "$A12_DST"
cp "$A12_DST/Contents/MacOS/AGXMetalA12" "$RETAG_CACHE/AGXMetalA12"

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
#     and retagged BuiltinAudioPlugin.driver + J417 media configs
echo "[6d] Staging H10ISP camera stack, BuiltinAudioPlugin.driver, and J417 media configs..."
extract_and_retag "/System/Library/MediaCapture/H10ISP.mediacapture" \
                  "H10ISP.mediacapture" \
                  "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" \
                  --replace-dylib "/System/Library/PrivateFrameworks/AppleCVHWA.framework/AppleCVHWA=/usr/local/lib/libAppleCVHWA_ipad.dylib" \
                  --weaken-dylib "/System/Library/PrivateFrameworks/JasperDepth.framework/JasperDepth"
/usr/bin/codesign -f -s - --timestamp=none "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" >/dev/null 2>&1
cp "$TARGET/System/Library/MediaCapture/H10ISP.mediacapture" "$TRANSPLANTED_DIR/H10ISP.mediacapture"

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

if [ ! -f "$TRANSPLANTED_DIR/applecamerad.ipad" ] && [ -f "$IPAD_MNT/usr/libexec/applecamerad" ]; then
    CAM_TMP="$(mktemp -d)"
    cp "$IPAD_MNT/usr/libexec/applecamerad" "$CAM_TMP/applecamerad"
    codesign -d --entitlements ":-" "$CAM_TMP/applecamerad" > "$CAM_TMP/ent.plist" 2>/dev/null || true
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" -o "$TRANSPLANTED_DIR/applecamerad.ipad" "$CAM_TMP/applecamerad"
    if [ -s "$CAM_TMP/ent.plist" ]; then
        /usr/bin/codesign -f -s - --timestamp=none --entitlements "$CAM_TMP/ent.plist" "$TRANSPLANTED_DIR/applecamerad.ipad" >/dev/null 2>&1
    else
        /usr/bin/codesign -f -s - --timestamp=none "$TRANSPLANTED_DIR/applecamerad.ipad" >/dev/null 2>&1
    fi
    rm -rf "$CAM_TMP"
fi
if [ -f "$TRANSPLANTED_DIR/applecamerad.ipad" ]; then
    install -m 755 "$TRANSPLANTED_DIR/applecamerad.ipad" "$TARGET/usr/local/bin/applecamerad.ipad"
fi

if [ -d "$IPAD_MNT/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver" ]; then
    BAP_DST="$TARGET/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver"
    rm -rf "$BAP_DST"
    mkdir -p "$BAP_DST/Contents/MacOS"
    cp "$IPAD_MNT/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver/Info.plist" "$BAP_DST/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleSupportedPlatforms:0 MacOSX" "$BAP_DST/Contents/Info.plist" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Set :DTPlatformName macosx" "$BAP_DST/Contents/Info.plist" 2>/dev/null || true
    if [ ! -f "$TRANSPLANTED_DIR/BuiltinAudioPlugin" ]; then
        BAP_TMP="$(mktemp -d)"
        cp "$IPAD_MNT/System/Library/Audio/Plug-Ins/HAL/BuiltinAudioPlugin.driver/BuiltinAudioPlugin" "$BAP_TMP/BuiltinAudioPlugin"
        "$PYTHON" "$REPO/tools/retag_macos_macho.py" -o "$TRANSPLANTED_DIR/BuiltinAudioPlugin" "$BAP_TMP/BuiltinAudioPlugin"
        rm -rf "$BAP_TMP"
    fi
    install -m 755 "$TRANSPLANTED_DIR/BuiltinAudioPlugin" "$BAP_DST/Contents/MacOS/BuiltinAudioPlugin"
    /usr/bin/codesign -f -s - --timestamp=none "$BAP_DST" >/dev/null 2>&1
    cp "$BAP_DST/Contents/MacOS/BuiltinAudioPlugin" "$TRANSPLANTED_DIR/BuiltinAudioPlugin"
fi

"$PYTHON" "$REPO/tools/patch_media_configs.py" \
    --target "$TARGET" \
    --ipad-root "$IPAD_MNT" \
    --transplanted-dir "$TRANSPLANTED_DIR"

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
cat > "$PBT_DST/Contents/Info.plist" <<'PLIST'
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
  <key>LSMinimumSystemVersion</key><string>27.3</string>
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
cat > "$OOBP_DST/Contents/Info.plist" <<'PLIST'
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
  <key>LSMinimumSystemVersion</key><string>27.3</string>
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
cat > "$BLEP_DST/Contents/Info.plist" <<'PLIST'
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
  <key>LSMinimumSystemVersion</key><string>27.3</string>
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
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" \
        --replace-dylib "/System/Library/PrivateFrameworks/AssistantServices.framework/AssistantServices=/System/Library/PrivateFrameworks/AssistantServices.framework/Versions/A/AssistantServices" \
        --replace-dylib "/System/Library/PrivateFrameworks/CoreAccessories.framework/CoreAccessories=/System/Library/PrivateFrameworks/CoreAccessories.framework/Versions/A/CoreAccessories" \
        --replace-dylib "/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth=/System/Library/Frameworks/CoreBluetooth.framework/Versions/A/CoreBluetooth" \
        --replace-dylib "/System/Library/PrivateFrameworks/CoreUARP.framework/CoreUARP=/System/Library/PrivateFrameworks/CoreUARP.framework/Versions/A/CoreUARP" \
        --replace-dylib "/System/Library/PrivateFrameworks/HID.framework/HID=/System/Library/PrivateFrameworks/HID.framework/Versions/A/HID" \
        --replace-dylib "/System/Library/PrivateFrameworks/UARPKit.framework/UARPKit=/System/Library/PrivateFrameworks/UARPKit.framework/Versions/A/UARPKit" \
        --replace-dylib "/System/Library/PrivateFrameworks/IAPAuthentication.framework/IAPAuthentication=/System/Library/PrivateFrameworks/MFiAuthentication.framework/Versions/A/MFiAuthentication" \
        --replace-dylib "/System/Library/PrivateFrameworks/BulletinBoard.framework/BulletinBoard=/usr/local/lib/libbtleserver_stub.dylib" \
        --replace-dylib "/System/Library/PrivateFrameworks/MediaExperience.framework/MediaExperience=/usr/local/lib/libbtleserver_stub.dylib" \
        --replace-dylib "/System/Library/PrivateFrameworks/StudyLog.framework/StudyLog=/usr/local/lib/libbtleserver_stub.dylib" \
        --replace-dylib "/System/Library/PrivateFrameworks/VisualVoicemail.framework/VisualVoicemail=/usr/local/lib/libbtleserver_stub.dylib" \
        -o "$TARGET/usr/sbin/BTLEServer" "$IPAD_MNT/usr/sbin/BTLEServer"
    if [ -s "$BTLES_ENT" ]; then
        /usr/bin/codesign -f -s - --timestamp=none -i com.apple.BTLEServer --entitlements "$BTLES_ENT" "$TARGET/usr/sbin/BTLEServer" >/dev/null 2>&1
    else
        /usr/bin/codesign -f -s - --timestamp=none -i com.apple.BTLEServer "$TARGET/usr/sbin/BTLEServer" >/dev/null 2>&1
    fi
    rm -f "$BTLES_ENT"
    chmod 755 "$TARGET/usr/sbin/BTLEServer"
    cp "$TARGET/usr/sbin/BTLEServer" "$TRANSPLANTED_DIR/BTLEServer.ipad"
fi

# Inject libbt_btsync.dylib into com.apple.bluetoothd.plist (preserves untouched /usr/sbin/bluetoothd cdhash)
BTD_PLIST="$TARGET/System/Library/LaunchDaemons/com.apple.bluetoothd.plist"
if [ -f "$BTD_PLIST" ]; then
    /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables dict" "$BTD_PLIST" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Set :EnvironmentVariables:DYLD_INSERT_LIBRARIES /usr/local/lib/libbt_btsync.dylib" "$BTD_PLIST" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Add :EnvironmentVariables:DYLD_INSERT_LIBRARIES string /usr/local/lib/libbt_btsync.dylib" "$BTD_PLIST"
fi

# Stage retagged iPadOS Apple Pencil HID plugins (DM service plugin + session filters)
stage_ipad_hid_plugin() {
    local rel_sub="$1" name="$2"
    local src_dir="$IPAD_MNT/System/Library/HIDPlugins/$rel_sub/${name}.plugin"
    local dst_dir="$TARGET/System/Library/HIDPlugins/$rel_sub/${name}.plugin"
    [ -f "$src_dir/$name" ] || return 0
    rm -rf "$dst_dir"
    mkdir -p "$dst_dir/Contents/MacOS"
    "$PYTHON" "$REPO/tools/retag_macos_macho.py" -o "$dst_dir/Contents/MacOS/$name" "$src_dir/$name"
    cp "$src_dir/Info.plist" "$dst_dir/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Delete :CFBundleSupportedPlatforms" "$dst_dir/Contents/Info.plist" 2>/dev/null || true
    /usr/libexec/PlistBuddy -c "Add :CFBundleSupportedPlatforms array" "$dst_dir/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Add :CFBundleSupportedPlatforms:0 string MacOSX" "$dst_dir/Contents/Info.plist"
    if [ "$name" = "ApplePencilDMServicePlugin" ]; then
        # Bypass iOS-only guard branch (tbz w0, #0, +0xb4 -> tbz w0, #0, +0xffcc) when binding Pencil DM service on macOS
        "$PYTHON" - "$dst_dir/Contents/MacOS/$name" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
b = bytearray(p.read_bytes())
if len(b) > 0x4a24 and b[0x4a20:0x4a24] == bytes.fromhex("a0050036"):
    b[0x4a20:0x4a24] = bytes.fromhex("60fe0736")
    p.write_bytes(b)
PY
    fi
    /usr/bin/codesign -f -s - --timestamp=none "$dst_dir/Contents/MacOS/$name" >/dev/null 2>&1
    cp "$dst_dir/Contents/MacOS/$name" "$TRANSPLANTED_DIR/$name"
}
stage_ipad_hid_plugin "ServicePlugins" "ApplePencilDMServicePlugin"
stage_ipad_hid_plugin "SessionFilters" "ApplePencilSessionFilter"
stage_ipad_hid_plugin "SessionFilters" "SyncAgentMultitouchSessionFilter"

# --- Transplant 24C69 BCM4378B1 DriverKit-AppleBCMWLAN.dext, Wi-Fi & Bluetooth firmware ---
echo "[7/9] Transplanting 24C69 BCM4378B1 DriverKit-AppleBCMWLAN.dext, Wi-Fi & Bluetooth firmware..."
IPAD_WLAN_DEXT="$IPAD_MNT/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"
MAC_WLAN_DEXT="$TARGET/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"

if [ -d "$IPAD_WLAN_DEXT" ]; then
    # Use Apple-signed iPadOS 24C69 DriverKit-AppleBCMWLAN.dext (exact ABI match for 24C69 AppleOLYHAL kext,
    # trusted via merged 24C69 Static TrustCache in trustcache.img4)
    rm -rf "$MAC_WLAN_DEXT"
    rsync -aH "$IPAD_WLAN_DEXT/" "$MAC_WLAN_DEXT/"
    # The iPadOS dext posts the iPadOS layout of apple80211_lqm_event_data, but the DriverKit cache is the
    # macOS one: without this patch every Wi-Fi link is dropped after 60 s ("missed beacons timeout").
    "$PYTHON" "$REPO/tools/patch_wlan_dext.py" "$IPAD_WLAN_DEXT/com.apple.DriverKit-AppleBCMWLAN" \
        -o "$TRANSPLANTED_DIR/com.apple.DriverKit-AppleBCMWLAN"
    install -m 755 "$TRANSPLANTED_DIR/com.apple.DriverKit-AppleBCMWLAN" "$MAC_WLAN_DEXT/com.apple.DriverKit-AppleBCMWLAN"
fi
for rev in C-4378__s-B0 C-4378__s-B1; do
    if [ -d "$IPAD_WLAN_DEXT/Firmware/$rev" ]; then
        rsync -aH "$IPAD_WLAN_DEXT/Firmware/$rev/" "$TARGET/usr/share/firmware/wifi/$rev/"
    fi
done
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
if [ -f "$RETAG_CACHE/BlueTool.ipad" ]; then
    install -m 755 "$RETAG_CACHE/BlueTool.ipad" "$TARGET/usr/local/bin/BlueTool.ipad"
    cat > "$TARGET/Library/LaunchDaemons/com.macosonipad.bluetool.plist" <<'BT_PLIST'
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
    chmod 644 "$TARGET/Library/LaunchDaemons/com.macosonipad.bluetool.plist"
    maybe_chown root:wheel "$TARGET/Library/LaunchDaemons/com.macosonipad.bluetool.plist"
fi

# Transplant 24C65 A12Z board audio DSP tunings (J417/J418 11" & J420/J421 12.9") for AppleHawkingAudio
if [ -d "$IPAD_MNT/Library/Audio/Tunings" ]; then
    mkdir -p "$TARGET/Library/Audio/Tunings"
    for bd in J417 J418 J420 J421; do
        if [ -d "$IPAD_MNT/Library/Audio/Tunings/$bd" ]; then
            rsync -aH "$IPAD_MNT/Library/Audio/Tunings/$bd/" "$TARGET/Library/Audio/Tunings/$bd/"
        fi
    done
fi
if [ -d "$IPAD_MNT/System/Library/Audio/Tunings" ]; then
    mkdir -p "$TARGET/System/Library/Audio/Tunings"
    for bd in J417 J418 J420 J421; do
        if [ -d "$IPAD_MNT/System/Library/Audio/Tunings/$bd" ]; then
            rsync -aH "$IPAD_MNT/System/Library/Audio/Tunings/$bd/" "$TARGET/System/Library/Audio/Tunings/$bd/"
        fi
    done
fi
# Native macOS Sandbox.kext blocks coreaudiod from reading /Library/Audio/Tunings (referenced by
# iPadOS J417 VAD propstrips); permit it in com.apple.audio.coreaudiod.sb so MacAudio speakers/mic work.
COREAUDIOD_SB="$TARGET/System/Library/Sandbox/Profiles/com.apple.audio.coreaudiod.sb"
if [ -f "$COREAUDIOD_SB" ] && ! grep -q '/Library/Audio/Tunings' "$COREAUDIOD_SB"; then
    sed -i '' 's|(subpath "/Library/Audio/Plug-Ins/HAL")|(subpath "/Library/Audio/Plug-Ins/HAL")\
	(subpath "/Library/Audio/Tunings")|' "$COREAUDIOD_SB"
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
    # Other services in this plist already use HideUntilCheckIn on 27.3, so check this key only.
    WS_PLIST="$TARGET/System/Library/LaunchDaemons/com.apple.WindowServer.plist"
    WS_KEY=":MachServices:com.apple.iohideventsystem:HideUntilCheckIn"
    /usr/libexec/PlistBuddy -c "Set $WS_KEY true" "$WS_PLIST" 2>/dev/null || \
        /usr/libexec/PlistBuddy -c "Add $WS_KEY bool true" "$WS_PLIST"
fi

# Allow kernelmanagerd to load on iPad DT (needed for DriverKit Wi-Fi com.apple.DriverKit-AppleBCMWLAN.dext)
if [ -f "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist" ] && \
   grep -q 'LimitLoadToHardware' "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist"; then
    awk '/<key>LimitLoadToHardware<\/key>/{skip=1; next} skip && /<\/dict>/{skip=0; next} !skip{print}' \
        "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist" > "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist.tmp"
    mv "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist.tmp" "$TARGET/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist"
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
fi

# Skip SetupAssistant, stage default admin account + auto-login + SSH drop-in
"$PYTHON" "$REPO/tools/stage_account.py" "$TARGET" \
    --username "${IPAD_MACOS_USER:-admin}" \
    --full-name "${IPAD_MACOS_FULLNAME:-iPad Admin}" \
    --password "${IPAD_MACOS_PASSWORD:-ipad}"

# Pre-enable SSH and disable hardware-absent / watchdog-risk Mac daemons
touch "$TARGET/private/var/db/.AppleSetupDone"
# Also skip user-level Setup Assistant Mini-Buddy (otherwise it draws a white scrim over the desktop on first login)
STAGE_USER="${IPAD_MACOS_USER:-admin}"
STAGE_PREFS="$TARGET/Users/$STAGE_USER/Library/Preferences"
mkdir -p "$STAGE_PREFS"
MACOS_PROD_VER=$(/usr/libexec/PlistBuddy -c "Print :ProductVersion" "$TARGET/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null || echo "27.3")
MACOS_BUILD_VER=$(/usr/libexec/PlistBuddy -c "Print :ProductBuildVersion" "$TARGET/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null || echo "26C62")
cat > "$STAGE_PREFS/com.apple.SetupAssistant.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>DidSeeCloudSetup</key><true/>
    <key>DidSeeSiriSetup</key><true/>
    <key>DidSeePrivacy</key><true/>
    <key>DidSeeTouchIDSetup</key><true/>
    <key>DidSeeTrueTonePrivacy</key><true/>
    <key>DidSeeScreenTime</key><true/>
    <key>DidSeeAppearanceSetup</key><true/>
    <key>DidSeeActivationLock</key><true/>
    <key>DidSeeAccessibility</key><true/>
    <key>DidSeeIntelligence</key><true/>
    <key>DidSeeAppleIntelligence</key><true/>
    <key>DidSeeSyncSetup</key><true/>
    <key>DidSeeSyncSetup2</key><true/>
    <key>DidSeeAppStore</key><true/>
    <key>DidSeeLockdownMode</key><true/>
    <key>DidSeeTermsOfAddress</key><true/>
    <key>DidSeeiCloudLoginForStorageServices</key><true/>
    <key>MiniBuddyLaunchedPostMigration</key><true/>
    <key>MiniBuddyShouldLaunchToResumeSetup</key><false/>
    <key>RunNonInteractive</key><true/>
    <key>GestureMovieSeen</key><string>none</string>
    <key>LastSeenCloudProductVersion</key><string>${MACOS_PROD_VER}</string>
    <key>LastSeenSyncProductVersion</key><string>${MACOS_PROD_VER}</string>
    <key>LastSeenBuddyBuildVersion</key><string>${MACOS_BUILD_VER}</string>
</dict>
</plist>
PLIST
plutil -convert binary1 "$STAGE_PREFS/com.apple.SetupAssistant.plist" 2>/dev/null || true
maybe_chown 501:20 "$STAGE_PREFS" "$STAGE_PREFS/com.apple.SetupAssistant.plist"
chmod 600 "$STAGE_PREFS/com.apple.SetupAssistant.plist"
# Ensure user-level com.apple.loginwindow.plist never triggers MiniBuddyLaunch
if [ -f "$STAGE_PREFS/com.apple.loginwindow.plist" ]; then
    /usr/libexec/PlistBuddy -c "Delete :MiniBuddyLaunch" "$STAGE_PREFS/com.apple.loginwindow.plist" 2>/dev/null || true
fi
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

# Enable macOS native Accessibility Keyboard (AssistiveControlType=2) as the on-screen keyboard
if [ ! -f "$STAGE_PREFS/com.apple.universalaccess.plist" ]; then
    cat > "$STAGE_PREFS/com.apple.universalaccess.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>AssistiveControlType</key><integer>2</integer>
    <key>virtualKeyboardEnabledByAccessibility</key><true/>
    <key>virtualKeyboardOnOff</key><true/>
</dict>
</plist>
PLIST
    plutil -convert binary1 "$STAGE_PREFS/com.apple.universalaccess.plist" 2>/dev/null || true
    maybe_chown 501:20 "$STAGE_PREFS/com.apple.universalaccess.plist"
    chmod 600 "$STAGE_PREFS/com.apple.universalaccess.plist"
fi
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
[ -n "$SSID" ] || exit 0
/usr/bin/pmset -a displaysleep 0 sleep 0 >/dev/null 2>&1 || true
while true; do
  IP=$(/sbin/ifconfig en0 2>/dev/null | /usr/bin/awk '/inet /{print $2; exit}')
  if [ -z "$IP" ]; then
    /usr/bin/osascript -l JavaScript -e "
      ObjC.import(\"CoreWLAN\");
      var i = \$.CWWiFiClient.sharedWiFiClient.interface;
      var e = Ref();
      if (!i.powerOn) i.setPowerError(true, e);
      var n = i.scanForNetworksWithNameError(\"$SSID\", e);
      if (n && n.count > 0) i.associateToNetworkPasswordError(n.anyObject, \"$PASS\", e);
    " >/dev/null 2>&1 || true
    /usr/sbin/ipconfig set en0 DHCP >/dev/null 2>&1 || true
  fi
  sleep 15
done
WIFI_SH
chmod 755 "$TARGET/usr/local/libexec/macosonipad-wifi-keepalive.sh"
maybe_chown root:wheel "$TARGET/usr/local/libexec/macosonipad-wifi-keepalive.sh"
cat > "$TARGET/Library/LaunchDaemons/com.macosonipad.wifi.plist" <<'WIFI_PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.macosonipad.wifi</string>
    <key>ProgramArguments</key>
    <array><string>/usr/local/libexec/macosonipad-wifi-keepalive.sh</string></array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
</dict>
</plist>
WIFI_PLIST
chmod 644 "$TARGET/Library/LaunchDaemons/com.macosonipad.wifi.plist"
maybe_chown root:wheel "$TARGET/Library/LaunchDaemons/com.macosonipad.wifi.plist"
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
    <!-- Disable watchdog / update / absent-hardware Mac daemons to prevent boot stalls/panics -->
    <key>com.apple.watchdogd</key>
    <true/>
    <key>com.apple.clocksyncd</key>
    <true/>
    <key>com.apple.softwareupdated</key>
    <true/>
    <key>com.apple.mobile.softwareupdated</key>
    <true/>
    <key>com.apple.bridgeOSUpdateProxy</key>
    <true/>
    <key>com.apple.security.cryptexd</key>
    <true/>
    <key>com.apple.mobileactivationd</key>
    <true/>
    <key>com.apple.touchbarserver</key>
    <true/>
    <key>com.apple.remoted</key>
    <true/>
    <key>com.apple.xartstorageremoted</key>
    <true/>
    <key>com.apple.biometrickitd</key>
    <true/>
    <key>com.apple.findmymacd</key>
    <true/>
    <key>com.apple.findmymacmessenger</key>
    <true/>
    <key>com.apple.icloud.findmydeviced</key>
    <true/>
    <key>com.apple.findmy.findmybeaconingd</key>
    <true/>
    <key>com.apple.DumpPanicRecoveryOS</key>
    <true/>
    <key>com.apple.devicerecoveryd</key>
    <true/>
    <key>com.apple.security.FDERecoveryAgent</key>
    <true/>
    <key>com.apple.endpointsecurity.endpointsecurityd</key>
    <true/>
    <!-- Suppresses erroneous "Your Mac has been updated to 27.3" banner on every boot
         (softwareupdated is disabled) -->
    <key>com.apple.SoftwareUpdateNotificationManager</key>
    <true/>
    <!-- Leaves com.apple.OSIntelligence.charging (managed=1) unchecked-in on iPad8,9,
         deadlocking dasd systemBudgetManagement and hanging Photos/photolibraryd/etc. -->
    <key>com.apple.ospredictiond</key>
    <true/>
    <!-- Requires EndpointSecurity (disabled above + es_disable=1); exit-1 crash-loops without it -->
    <key>com.apple.security.xprotectd</key>
    <true/>
    <!-- Aborts at every start (no system volume length in the port). Each start holds up all
         NSURLSession users that ask for the SSO configuration, Apple Account sign-in included -->
    <key>com.apple.AppSSODaemon</key>
    <true/>
</dict>
</plist>
PLIST

if [ "$VOLUME_LAYOUT" != "split" ]; then
    # mds aborts on single-volume layout (no separate System/Data volumes).
    # While launchd holds their Mach ports open during SIGABRT throttling, sync XPC calls
    # (Finder MDQueryExecute, TextEdit, Preview, Safari SOAuthorizationCoordinator) hang.
    for _single_svc in \
        com.apple.metadata.mds com.apple.metadata.mds.index com.apple.metadata.mds.scan \
        com.apple.metadata.mds.spindump com.apple.metadata.mds.stores; do
        /usr/libexec/PlistBuddy -c "Add :${_single_svc} bool true" "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist" 2>/dev/null || \
            /usr/libexec/PlistBuddy -c "Set :${_single_svc} true" "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist"
    done
fi

# Stage persistent root SBU UART shell (/bin/dash -i on /dev/console) via BTM LaunchDaemons
# (macOS 27.3 launchd auto-bootstraps /private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons;
# /bin/dash is Apple-signed and makes zero getpwuid/opendirectoryd calls before interactive prompt)
BTM_LD_DIR="$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons"
mkdir -p "$BTM_LD_DIR"

# Stands in for biometrickitd, which is disabled above, so that coreauthd stops looking for it (shims/no_biometrics.c)
[ -x "$REPO/out/shims/no_biometrics" ] || make -C "$REPO/shims" all
install -m 755 "$REPO/out/shims/no_biometrics" "$TARGET/usr/local/libexec/no-biometrics"
cat > "$BTM_LD_DIR/com.macosonipad.no-biometrics.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.no-biometrics</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/libexec/no-biometrics</string>
    </array>
    <key>MachServices</key>
    <dict>
        <key>com.apple.biometrickitd</key>
        <true/>
    </dict>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$TARGET/usr/local/libexec/no-biometrics" "$BTM_LD_DIR/com.macosonipad.no-biometrics.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.no-biometrics.plist"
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

# Stage Day-1 audio default switcher (selects real CS35L91 quad speakers & Hawking studio mics over Loopback)
cat > "$BTM_LD_DIR/com.macosonipad.audio.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.audio</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>sleep 8; /usr/local/bin/set_default_audio &gt;/dev/null 2&gt;&amp;1 || true</string>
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
    cat > "$BTM_LD_DIR/com.macosonipad.applecamerad.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.applecamerad</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/applecamerad.ipad</string>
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

# Stage Volume Up + Power screenshot daemon (disabled during hardware bringup: v2's early-boot
# IOHIDEventSystemClientCopyServices call can trip a TCC NULL deref in WindowServer before tccd
# is ready; re-enable after bringup once startup is gated on tccd).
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

# Stage HID parameter defaults (iPadOS IOHIDFamily omits legacy IOHIDSystem, so
# WindowServer leaves HIDMouseAcceleration, HIDMouseScrollAcceleration, and HIDClickTime NULL at boot)
cat > "$BTM_LD_DIR/com.macosonipad.hid-accel.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.hid-accel</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>i=0; while [ "$i" -lt 120 ]; do if pgrep -q -x WindowServer &amp;&amp; /usr/bin/hidutil property --set '{"HIDMouseAcceleration":45056,"HIDMouseScrollAcceleration":20480,"HIDClickTime":500000000}' &gt;/dev/null 2&gt;&amp;1; then exit 0; fi; i=$((i+1)); sleep 0.5; done; exit 0</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.hid-accel.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.hid-accel.plist"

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
        <string>/bin/sh</string>
        <string>-c</string>
        <string>i=0; while [ "$i" -lt 300 ]; do if pgrep -q -x WindowServer &amp;&amp; /usr/local/bin/mt_probe --touch-mode 0 2&gt;/dev/null | grep -q "InputDetectionMode=0 -&gt; 1"; then exit 0; fi; i=$((i+1)); sleep 0.2; done; exit 0</string>
    </array>
    <key>RunAtLoad</key>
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

# Stage Apple Pencil 2 virtual HID Pen bridge (Z2 0x0D:0x20 + BLE Force 0xFF00:0x11 -> standard HID Pen)
cat > "$BTM_LD_DIR/com.macosonipad.pencil-bridge.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.pencil-bridge</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/pencil_hid_bridge</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/pencil_hid_bridge.log</string>
</dict>
</plist>
PLIST
maybe_chown root:wheel "$BTM_LD_DIR/com.macosonipad.pencil-bridge.plist"
chmod 644 "$BTM_LD_DIR/com.macosonipad.pencil-bridge.plist"

# Expose /usr/standalone/firmware under /System/Volumes/iSCPreboot/<UUID>/boot/<SHA384(IM4M)>
# so aidearlyboot finds personalized FUD/Multitouch.img4 via /chosen/boot-objects-path.
if [ -f "${APTICKET:-}" ]; then
    BMH="$("$PYTHON" -c 'import hashlib,sys; print(hashlib.sha384(open(sys.argv[1],"rb").read()).hexdigest().upper())' "$APTICKET")"
    ISCPREBOOT_BOOT="$TARGET/System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07/boot/$BMH/usr/standalone"
    mkdir -p "$ISCPREBOOT_BOOT" "$TARGET/usr/standalone/firmware/FUD"
    ln -sfn /usr/standalone/firmware "$ISCPREBOOT_BOOT/firmware"
    # Touch controller firmware, without it the touchscreen stays dead
    MT_NAME="$(unzip -Z1 "$IPAD_IPSW" | grep -i "^Firmware/${BOARD}_Multitouch\.im4p$" || true)"
    if [ -n "$MT_NAME" ]; then
        MT_TMP="$(mktemp -d)"
        unzip -oqj "$IPAD_IPSW" "$MT_NAME" -d "$MT_TMP"
        "$IPSW" img4 create --im4p "$MT_TMP/$(basename "$MT_NAME")" --im4m "$APTICKET" \
            --output "$TARGET/usr/standalone/firmware/FUD/Multitouch.img4" >/dev/null
        rm -rf "$MT_TMP"
    else
        echo "  WARNING: no Multitouch firmware for $BOARD in $(basename "$IPAD_IPSW"), touch will not work"
    fi
else
    echo "  WARNING: no APTicket yet, staging without touch firmware. Fetch the ticket and stage again."
fi

# Copy host SSH public key (if present) for passwordless root SSH on Day 1
for pub in "$HOME/.ssh/id_ed25519.pub" "$HOME/.ssh/id_rsa.pub"; do
    if [ -f "$pub" ]; then
        cp "$pub" "$TARGET/private/var/root/.ssh/authorized_keys"
        chmod 700 "$TARGET/private/var/root/.ssh"
        chmod 600 "$TARGET/private/var/root/.ssh/authorized_keys"
        break
    fi
done

# Stage real iPadOS 27.3 UIKeyboard host (iPadKeyboard.app) + Magic Keyboard Touch LaunchAgent + Zero-Config TCC Daemon
if [ -d "$REPO/keyboard" ]; then
    make -C "$REPO/keyboard" SCRATCH_DIR="$SCRATCH_DIR" all >/dev/null
    mkdir -p "$TARGET/Applications" "$TARGET/Library/LaunchAgents" "$TARGET/Library/LaunchDaemons" "$TARGET/usr/local/libexec"
    rsync -a --delete "$REPO/out/keyboard/iPadKeyboard.app/" "$TARGET/Applications/iPadKeyboard.app/"
    # Ensure exact 24C69 KBLayouts .dat files from the mounted iPadOS DMG are bundled inside the app
    NEED_KB_RESIGN=0
    for kbd in KBLayouts_iPad.dat KBLayouts_Dynamic.dat; do
        SRC_KBD="$IPAD_MNT/System/Library/PrivateFrameworks/TextInputUI.framework/$kbd"
        DST_KBD="$TARGET/Applications/iPadKeyboard.app/Contents/Resources/$kbd"
        if [ -f "$SRC_KBD" ] && ! cmp -s "$SRC_KBD" "$DST_KBD" 2>/dev/null; then
            cp "$SRC_KBD" "$DST_KBD"
            NEED_KB_RESIGN=1
        fi
    done
    if [ "$NEED_KB_RESIGN" -eq 1 ]; then
        /usr/bin/codesign -f -s - --timestamp=none "$TARGET/Applications/iPadKeyboard.app" >/dev/null 2>&1
    fi

    # User LaunchAgent: Apple Magic Keyboard (MJLX4) layout by default, touch-triggered, full-width, smart Return dismiss.
    # Launched via `/usr/bin/open -W` so RunningBoard/FuseBoard always registers the Mac Catalyst UIKit scene cleanly!
    cat > "$TARGET/Library/LaunchAgents/com.macosonipad.ipadkeyboard.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.ipadkeyboard</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/open</string>
        <string>-W</string>
        <string>/Applications/iPadKeyboard.app</string>
        <string>--args</string>
        <string>--trigger=touch</string>
        <string>--width=full</string>
        <string>--layout=magic</string>
        <string>--return-dismiss=smart</string>
    </array>
    <key>RunAtLoad</key>
    <false/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$TARGET/Library/LaunchAgents/com.macosonipad.ipadkeyboard.plist"
    chmod 644 "$TARGET/Library/LaunchAgents/com.macosonipad.ipadkeyboard.plist"

    # Zero-Config TCC Pre-Authorization LaunchDaemon (grants Accessibility, PostEvent, ListenEvent
    # automatically on boot so the user NEVER has to open System Settings -> Privacy & Security!)
    cat > "$TARGET/usr/local/libexec/macosonipad-grant-keyboard-tcc.sh" <<'TCCSH'
#!/bin/sh
# Pre-authorize iPadKeyboard.app for Accessibility, PostEvent, and ListenEvent in system TCC.db
# so touch-triggered keyboard, multi-language input, and Emoji work out-of-the-box on Day 1.
set -eu
TCC_DB="/Library/Application Support/com.apple.TCC/TCC.db"
BUNDLE_ID="com.macosonipad.ipadkeyboard"
BIN_PATH="/Applications/iPadKeyboard.app/Contents/MacOS/iPadKeyboard"

# Wait up to 30s on first boot for tccd to initialize system TCC.db
i=0
while [ ! -f "$TCC_DB" ] && [ "$i" -lt 30 ]; do
    sleep 1
    i=$((i + 1))
done
[ -f "$TCC_DB" ] || exit 0

NOW="$(date +%s)"
CHANGED=0
for SVC in kTCCServiceAccessibility kTCCServicePostEvent kTCCServiceListenEvent; do
    for ENTRY in "${BUNDLE_ID}:0" "${BIN_PATH}:1"; do
        CLIENT="${ENTRY%:*}"
        CTYPE="${ENTRY#*:}"
        CUR="$(/usr/bin/sqlite3 "$TCC_DB" "SELECT auth_value FROM access WHERE service='${SVC}' AND client='${CLIENT}' AND client_type=${CTYPE} LIMIT 1;" 2>/dev/null || true)"
        if [ "$CUR" != "2" ]; then
            /usr/bin/sqlite3 "$TCC_DB" "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags, last_modified) VALUES ('${SVC}', '${CLIENT}', ${CTYPE}, 2, 4, 1, 0, ${NOW});" 2>/dev/null || true
            CHANGED=1
        fi
    done
done

if [ "$CHANGED" -eq 1 ]; then
    /usr/bin/killall -HUP tccd 2>/dev/null || true
fi
TCCSH
    chmod 755 "$TARGET/usr/local/libexec/macosonipad-grant-keyboard-tcc.sh"
    maybe_chown root:wheel "$TARGET/usr/local/libexec/macosonipad-grant-keyboard-tcc.sh"

    cat > "$TARGET/Library/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.ipadkeyboard-tcc</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/libexec/macosonipad-grant-keyboard-tcc.sh</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
PLIST
    maybe_chown root:wheel "$TARGET/Library/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist"
    chmod 644 "$TARGET/Library/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist"
    mkdir -p "$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons"
    cp "$TARGET/Library/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist" \
       "$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist"
    maybe_chown root:wheel "$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist"
    chmod 644 "$TARGET/private/var/db/ManagedConfigurationFiles/BackgroundTaskServices/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist"
fi

# Strip any stray AppleDouble (._*) files that can trigger -67014 unsealed bundle code-signing errors
find "$TARGET" -maxdepth 1 -name '._*' -delete 2>/dev/null || true
find "$TARGET/System" "$TARGET/Library" "$TARGET/Applications" "$TARGET/usr" -name '._*' -delete 2>/dev/null || true

# Match stock macOS UF_HIDDEN flags so Finder hides UNIX root directories and
# avoids duplicate Safari.app / System Information.app aliases in /Applications.
for _hp in \
    ".vol" "Volumes" "bin" "cores" "dev" "etc" "home" "opt" "pkg" "private" "sbin" "tmp" "usr" "var" \
    "Applications/Safari.app" "Applications/Utilities/System Information.app"; do
    if [ -e "$TARGET/$_hp" ] || [ -L "$TARGET/$_hp" ]; then
        chflags -h hidden "$TARGET/$_hp" 2>/dev/null || true
    fi
done

echo "[9/9] Verifying staged artifacts on $TARGET (zero DYLD_INSERT_LIBRARIES)..."
for check in \
    "$TARGET/sbin/launchd" \
    "$TARGET/usr/local/libexec/absentd" \
    "$TARGET/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util" \
    "$TARGET/System/Library/Extensions/AGXMetalA12.bundle/Contents/MacOS/AGXMetalA12" \
    "$TARGET/System/Library/Extensions/AGXMetalA12.bundle/Contents/Frameworks/libagxa12_macos_glue.dylib" \
    "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" \
    "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/agxa_compiler_hash" \
    "$TARGET/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/Firmware/C-4378__s-B0/mulana.trx" \
    "$TARGET/System/Cryptexes/App/System/Applications/Safari.app/Contents/Info.plist" \
    "$TARGET/System/Cryptexes/OS/System/DriverKit/System/Library/dyld/dyld_shared_cache_arm64e" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e.01" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e.05" \
    "$TARGET/System/Library/dyld/dyld_shared_cache_arm64e.15" \
    "$TARGET/System/Library/Sandbox/Profiles/com.apple.audio.coreaudiod.sb" \
    "$TARGET/Applications/iPadKeyboard.app/Contents/MacOS/iPadKeyboard" \
    "$TARGET/Applications/iPadKeyboard.app/Contents/Resources/KBLayouts_iPad.dat" \
    "$TARGET/Library/LaunchAgents/com.macosonipad.ipadkeyboard.plist" \
    "$TARGET/usr/local/libexec/macosonipad-grant-keyboard-tcc.sh" \
    "$TARGET/Library/LaunchDaemons/com.macosonipad.ipadkeyboard-tcc.plist" \
    "$TARGET/private/var/db/com.apple.xpc.launchd/disabled.plist" \
    "$TARGET/private/var/db/dslocal/nodes/Default/users/${IPAD_MACOS_USER:-admin}.plist" \
    "$TARGET/private/etc/kcpassword" \
    "$TARGET/Library/Preferences/com.apple.loginwindow.plist" \
    "$TARGET/private/var/log/com.apple.xpc.launchd" \
    "$TARGET/private/var/run"; do
    [ -e "$check" ] || { echo "VERIFY FAILED: missing $check" >&2; exit 1; }
done
if ! grep -q '/Library/Audio/Tunings' "$TARGET/System/Library/Sandbox/Profiles/com.apple.audio.coreaudiod.sb"; then
    echo "VERIFY FAILED: com.apple.audio.coreaudiod.sb missing /Library/Audio/Tunings sandbox rule!" >&2
    exit 1
fi
if [ -e "$TARGET/usr/local/lib/libmacos_compat.dylib" ] || [ -e "$TARGET/sbin/launchd.real" ]; then
    echo "VERIFY FAILED: legacy DYLD_INSERT_LIBRARIES / launchd_wrapper artifact still present!" >&2
    exit 1
fi
for g9bin in \
    "$TARGET/System/Library/Extensions/AGXMetalA12.bundle/Contents/MacOS/AGXMetalA12" \
    "$TARGET/System/Library/PrivateFrameworks/AGXCompilerCoreG9G12.framework/AGXCompilerCoreG9G12" \
    "$TARGET/System/Library/PrivateFrameworks/AGXGPURawCounterG9G12.framework/AGXGPURawCounterG9G12" \
    "$TARGET/System/Library/Extensions/AGXGPURawCounterBundleG9G12.bundle/AGXGPURawCounterBundleG9G12"; do
    xcrun dyld_info -validate_only "$g9bin" >/dev/null || { echo "VERIFY FAILED: dyld_info -validate_only failed on $g9bin" >&2; exit 1; }
    otool -l "$g9bin" | grep -q "LC_DYLD_CHAINED_FIXUPS" || { echo "VERIFY FAILED: missing LC_DYLD_CHAINED_FIXUPS on $g9bin" >&2; exit 1; }
    codesign -v --strict "$g9bin" || { echo "VERIFY FAILED: codesign failed on $g9bin" >&2; exit 1; }
done
echo "  [OK] All critical boot, uncached G9G12 GPU (dyld_info + codesign), Wi-Fi, AppOS Cryptex (Safari), patched DSC, and LaunchDaemon artifacts verified!"
echo "  [*] Run scripts/build-bootset.sh next so TrustCache v2 includes all G9G12 binaries + patched DSC subcaches."
