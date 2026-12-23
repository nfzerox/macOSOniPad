#!/usr/bin/env bash
# build-rootfs-tar.sh - Pre-stage a complete macOS 27.3 (26C62) + A12Z/A12X/A12 G9G12
# rootfs PAX tarball(s) on SCRATCH_DIR ready for one-command USB streaming via install-ramdisk.sh.
#
# Usage:
#   scripts/build-rootfs-tar.sh [output.tar]
#   sudo scripts/build-rootfs-tar.sh [output.tar]   # preserves exact non-root daemon uid/gid
#
# When MACOSONIPAD_VOLUME_LAYOUT=split (default), produces three split-volume PAX tarballs:
#   <output>.system.tar   -> Macintosh HD (/ ro)
#   <output>.data.tar     -> Data (/System/Volumes/Data rw, 18 firmlinks)
#   <output>.preboot.tar  -> Preboot (/System/Volumes/Preboot rw, Cryptexes)
# When MACOSONIPAD_VOLUME_LAYOUT=single, produces a single <output>.tar.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

VOLUME_LAYOUT="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
CRYPTEX_MODE="${MACOSONIPAD_CRYPTEX:-native}"
OUT_TAR="${1:-$SCRATCH_DIR/macos27.3-${MAC_BUILD:-26C62}-ipad.tar}"
IMG="${STAGE_IMG_DIR:-$SCRATCH_DIR}/.tmp_full_stage_$$.sparseimage"
MNT="/tmp/macosonipad_full_stage_mnt_$$"
mkdir -p "$MNT" "$(dirname "$OUT_TAR")"

cleanup() {
    hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
    rm -rf "$IMG" "$MNT"
}
trap cleanup EXIT

echo "[1/3] Creating temporary 32 GiB APFS sparseimage for full macOS 27.3 staging..."
hdiutil create -size 32g -type SPARSE -fs APFS -volname macOS-iPad-Stage "$IMG" >/dev/null
if [ "$(id -u)" -eq 0 ]; then
    hdiutil attach "$IMG" -mountpoint "$MNT" -owners on -nobrowse >/dev/null
    STAGE_ARGS=()
    TAR_OWN_ARGS=()
else
    hdiutil attach "$IMG" -mountpoint "$MNT" -nobrowse >/dev/null
    STAGE_ARGS=(--no-sudo-check)
    TAR_OWN_ARGS=(--uid 0 --gid 0 --uname root --gname wheel)
fi

STAGE_DIR="$MNT"
if [ "$VOLUME_LAYOUT" = "split" ]; then
    STAGE_DIR="$MNT/stage"
    mkdir -p "$STAGE_DIR"
fi

echo "[2/3] Running full scripts/stage-rootfs.sh into $STAGE_DIR (layout=$VOLUME_LAYOUT)..."
MACOSONIPAD_VOLUME_LAYOUT="$VOLUME_LAYOUT" \
    "$REPO/scripts/stage-rootfs.sh" "$STAGE_DIR" ${STAGE_ARGS[@]+"${STAGE_ARGS[@]}"}

if [ "$VOLUME_LAYOUT" = "split" ]; then
    echo "[3/3] Splitting staged rootfs into Macintosh HD / Data / Preboot PAX tarballs..."
    SPLIT_DATA="$MNT/split_data"
    SPLIT_PREBOOT="$MNT/split_preboot"
    mkdir -p "$SPLIT_DATA" "$SPLIT_PREBOOT/Cryptexes"

    # Preboot: Cryptexes/App + Cryptexes/OS (with OS/System/Library/dyld -> /System/Library/dyld)
    # System (Macintosh HD): real patched DSC at /System/Library/dyld so PID 1 can map DSC before Preboot mounts.
    if [ -d "$STAGE_DIR/System/Volumes/Preboot/Cryptexes" ]; then
        mv "$STAGE_DIR/System/Volumes/Preboot/Cryptexes" "$SPLIT_PREBOOT/Cryptexes_tmp"
        rmdir "$SPLIT_PREBOOT/Cryptexes" 2>/dev/null || true
        mv "$SPLIT_PREBOOT/Cryptexes_tmp" "$SPLIT_PREBOOT/Cryptexes"
    fi
    rm -rf "$STAGE_DIR/System/Library/dyld"
    if [ -d "$SPLIT_PREBOOT/Cryptexes/OS/System/Library/dyld" ]; then
        mv "$SPLIT_PREBOOT/Cryptexes/OS/System/Library/dyld" "$STAGE_DIR/System/Library/dyld"
    else
        mkdir -p "$STAGE_DIR/System/Library/dyld"
    fi
    mkdir -p "$SPLIT_PREBOOT/Cryptexes/OS/System/Library"
    ln -sfn /System/Library/dyld "$SPLIT_PREBOOT/Cryptexes/OS/System/Library/dyld"

    if [ "$CRYPTEX_MODE" = "native" ]; then
        echo "  [*] Native Cryptex1 mode: sealing AppCryptex + SystemCryptex DMGs for Preboot APFS graft..."
        "$REPO/scripts/build-cryptex-dmgs.sh" "$SPLIT_PREBOOT/Cryptexes/OS" "$SPLIT_PREBOOT/cryptex1/current"
        rm -rf "$SPLIT_PREBOOT/Cryptexes/App" "$SPLIT_PREBOOT/Cryptexes/OS"
        mkdir -p "$SPLIT_PREBOOT/Cryptexes/App" "$SPLIT_PREBOOT/Cryptexes/OS"
    fi

    # Data: move the 18 macOS firmlink directories out of System and leave clean empty stub dirs on System
    FIRMLINKS=(
        "Applications"
        "Library"
        "System/Library/Caches"
        "System/Library/Assets"
        "System/Library/PreinstalledAssets"
        "System/Library/AssetsV2"
        "System/Library/PreinstalledAssetsV2"
        "System/Library/CoreServices/CoreTypes.bundle/Contents/Library"
        "System/Library/Speech"
        "Users"
        "Volumes"
        "cores"
        "opt"
        "pkg"
        "private"
        "usr/local"
        "usr/libexec/cups"
        "usr/share/snmp"
    )
    for rel in "${FIRMLINKS[@]}"; do
        parent="$(dirname "$rel")"
        if [ "$parent" != "." ]; then
            mkdir -p "$SPLIT_DATA/$parent"
        fi
        if [ -e "$STAGE_DIR/$rel" ]; then
            mv "$STAGE_DIR/$rel" "$SPLIT_DATA/$rel"
        else
            mkdir -p "$SPLIT_DATA/$rel"
        fi
        mkdir -p "$STAGE_DIR/$rel"
        chmod 0755 "$STAGE_DIR/$rel"
    done
    # Keep Data/Volumes empty and ensure writable runtime dirs exist
    rm -rf "$SPLIT_DATA/Volumes"
    mkdir -p "$SPLIT_DATA/Volumes" "$SPLIT_DATA/private/tmp" "$SPLIT_DATA/private/var/run" \
             "$SPLIT_DATA/private/var/vm" "$SPLIT_DATA/private/var/folders"
    chmod 1777 "$SPLIT_DATA/private/tmp"

    # Ensure clean empty mountpoint directories & canonical top-level symlinks on Macintosh HD
    rm -rf "$STAGE_DIR/System/Volumes/Data" "$STAGE_DIR/System/Volumes/Preboot"
    mkdir -p "$STAGE_DIR/dev" \
             "$STAGE_DIR/System/Volumes/Data" \
             "$STAGE_DIR/System/Volumes/Preboot" \
             "$STAGE_DIR/System/Volumes/VM" \
             "$STAGE_DIR/System/Volumes/Update" \
             "$STAGE_DIR/System/Volumes/Recovery" \
             "$STAGE_DIR/System/Volumes/BaseSystem" \
             "$STAGE_DIR/System/Volumes/Hardware" \
             "$STAGE_DIR/System/Volumes/iSCPreboot" \
             "$STAGE_DIR/System/Volumes/xarts" \
             "$STAGE_DIR/System/Cryptexes"
    ln -sfn private/etc "$STAGE_DIR/etc"
    ln -sfn private/var "$STAGE_DIR/var"
    ln -sfn private/tmp "$STAGE_DIR/tmp"
    ln -sfn ../../System/Volumes/Preboot/Cryptexes/OS "$STAGE_DIR/System/Cryptexes/OS"
    ln -sfn ../../System/Volumes/Preboot/Cryptexes/App "$STAGE_DIR/System/Cryptexes/App"

    OUT_BASE="${OUT_TAR%.tar}"
    SYS_TAR="${OUT_BASE}.system.tar"
    DATA_TAR="${OUT_BASE}.data.tar"
    PREBOOT_TAR="${OUT_BASE}.preboot.tar"
    rm -f "${SYS_TAR}.tmp" "${DATA_TAR}.tmp" "${PREBOOT_TAR}.tmp"
    COPYFILE_DISABLE=1 tar --format pax ${TAR_OWN_ARGS[@]+"${TAR_OWN_ARGS[@]}"} -cf "${SYS_TAR}.tmp" -C "$STAGE_DIR" .
    COPYFILE_DISABLE=1 tar --format pax ${TAR_OWN_ARGS[@]+"${TAR_OWN_ARGS[@]}"} -cf "${DATA_TAR}.tmp" -C "$SPLIT_DATA" .
    COPYFILE_DISABLE=1 tar --format pax ${TAR_OWN_ARGS[@]+"${TAR_OWN_ARGS[@]}"} -cf "${PREBOOT_TAR}.tmp" -C "$SPLIT_PREBOOT" .
    mv "${SYS_TAR}.tmp" "$SYS_TAR"
    mv "${DATA_TAR}.tmp" "$DATA_TAR"
    mv "${PREBOOT_TAR}.tmp" "$PREBOOT_TAR"

    echo "[OK] Pre-staged macOS 27.3 split-volume archives ready:"
    ls -lh "$SYS_TAR" "$DATA_TAR" "$PREBOOT_TAR"
    echo "Stream onto iPad in ramdisk mode with:"
    echo "  scripts/install-ramdisk.sh install-split \"$SYS_TAR\" \"$DATA_TAR\" \"$PREBOOT_TAR\""
else
    echo "[3/3] Packing single-volume PAX tarball -> $OUT_TAR ..."
    TMP_TAR="${OUT_TAR}.tmp"
    rm -f "$TMP_TAR"
    COPYFILE_DISABLE=1 tar --format pax ${TAR_OWN_ARGS[@]+"${TAR_OWN_ARGS[@]}"} -cf "$TMP_TAR" -C "$STAGE_DIR" .
    mv "$TMP_TAR" "$OUT_TAR"

    echo "[OK] Pre-staged macOS 27.3 rootfs archive ready:"
    ls -lh "$OUT_TAR"
    echo "Stream onto iPad in ramdisk mode with:"
    echo "  scripts/install-ramdisk.sh install \"$OUT_TAR\""
fi
