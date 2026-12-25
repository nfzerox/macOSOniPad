#!/usr/bin/env bash
# build-rootfs-tar.sh - Pre-stage complete macOS + Apple Silicon iPad rootfs PAX
# tarball(s) on SCRATCH_DIR ready for one-command USB streaming via install-ramdisk.sh.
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
OUT_TAR="${1:-$SCRATCH_DIR/${RELEASE_PROFILE}-${MAC_BUILD}-ipad.tar}"
IMG="${STAGE_IMG_DIR:-$SCRATCH_DIR}/.tmp_full_stage_$$.sparseimage"
MNT="/tmp/macosonipad_full_stage_mnt_$$"
mkdir -p "$MNT" "$(dirname "$OUT_TAR")"

cleanup() {
    diskutil eject "$MNT" >/dev/null 2>&1 || hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
    rm -rf "$IMG" "$MNT"
}
trap cleanup EXIT

echo "[1/3] Creating temporary ${STAGE_IMG_SIZE:-64g} APFS sparseimage for full macOS ${MAC_VERSION:-$MAC_BUILD} (${MAC_BUILD}) staging..."
hdiutil create -size "${STAGE_IMG_SIZE:-64g}" -type SPARSE -fs APFS -volname macOS-iPad-Stage "$IMG" >/dev/null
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

echo "[2/3] Running full scripts/stage-rootfs.sh into $STAGE_DIR (layout=$VOLUME_LAYOUT, cryptex=$CRYPTEX_MODE)..."
STAGE_DONE_FILE="$MNT/.stage-done"
rm -f "$STAGE_DONE_FILE"
STAGE_DONE_FILE="$STAGE_DONE_FILE" \
MACOSONIPAD_VOLUME_LAYOUT="$VOLUME_LAYOUT" \
MACOSONIPAD_CRYPTEX="$CRYPTEX_MODE" \
MACOSONIPAD_STAGE_ROSETTA_CRYPTEX="${MACOSONIPAD_STAGE_ROSETTA_CRYPTEX:-1}" \
    "$REPO/scripts/stage-rootfs.sh" "$STAGE_DIR" ${STAGE_ARGS[@]+"${STAGE_ARGS[@]}"}
[ -f "$STAGE_DONE_FILE" ] || { echo "Error: stage-rootfs.sh did not finish" >&2; exit 1; }
rm -f "$STAGE_DONE_FILE"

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

    # Mirror boot-objects-path firmware links onto Preboot (matching migrate-to-split-volumes.sh)
    # so aidearlyboot finds personalized FUD/Multitouch.img4 via both iSCPreboot and Preboot.
    if [ -d "$STAGE_DIR/System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07" ]; then
        rsync -aH "$STAGE_DIR/System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07" "$SPLIT_PREBOOT/"
        ln -sfn 61706673-7575-6964-0000-766F6C756D07 "$SPLIT_PREBOOT/4D61634F-5369-4050-8061-64566F6C4731"
        if [ -n "${SYSTEM_UUID:-}" ] && [ "$SYSTEM_UUID" != "61706673-7575-6964-0000-766F6C756D07" ]; then
            ln -sfn 61706673-7575-6964-0000-766F6C756D07 "$SPLIT_PREBOOT/$SYSTEM_UUID"
        fi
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
    # Keep Data/Volumes empty and ensure writable runtime dirs & stock macOS modes exist
    rm -rf "$SPLIT_DATA/Volumes"
    mkdir -p "$SPLIT_DATA/Volumes" "$SPLIT_DATA/Users/Shared" "$SPLIT_DATA/cores" \
             "$SPLIT_DATA/private/tmp" "$SPLIT_DATA/private/var/tmp" "$SPLIT_DATA/private/var/run" \
             "$SPLIT_DATA/private/var/vm" "$SPLIT_DATA/private/var/folders" \
             "$SPLIT_DATA/private/var/db/powerlog" "$SPLIT_DATA/Library/Caches"
    chmod 0775 "$SPLIT_DATA/Applications" 2>/dev/null || true
    chmod 0755 "$SPLIT_DATA/Users" "$SPLIT_DATA/Library" "$SPLIT_DATA/private" 2>/dev/null || true
    chmod 1777 "$SPLIT_DATA/Users/Shared" "$SPLIT_DATA/private/tmp" "$SPLIT_DATA/private/var/tmp" "$SPLIT_DATA/Library/Caches"
    chmod 1775 "$SPLIT_DATA/cores"
    if [ "$(id -u)" -eq 0 ]; then
        chown 0:80 "$SPLIT_DATA/Applications" "$SPLIT_DATA/Users" "$SPLIT_DATA/cores" "$SPLIT_DATA/Library/Caches" 2>/dev/null || true
        chown 0:0 "$SPLIT_DATA/Users/Shared" "$SPLIT_DATA/private/tmp" "$SPLIT_DATA/private/var/tmp" 2>/dev/null || true
        chflags sunlnk "$SPLIT_DATA/Applications" "$SPLIT_DATA/Library" "$SPLIT_DATA/Users" "$SPLIT_DATA/private" 2>/dev/null || true
    fi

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

    # Re-apply UF_HIDDEN on recreated stub dirs/symlinks so PAX archives carry SCHILY.fflags=hidden
    for _hp in ".vol" "Volumes" "bin" "cores" "dev" "etc" "home" "opt" "pkg" "private" "sbin" "tmp" "usr" "var"; do
        [ -e "$STAGE_DIR/$_hp" ] || [ -L "$STAGE_DIR/$_hp" ] && chflags -h hidden "$STAGE_DIR/$_hp" 2>/dev/null || true
    done
    [ -L "$SPLIT_DATA/Applications/Utilities/System Information.app" ] && rm -f "$SPLIT_DATA/Applications/Utilities/System Information.app"
    for _hp in "Volumes" "cores" "home" "mnt" "opt" "pkg" "private" "sw" "usr" "Applications/Safari.app"; do
        [ -e "$SPLIT_DATA/$_hp" ] || [ -L "$SPLIT_DATA/$_hp" ] && chflags -h hidden "$SPLIT_DATA/$_hp" 2>/dev/null || true
    done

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

    echo "[OK] Pre-staged macOS ${MAC_VERSION:-$MAC_BUILD} (${MAC_BUILD}) split-volume archives ready:"
    ls -lh "$SYS_TAR" "$DATA_TAR" "$PREBOOT_TAR"
    echo "Stream onto iPad in ramdisk mode with:"
    echo "  scripts/install-ramdisk.sh install-split \"$SYS_TAR\" \"$DATA_TAR\" \"$PREBOOT_TAR\""
else
    echo "[3/3] Packing single-volume PAX tarball -> $OUT_TAR ..."
    TMP_TAR="${OUT_TAR}.tmp"
    rm -f "$TMP_TAR"
    COPYFILE_DISABLE=1 tar --format pax ${TAR_OWN_ARGS[@]+"${TAR_OWN_ARGS[@]}"} -cf "$TMP_TAR" -C "$STAGE_DIR" .
    mv "$TMP_TAR" "$OUT_TAR"

    echo "[OK] Pre-staged macOS ${MAC_VERSION:-$MAC_BUILD} (${MAC_BUILD}) rootfs archive ready:"
    ls -lh "$OUT_TAR"
    echo "Stream onto iPad in ramdisk mode with:"
    echo "  scripts/install-ramdisk.sh install \"$OUT_TAR\""
fi
