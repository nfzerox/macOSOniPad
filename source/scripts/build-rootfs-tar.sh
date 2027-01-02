#!/usr/bin/env bash
# build-rootfs-tar.sh - Pre-stage complete macOS + Apple Silicon iPad rootfs PAX
# tarball(s) on SCRATCH_DIR ready for one-command USB streaming via install-ramdisk.sh.
#
# Usage:
#   sudo scripts/build-rootfs-tar.sh [output.tar]
#
# When MACOSONIPAD_VOLUME_LAYOUT=split (default), produces three split-volume PAX tarballs:
#   <output>.system.tar   -> Macintosh HD (/ ro)
#   <output>.data.tar     -> Data (/System/Volumes/Data rw, 18 firmlinks)
#   <output>.preboot.tar  -> Preboot (/System/Volumes/Preboot rw, Cryptexes)
# When MACOSONIPAD_VOLUME_LAYOUT=single, produces a single <output>.tar.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    # Without root the files in os.dmg belong to the user. dyld then ignores the DriverKit cache,
    # no DriverKit driver starts and the iPad stays on a black screen.
    echo "Error: build-rootfs-tar.sh needs root, or the iPad will not boot. Use ./start.sh, or run it with sudo." >&2
    exit 1
fi

# Preserve explicit caller env overrides (e.g. run_sudo env from run.sh) even if config.env uses literal assignments.
_OV_HAS_BOARD=0; [ "${BOARD+x}" = "x" ] && { _OV_HAS_BOARD=1; _OV_BOARD="$BOARD"; }
_OV_HAS_LAYOUT=0; [ "${MACOSONIPAD_VOLUME_LAYOUT+x}" = "x" ] && { _OV_HAS_LAYOUT=1; _OV_LAYOUT="$MACOSONIPAD_VOLUME_LAYOUT"; }
_OV_HAS_CRYPTEX=0; [ "${MACOSONIPAD_CRYPTEX+x}" = "x" ] && { _OV_HAS_CRYPTEX=1; _OV_CRYPTEX="$MACOSONIPAD_CRYPTEX"; }
_OV_HAS_ROSETTA=0; [ "${MACOSONIPAD_STAGE_ROSETTA_CRYPTEX+x}" = "x" ] && { _OV_HAS_ROSETTA=1; _OV_ROSETTA="$MACOSONIPAD_STAGE_ROSETTA_CRYPTEX"; }
_OV_HAS_APFS_COMPRESS=0; [ "${MACOSONIPAD_APFS_COMPRESS+x}" = "x" ] && { _OV_HAS_APFS_COMPRESS=1; _OV_APFS_COMPRESS="$MACOSONIPAD_APFS_COMPRESS"; }

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

[ "$_OV_HAS_BOARD" -eq 1 ] && export BOARD="$_OV_BOARD"
[ "$_OV_HAS_LAYOUT" -eq 1 ] && export MACOSONIPAD_VOLUME_LAYOUT="$_OV_LAYOUT"
[ "$_OV_HAS_CRYPTEX" -eq 1 ] && export MACOSONIPAD_CRYPTEX="$_OV_CRYPTEX"
[ "$_OV_HAS_ROSETTA" -eq 1 ] && export MACOSONIPAD_STAGE_ROSETTA_CRYPTEX="$_OV_ROSETTA"
[ "$_OV_HAS_APFS_COMPRESS" -eq 1 ] && export MACOSONIPAD_APFS_COMPRESS="$_OV_APFS_COMPRESS"

VOLUME_LAYOUT="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
CRYPTEX_MODE="${MACOSONIPAD_CRYPTEX:-native}"
APFS_COMPRESS="${MACOSONIPAD_APFS_COMPRESS:-0}"
OUT_TAR="${1:-${ROOTFS_TAR:-$SCRATCH_DIR/${RELEASE_PROFILE}-${MAC_BUILD}-ipad.tar}}"
IMG="${STAGE_IMG_DIR:-$SCRATCH_DIR}/.tmp_full_stage_$$.sparseimage"
MNT="/tmp/macosonipad_full_stage_mnt_$$"
mkdir -p "$MNT" "$(dirname "$OUT_TAR")"

remove_partial_tars() {
    rm -f "${OUT_TAR}.tmp" "${OUT_TAR%.tar}".{system,data,preboot}.tar.tmp
}

cleanup() {
    diskutil eject "$MNT" >/dev/null 2>&1 || hdiutil detach "$MNT" -force >/dev/null 2>&1 || true
    rm -rf "$IMG" "$MNT"
    remove_partial_tars
}
trap cleanup EXIT
remove_partial_tars

# Measured with 26C91 and Rosetta: 36.2 GB image + 31.4 GB archives, both exist at the same time.
# Without this check tar stops with "Write error" after a long build.
check_space() { # dir, GB
    local free
    free="$(df -k "$1" | awk 'NR==2 {printf "%d", $4 * 1024 / 1000000000}')"
    [ "$free" -ge "$2" ] && return 0
    echo "Error: not enough disk space in $1: $free GB free, about $2 GB needed to build the macOS archives." >&2
    echo "Free up space or choose another scratch directory in ./start.sh.$ROSETTA_HINT" >&2
    exit 1
}
IMG_GB=38 TAR_GB=33 ROSETTA_HINT=" Skipping Rosetta 2 saves about 34 GB here."
if [ "${MACOSONIPAD_STAGE_ROSETTA_CRYPTEX:-1}" = "0" ]; then IMG_GB=21 TAR_GB=16 ROSETTA_HINT=""; fi
disk_of() { df -k "$1" | awk 'NR==2 {sub(/s[0-9]+(s[0-9]+)?$/, "", $1); print $1}'; } # APFS volumes on one disk share the free space
if [ "$(disk_of "$(dirname "$IMG")")" = "$(disk_of "$(dirname "$OUT_TAR")")" ]; then
    check_space "$(dirname "$OUT_TAR")" $((IMG_GB + TAR_GB))
else
    check_space "$(dirname "$IMG")" "$IMG_GB"
    check_space "$(dirname "$OUT_TAR")" "$TAR_GB"
fi

echo "[1/3] Creating temporary ${STAGE_IMG_SIZE:-64g} APFS sparseimage for full macOS ${MAC_VERSION:-$MAC_BUILD} (${MAC_BUILD}) staging..."
hdiutil create -size "${STAGE_IMG_SIZE:-64g}" -type SPARSE -fs APFS -volname macOS-iPad-Stage "$IMG" >/dev/null
hdiutil attach "$IMG" -mountpoint "$MNT" -owners on -nobrowse >/dev/null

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
    "$REPO/scripts/stage-rootfs.sh" "$STAGE_DIR"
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
    chown 0:80 "$SPLIT_DATA/Applications" "$SPLIT_DATA/Users" "$SPLIT_DATA/cores" "$SPLIT_DATA/Library/Caches" 2>/dev/null || true
    chown 0:0 "$SPLIT_DATA/Users/Shared" "$SPLIT_DATA/private/tmp" "$SPLIT_DATA/private/var/tmp" 2>/dev/null || true
    chflags sunlnk "$SPLIT_DATA/Applications" "$SPLIT_DATA/Library" "$SPLIT_DATA/Users" "$SPLIT_DATA/private" 2>/dev/null || true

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

    # --no-read-sparse: ipad_ramdiskd does not know the sparse format, in which tar stores
    # cryptex1/current/os.dmg otherwise. It ended up as GNUSparseFile.0/os.dmg.
    OUT_BASE="${OUT_TAR%.tar}"
    SYS_TAR="${OUT_BASE}.system.tar"
    DATA_TAR="${OUT_BASE}.data.tar"
    PREBOOT_TAR="${OUT_BASE}.preboot.tar"
    rm -f "${SYS_TAR}.tmp" "${DATA_TAR}.tmp" "${PREBOOT_TAR}.tmp"
    if [ "$APFS_COMPRESS" = "1" ]; then
        echo "  [*] Packing Macintosh HD with host-side APFS decmpfs compression (MACOSONIPAD_APFS_COMPRESS=1)..."
        "$PYTHON" "$REPO/tools/pack_decmpfs_tar.py" --tmp-root "$MNT" "$STAGE_DIR" "${SYS_TAR}.tmp"
    else
        COPYFILE_DISABLE=1 /usr/bin/tar --format pax --no-read-sparse -cf "${SYS_TAR}.tmp" -C "$STAGE_DIR" .
    fi
    COPYFILE_DISABLE=1 /usr/bin/tar --format pax --no-read-sparse -cf "${DATA_TAR}.tmp" -C "$SPLIT_DATA" .
    COPYFILE_DISABLE=1 /usr/bin/tar --format pax --no-read-sparse -cf "${PREBOOT_TAR}.tmp" -C "$SPLIT_PREBOOT" .
    mv "${SYS_TAR}.tmp" "$SYS_TAR"
    mv "${DATA_TAR}.tmp" "$DATA_TAR"
    mv "${PREBOOT_TAR}.tmp" "$PREBOOT_TAR"

    echo "[OK] Pre-staged macOS ${MAC_VERSION:-$MAC_BUILD} (${MAC_BUILD}) split-volume archives ready:"
    ls -lh "$SYS_TAR" "$DATA_TAR" "$PREBOOT_TAR"
    echo "Stream onto iPad in ramdisk mode with:"
    echo "  scripts/install-ramdisk.sh install-split \"$SYS_TAR\" \"$DATA_TAR\" \"$PREBOOT_TAR\""
else
    if [ "$APFS_COMPRESS" = "1" ]; then
        echo "  [!] Warning: MACOSONIPAD_APFS_COMPRESS=1 only applies to split layout; packing single-volume uncompressed." >&2
    fi
    echo "[3/3] Packing single-volume PAX tarball -> $OUT_TAR ..."
    TMP_TAR="${OUT_TAR}.tmp"
    rm -f "$TMP_TAR"
    COPYFILE_DISABLE=1 /usr/bin/tar --format pax --no-read-sparse -cf "$TMP_TAR" -C "$STAGE_DIR" .
    mv "$TMP_TAR" "$OUT_TAR"

    echo "[OK] Pre-staged macOS ${MAC_VERSION:-$MAC_BUILD} (${MAC_BUILD}) rootfs archive ready:"
    ls -lh "$OUT_TAR"
    echo "Stream onto iPad in ramdisk mode with:"
    echo "  scripts/install-ramdisk.sh install \"$OUT_TAR\""
fi
