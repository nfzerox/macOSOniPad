#!/bin/sh
# j418-cellular-bootstrap.sh - Read-only sync of device-local baseband assets
# (personalized firmware + bbticket.der, factory data, NVM) from stock iPadOS
# APFS volumes into /private/var/db/j418-cellular/, then exec basebandd.
#
# Safety invariants:
#   - Never mounts any iPadOS volume read-write (strictly -o ro,nobrowse).
#   - Always unmounts every temporary mountpoint before exec'ing basebandd.
#   - Refreshes bbfs/{static.nvm,dynamic.nvm,mrc.dat} whenever stock iPadOS
#     updates Baseband Data, so dual-booting back from iPadOS never leaves
#     macOS feeding a stale NVM snapshot to the modem.
set -u

BASE="/private/var/db/j418-cellular"
FW_DST="$BASE/firmware"
NVM_DST="$BASE/nvm"
ROOT_DST="$BASE/root"
FAC_DST="$ROOT_DST/System/Library/Caches/com.apple.factorydata"
FDR_DST="$ROOT_DST/System/Library/FDR"

have_static_assets() {
    [ -s "$FW_DST/bbticket.der" ] &&
    [ -s "$FW_DST/ebl.bin" ] &&
    { [ -s "$FW_DST/psi_ram2.bin" ] || [ -s "$FW_DST/psi_ram.bin" ]; } &&
    [ -d "$FAC_DST" ]
}

MNT_BASE="/tmp/j418_bb_bootstrap.$$"
MNT_PREBOOT="$MNT_BASE/preboot"
MNT_HARDWARE="$MNT_BASE/hardware"
MNT_BBDATA="$MNT_BASE/bbdata"
MOUNTED=""

cleanup() {
    for mp in $MOUNTED; do
        /sbin/umount "$mp" >/dev/null 2>&1 || /sbin/umount -f "$mp" >/dev/null 2>&1 || true
    done
    rm -rf "$MNT_BASE" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

mkdir -p "$MNT_PREBOOT" "$MNT_HARDWARE" "$MNT_BBDATA" "$FW_DST" "$NVM_DST" "$ROOT_DST/System/Library/Caches"
chmod 700 "$BASE" "$FW_DST" "$NVM_DST" "$ROOT_DST" 2>/dev/null || true

mount_ro() {
    dev="$1"
    mp="$2"
    if /sbin/mount_apfs -o ro,nobrowse "/dev/$dev" "$mp" >/dev/null 2>&1; then
        MOUNTED="$mp $MOUNTED"
        return 0
    fi
    return 1
}

# Enumerate APFS volumes on the internal container (same container as /)
ROOT_DISK="$(/usr/sbin/diskutil info / 2>/dev/null | awk -F: '/APFS Container:/{gsub(/[[:space:]]/,"",$2); print $2; exit}')"
[ -n "$ROOT_DISK" ] || ROOT_DISK="disk1"
APFS_LINES="$(/usr/sbin/diskutil list "$ROOT_DISK" 2>/dev/null || true)"

if ! have_static_assets; then
    # 1. Personalized baseband firmware + bbticket.der from iPadOS Preboot (unmounted Preboot volume)
    if [ ! -s "$FW_DST/bbticket.der" ] || [ ! -s "$FW_DST/ebl.bin" ]; then
        PREBOOT_DEVS="$(printf '%s\n' "$APFS_LINES" | awk '/APFS Volume Preboot/{print $NF}')"
        for dev in $PREBOOT_DEVS; do
            cur_mp="$(/usr/sbin/diskutil info "$dev" 2>/dev/null | awk -F: '/Mount Point:/{sub(/^[[:space:]]+/,"",$2); print $2; exit}')"
            [ "$cur_mp" = "/System/Volumes/Preboot" ] && continue
            src_root=""
            if [ -n "$cur_mp" ] && [ -d "$cur_mp" ]; then
                src_root="$cur_mp"
            elif mount_ro "$dev" "$MNT_PREBOOT"; then
                src_root="$MNT_PREBOOT"
            fi
            if [ -n "$src_root" ]; then
                bb_ticket="$(find "$src_root" -maxdepth 7 -name bbticket.der -path '*/firmware/Baseband/*' 2>/dev/null | head -n 1 || true)"
                if [ -n "$bb_ticket" ]; then
                    bb_dir="$(dirname "$bb_ticket")"
                    echo "bootstrap copying personalized baseband firmware from $dev (read-only)"
                    cp -f "$bb_dir"/* "$FW_DST/" 2>/dev/null || true
                    chmod 600 "$FW_DST"/* 2>/dev/null || true
                    break
                fi
            fi
        done
    fi

    # 2. Factory data (calibration / PAC) from iPadOS Hardware volume
    if [ ! -d "$FAC_DST" ]; then
        HW_DEV="$(printf '%s\n' "$APFS_LINES" | awk '/APFS Volume Hardware/{print $NF; exit}')"
        if [ -n "$HW_DEV" ]; then
            cur_mp="$(/usr/sbin/diskutil info "$HW_DEV" 2>/dev/null | awk -F: '/Mount Point:/{sub(/^[[:space:]]+/,"",$2); print $2; exit}')"
            src_root=""
            if [ -n "$cur_mp" ] && [ -d "$cur_mp" ]; then
                src_root="$cur_mp"
            elif mount_ro "$HW_DEV" "$MNT_HARDWARE"; then
                src_root="$MNT_HARDWARE"
            fi
            if [ -n "$src_root" ] && [ -d "$src_root/FactoryData/System/Library/Caches/com.apple.factorydata" ]; then
                echo "bootstrap copying baseband factorydata from $HW_DEV (read-only)"
                rm -rf "$FAC_DST"
                cp -R "$src_root/FactoryData/System/Library/Caches/com.apple.factorydata" "$FAC_DST"
                if [ -d "$src_root/FactoryData/System/Library/FDR" ] && [ ! -d "$FDR_DST" ]; then
                    cp -R "$src_root/FactoryData/System/Library/FDR" "$FDR_DST"
                fi
            fi
        fi
    fi
fi

# 3. Always refresh NVM snapshot (bbfs/{static.nvm,dynamic.nvm,mrc.dat}) from
#    Baseband Data (strictly read-only) whenever stock iPadOS has updated it.
BB_DEV="$(printf '%s\n' "$APFS_LINES" | awk '/APFS Volume Baseband Data/{print $NF; exit}')"
src_root=""
if [ -d "/Volumes/Baseband Data/bbfs" ]; then
    src_root="/Volumes/Baseband Data"
elif [ -n "$BB_DEV" ]; then
    cur_mp="$(/usr/sbin/diskutil info "$BB_DEV" 2>/dev/null | awk -F: '/Mount Point:/{sub(/^[[:space:]]+/,"",$2); print $2; exit}')"
    if [ -n "$cur_mp" ] && [ -d "$cur_mp/bbfs" ]; then
        src_root="$cur_mp"
    elif mount_ro "$BB_DEV" "$MNT_BBDATA"; then
        src_root="$MNT_BBDATA"
    fi
fi
if [ -n "$src_root" ] && [ -d "$src_root/bbfs" ]; then
    if [ ! -d "$NVM_DST/bbfs" ]; then
        echo "bootstrap copying baseband NVM snapshot (read-only)"
        cp -R "$src_root/bbfs" "$NVM_DST/bbfs"
    else
        for nvm_file in static.nvm dynamic.nvm mrc.dat; do
            src_f="$src_root/bbfs/$nvm_file"
            dst_f="$NVM_DST/bbfs/$nvm_file"
            if [ -s "$src_f" ]; then
                if [ ! -s "$dst_f" ] || ! cmp -s "$src_f" "$dst_f"; then
                    echo "bootstrap refreshing $nvm_file from Baseband Data (read-only)"
                    if cp -f "$src_f" "$dst_f.tmp" 2>/dev/null; then
                        mv -f "$dst_f.tmp" "$dst_f"
                    else
                        rm -f "$dst_f.tmp" 2>/dev/null || true
                    fi
                fi
            fi
        done
    fi
    chown -R 25:25 "$NVM_DST/bbfs" 2>/dev/null || true
    chmod 710 "$NVM_DST/bbfs" 2>/dev/null || true
    chmod 600 "$NVM_DST/bbfs/static.nvm" "$NVM_DST/bbfs/dynamic.nvm" "$NVM_DST/bbfs/mrc.dat" 2>/dev/null || true
fi

cleanup
trap - EXIT INT TERM

# Keep run.log bounded across boots (rotate once > 2 MiB)
if [ -f "$BASE/run.log" ]; then
    log_sz="$(stat -f%z "$BASE/run.log" 2>/dev/null || echo 0)"
    if [ "$log_sz" -gt 2097152 ]; then
        mv -f "$BASE/run.log" "$BASE/run.log.prev" 2>/dev/null || true
    fi
fi

export DYLD_INSERT_LIBRARIES="$BASE/j418_gestalt_shim.dylib"
exec "$BASE/basebandd" "$@"
