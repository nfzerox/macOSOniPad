#!/usr/bin/env bash
# migrate-to-split-volumes.sh - Safely clone a working single-volume macOS
# install into a real-Mac APFS split layout on the iPad's internal container:
#   - "Macintosh HD" (Role: System, Case-insensitive APFS) -> / (ro)
#   - "Data"         (Role: Data,   Case-insensitive APFS, grouped with Macintosh HD) -> /System/Volumes/Data (rw, root data)
#   - "Preboot"      (Case-insensitive APFS) -> /System/Volumes/Preboot (rw)
#   - "VM"           (Role: VM,     Case-insensitive APFS) -> /System/Volumes/VM (rw, swap)
#
# Run as root ON THE BOOTED IPAD (e.g. via SSH), passing the path to the newly
# built dual-mode apfs_boot_util binary (staged to /tmp/apfs_boot_util):
#   sudo bash /tmp/migrate-to-split-volumes.sh /tmp/apfs_boot_util
#
# SAFETY:
#   - NEVER touches stock iPadOS slices (disk1s1..disk1s7) or existing disk1s8.
#   - Creates brand-new parallel volumes in free container space on disk1.
set -euo pipefail

APFS_BOOT_UTIL_NEW="${1:-/tmp/apfs_boot_util}"
CONTAINER="${APFS_CONTAINER:-disk1}"

[ "$(id -u)" -eq 0 ] || { echo "Error: must run as root" >&2; exit 1; }
[ -x "$APFS_BOOT_UTIL_NEW" ] || { echo "Error: missing executable apfs_boot_util at $APFS_BOOT_UTIL_NEW" >&2; exit 1; }

# Safety guard: refuse to run on a host Mac (check device model is iPad)
MODEL="$(sysctl -n hw.model 2>/dev/null || true)"
case "$MODEL" in
    J417*|J418*|J420*|J421*|J317*|J318*|J320*|J321*|J210*|J211*|J217*|J218*|J171*|J172*|J181*|J182*|iPad*) ;;
    *)
        echo "Safety abort: refusing to partition $CONTAINER on non-iPad model '$MODEL'." >&2
        exit 1
        ;;
esac

# Helper: find slice in CONTAINER matching exact volume name (excluding disk1s1..disk1s8)
find_vol_dev() {
    local want_name="$1"
    diskutil apfs list "$CONTAINER" | awk -v want="$want_name" '
        /APFS Volume Disk \(Role\):/ {
            dev = $5
        }
        /Name:/ {
            line = $0
            sub(/.*Name:[[:space:]]*/, "", line)
            sub(/[[:space:]]*\(Case-.*$/, "", line)
            if (line == want && dev ~ /^disk[0-9]+s[0-9]+$/) {
                snum = dev
                sub(/^disk[0-9]+s/, "", snum)
                if ((snum + 0) > 8) {
                    print dev
                    exit 0
                }
            }
        }
    '
}

get_vol_group_uuid() {
    local dev="$1"
    diskutil apfs list "$CONTAINER" | awk -v want="$dev" '
        /Volume Group / {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^[0-9A-Fa-f-]+$/ && length($i) == 36) vg = $i
            }
        }
        $0 ~ want {
            if (vg != "") { print vg; exit 0 }
        }
    '
}

echo "[1/6] Ensuring APFS volumes exist on $CONTAINER (Macintosh HD, Data, Preboot, VM)..."
# Note: Stock iPadOS holds singleton container roles System (0x1, disk1s1), Data (0x40, disk1s2),
# and Preboot (0x10, disk1s5) on disk1. Creating our macOS volumes with default role (and VM with
# role V) guarantees ZERO role collision with stock iPadOS dual-boot while our kernel firmlink cave
# sets MNTK_SYSTEM, MNT_EXT_ROOT_DATA_VOL (`root data`), and MNTK_SWAP_MOUNT at mount time.
SYS_SLICE="$(find_vol_dev "Macintosh HD" || true)"
if [ -z "$SYS_SLICE" ]; then
    diskutil apfs addVolume "$CONTAINER" APFS "Macintosh HD"
    SYS_SLICE="$(find_vol_dev "Macintosh HD")"
fi
[ -n "$SYS_SLICE" ] || { echo "Error: failed to create/find Macintosh HD" >&2; exit 1; }

DATA_SLICE="$(find_vol_dev "Data" || true)"
if [ -z "$DATA_SLICE" ]; then
    diskutil apfs addVolume "$CONTAINER" APFS "Data"
    DATA_SLICE="$(find_vol_dev "Data")"
fi
[ -n "$DATA_SLICE" ] || { echo "Error: failed to create/find Data" >&2; exit 1; }

PREBOOT_SLICE="$(find_vol_dev "Preboot" || true)"
if [ -z "$PREBOOT_SLICE" ]; then
    diskutil apfs addVolume "$CONTAINER" APFS "Preboot"
    PREBOOT_SLICE="$(find_vol_dev "Preboot")"
fi
[ -n "$PREBOOT_SLICE" ] || { echo "Error: failed to create/find Preboot" >&2; exit 1; }

VM_SLICE="$(find_vol_dev "VM" || true)"
if [ -z "$VM_SLICE" ]; then
    diskutil apfs addVolume "$CONTAINER" APFS "VM" -role V || \
        diskutil apfs addVolume "$CONTAINER" APFS "VM"
    VM_SLICE="$(find_vol_dev "VM")"
fi
[ -n "$VM_SLICE" ] || { echo "Error: failed to create/find VM" >&2; exit 1; }

VOLGROUP_UUID="$(get_vol_group_uuid "$SYS_SLICE" || true)"
echo "  Macintosh HD : /dev/$SYS_SLICE (System, VolGroupUUID=${VOLGROUP_UUID:-none})"
echo "  Data         : /dev/$DATA_SLICE (Data)"
echo "  Preboot      : /dev/$PREBOOT_SLICE"
echo "  VM           : /dev/$VM_SLICE"

# Mount all three staging targets at clean temporary mountpoints with owners enabled
SYS_MNT="/tmp/split_sys_mnt"
DATA_MNT="/tmp/split_data_mnt"
PREBOOT_MNT="/tmp/split_preboot_mnt"
mkdir -p "$SYS_MNT" "$DATA_MNT" "$PREBOOT_MNT"

cleanup() {
    umount -f "$SYS_MNT" 2>/dev/null || true
    umount -f "$DATA_MNT" 2>/dev/null || true
    umount -f "$PREBOOT_MNT" 2>/dev/null || true
}
trap cleanup EXIT

for pair in "$SYS_SLICE:$SYS_MNT" "$DATA_SLICE:$DATA_MNT" "$PREBOOT_SLICE:$PREBOOT_MNT"; do
    sl="${pair%%:*}"
    mp="${pair#*:}"
    diskutil unmount force "/dev/$sl" >/dev/null 2>&1 || true
    /sbin/mount_apfs -o nobrowse "/dev/$sl" "$mp"
    /usr/sbin/vsdbutil -a "$mp" >/dev/null 2>&1 || true
done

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

echo "[2/6] Populating Preboot (/dev/$PREBOOT_SLICE -> Cryptexes + boot-objects-path firmware)..."
mkdir -p "$PREBOOT_MNT/Cryptexes"
if [ -d /System/Volumes/Preboot/Cryptexes ]; then
    rsync -aH --delete --exclude='/OS/System/Library/dyld/*' /System/Volumes/Preboot/Cryptexes/ "$PREBOOT_MNT/Cryptexes/"
fi
mkdir -p "$PREBOOT_MNT/Cryptexes/OS/System/Library"
rm -rf "$PREBOOT_MNT/Cryptexes/OS/System/Library/dyld"
ln -sfn /System/Library/dyld "$PREBOOT_MNT/Cryptexes/OS/System/Library/dyld"
# Expose personalized FUD/Multitouch.img4 under Preboot/<SystemVolUUID> & Preboot/<VolGroupUUID>
# so aidearlyboot loads touchscreen + Apple Pencil firmware immediately at boot.
SYS_VOL_UUID="$(diskutil info "/dev/$SYS_SLICE" 2>/dev/null | awk -F: '/Volume UUID:/ {gsub(/^[ \t]+|[ \t]+$/, "", $2); print $2; exit}')"
if [ -d /System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07 ]; then
    rsync -aH /System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07 "$PREBOOT_MNT/"
    [ -n "$SYS_VOL_UUID" ] && ln -sfn 61706673-7575-6964-0000-766F6C756D07 "$PREBOOT_MNT/$SYS_VOL_UUID"
    ln -sfn 61706673-7575-6964-0000-766F6C756D07 "$PREBOOT_MNT/4D61634F-5369-4050-8061-64566F6C4731"
fi

echo "[3/6] Populating Data (/dev/$DATA_SLICE -> 18 macOS firmlink directories)..."
for rel in "${FIRMLINKS[@]}"; do
    mkdir -p "$DATA_MNT/$rel"
    case "$rel" in
        Volumes)
            # Keep Volumes empty on Data
            continue
            ;;
        private)
            rsync -aH --one-file-system \
                --exclude='/tmp/*' \
                --exclude='/var/run/*' \
                --exclude='/var/vm/*' \
                --exclude='/var/folders/*' \
                /private/ "$DATA_MNT/private/"
            mkdir -p "$DATA_MNT/private/tmp" "$DATA_MNT/private/var/tmp" \
                     "$DATA_MNT/private/var/run" "$DATA_MNT/private/var/vm" \
                     "$DATA_MNT/private/var/folders"
            chmod 1777 "$DATA_MNT/private/tmp" "$DATA_MNT/private/var/tmp"
            ;;
        Library)
            if [ -d "/$rel" ]; then
                rsync -aH --one-file-system "/$rel/" "$DATA_MNT/$rel/"
            fi
            mkdir -p "$DATA_MNT/Library/Caches"
            chown 0:80 "$DATA_MNT/Library/Caches"
            chmod 1777 "$DATA_MNT/Library/Caches"
            ;;
        *)
            if [ -d "/$rel" ]; then
                rsync -aH --one-file-system "/$rel/" "$DATA_MNT/$rel/"
            fi
            ;;
    esac
done

echo "[4/6] Aligning Data disabled.plist with minimal real-Mac 7-daemon set..."
DISABLED_PLIST="$DATA_MNT/private/var/db/com.apple.xpc.launchd/disabled.plist"
if [ -f "$DISABLED_PLIST" ]; then
    # Re-enable daemons disabled during early single-volume bringup while keeping
    # the canonical 7 disabled daemons untouched (watchdogd, mobile.softwareupdated,
    # mobileactivationd, xartstorageremoted, DumpPanicRecoveryOS, endpointsecurityd, xprotectd).
    for k in \
        com.apple.metadata.mds \
        com.apple.metadata.mds.index \
        com.apple.metadata.mds.scan \
        com.apple.metadata.mds.spindump \
        com.apple.metadata.mds.stores \
        com.apple.AppSSODaemon \
        com.apple.biometrickitd \
        com.apple.cryptexd \
        com.apple.security.cryptexd \
        com.apple.findmymac \
        com.apple.findmymacd \
        com.apple.icloud.findmydeviced \
        com.apple.findmymacmessenger \
        com.apple.findmybeaconingd \
        com.apple.diskmanagementd \
        com.apple.coreduetd \
        com.apple.softwareupdated \
        com.apple.suhelperd \
        com.apple.clocksyncd \
        com.apple.bridgeOSUpdateProxy \
        com.apple.touchbarserver \
        com.apple.remoted \
        com.apple.devicerecoveryd \
        com.apple.FDERecoveryAgent \
        com.apple.ospredictiond \
        com.apple.MobileFileIntegrity \
        com.apple.mobileassetd \
        com.apple.aned \
        com.apple.aneuserd; do
        /usr/libexec/PlistBuddy -c "Delete :${k}" "$DISABLED_PLIST" 2>/dev/null || true
    done
    echo "  Updated disabled.plist to match canonical minimal 7-daemon set"
fi

echo "[5/6] Populating Macintosh HD (/dev/$SYS_SLICE -> immutable System volume)..."
EXCLUDES=(
    --exclude='/dev/*'
    --exclude='/System/Volumes/Data/*'
    --exclude='/System/Volumes/Preboot/*'
    --exclude='/System/Volumes/VM/*'
    --exclude='/System/Volumes/Update/*'
    --exclude='/System/Volumes/Recovery/*'
    --exclude='/System/Volumes/BaseSystem/*'
    --exclude='/System/Volumes/Hardware/*'
    --exclude='/System/Volumes/iSCPreboot/*'
    --exclude='/System/Volumes/xarts/*'
    --exclude='/.Spotlight-V100'
    --exclude='/.fseventsd'
    --exclude='/.DocumentRevisions-V100'
    --exclude='/.TemporaryItems'
)
for rel in "${FIRMLINKS[@]}"; do
    EXCLUDES+=(--exclude="/$rel/*")
done

rsync -aH --one-file-system "${EXCLUDES[@]}" / "$SYS_MNT/"

# Ensure clean empty mountpoint & firmlink directories exist on Macintosh HD
mkdir -p "$SYS_MNT/dev" \
         "$SYS_MNT/System/Volumes/Data" \
         "$SYS_MNT/System/Volumes/Preboot" \
         "$SYS_MNT/System/Volumes/VM" \
         "$SYS_MNT/System/Volumes/Update" \
         "$SYS_MNT/System/Volumes/Recovery" \
         "$SYS_MNT/System/Volumes/BaseSystem" \
         "$SYS_MNT/System/Volumes/Hardware" \
         "$SYS_MNT/System/Volumes/iSCPreboot" \
         "$SYS_MNT/System/Volumes/xarts"

for rel in "${FIRMLINKS[@]}"; do
    rm -rf "$SYS_MNT/$rel"
    mkdir -p "$SYS_MNT/$rel"
    chown 0:0 "$SYS_MNT/$rel"
    chmod 0755 "$SYS_MNT/$rel"
done

# Ensure canonical macOS top-level symlinks exist on Macintosh HD
ln -sfn private/etc "$SYS_MNT/etc"
ln -sfn private/var "$SYS_MNT/var"
ln -sfn private/tmp "$SYS_MNT/tmp"
mkdir -p "$SYS_MNT/System/Cryptexes"
ln -sfn ../../System/Volumes/Preboot/Cryptexes/OS "$SYS_MNT/System/Cryptexes/OS"
ln -sfn ../../System/Volumes/Preboot/Cryptexes/App "$SYS_MNT/System/Cryptexes/App"

# Copy patched dyld shared cache directly onto Macintosh HD (/System/Library/dyld) so
# PID 1 (/sbin/launchd) and apfs_boot_util can map the DSC before Preboot is mounted.
rm -rf "$SYS_MNT/System/Library/dyld"
mkdir -p "$SYS_MNT/System/Library/dyld"
if [ -d /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld ]; then
    rsync -aH /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/ "$SYS_MNT/System/Library/dyld/"
elif [ -d /System/Library/dyld ]; then
    rsync -aH /System/Library/dyld/ "$SYS_MNT/System/Library/dyld/"
fi

# Install dual-mode apfs_boot_util onto Macintosh HD
ABU_DST="$SYS_MNT/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs_boot_util"
cp "$APFS_BOOT_UTIL_NEW" "$ABU_DST"
chown 0:0 "$ABU_DST"
chmod 0755 "$ABU_DST"

# Preserve stock macOS UF_HIDDEN flags on UNIX root directories and Data-volume app symlinks
for _hp in ".vol" "Volumes" "bin" "cores" "etc" "home" "opt" "pkg" "private" "sbin" "tmp" "usr" "var"; do
    if [ -e "$SYS_MNT/$_hp" ] || [ -L "$SYS_MNT/$_hp" ]; then
        chflags -h hidden "$SYS_MNT/$_hp" 2>/dev/null || true
    fi
done
[ -L "$DATA_MNT/Applications/Utilities/System Information.app" ] && rm -f "$DATA_MNT/Applications/Utilities/System Information.app"
# Match stock macOS Data volume ownership & modes so admin users can drag apps
# directly from mounted DMGs into /Applications without DesktopServicesHelper EACCES.
chown 0:80 "$DATA_MNT/Applications" "$DATA_MNT/Users" "$DATA_MNT/cores" "$DATA_MNT/Library/Caches" 2>/dev/null || true
chmod 0775 "$DATA_MNT/Applications" 2>/dev/null || true
chmod 0755 "$DATA_MNT/Users" "$DATA_MNT/Library" "$DATA_MNT/private" 2>/dev/null || true
chmod 1775 "$DATA_MNT/cores" 2>/dev/null || true
chmod 1777 "$DATA_MNT/Users/Shared" "$DATA_MNT/private/tmp" "$DATA_MNT/private/var/tmp" "$DATA_MNT/Library/Caches" 2>/dev/null || true
chflags sunlnk "$DATA_MNT/Applications" "$DATA_MNT/Library" "$DATA_MNT/Users" "$DATA_MNT/private" 2>/dev/null || true
for _hp in "Volumes" "cores" "home" "mnt" "opt" "pkg" "private" "sw" "usr" "Applications/Safari.app"; do
    if [ -e "$DATA_MNT/$_hp" ] || [ -L "$DATA_MNT/$_hp" ]; then
        chflags -h hidden "$DATA_MNT/$_hp" 2>/dev/null || true
    fi
done

echo "[6/6] Syncing and verifying split layout..."
sync
ls -ld "$SYS_MNT/Users" "$SYS_MNT/private" "$SYS_MNT/System/Volumes/Data" "$DATA_MNT/Users" "$PREBOOT_MNT/Cryptexes/App"

cat <<EOF

====================================================================
  Split volumes ready on $CONTAINER
====================================================================
Build your parallel split bootset on the Mac with:

  MACOSONIPAD_VOLUME_LAYOUT=split \\
    SYSTEM_SPEC=/dev/$SYS_SLICE \\
    DATA_SPEC=/dev/$DATA_SLICE \\
    PREBOOT_SPEC=/dev/$PREBOOT_SLICE \\
    VM_SPEC=/dev/$VM_SLICE \\
    ROOT_DEV=rd=$SYS_SLICE \\
    SYSTEM_UUID=${VOLGROUP_UUID:-61706673-7575-6964-0000-766F6C756D07} \\
    ./source/scripts/build-bootset.sh macos27.3.1-j417-split

(Stock iPadOS disk1s1..disk1s7 and single-volume disk1s8 were NOT modified!)
EOF
