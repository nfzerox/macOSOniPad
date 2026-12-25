#!/usr/bin/env bash
# install-rosetta.sh - Install (or remove) full AOT Rosetta 2 (Intel x86_64 support)
# on an already-installed macOS on iPad without reinstalling macOS.
#
# Usage:
#   scripts/install-rosetta.sh [bootset-name] [options]
#
# Target options (auto-detected if omitted):
#   --ramdisk            Stream onto iPad PREBOOT_SPEC + DATA_SPEC over USB via ipad_ramdiskd
#   --ssh user@host[:P]  Upload over SSH to a booted macOS iPad (default port 2222)
#   --remove             Uninstall Rosetta 2 caches/libs from a booted macOS iPad (reclaims ~16.5 GB)
#
# All heavy work (patching libRosettaRuntime / libRosettaAot.dylib and compiling the
# non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N) runs on the host Mac. Works even
# when the iPad's Macintosh HD (System) volume is mounted read-only, because all late-installed
# files live on writable Preboot (/System/Volumes/Preboot/Cryptexes/Rosetta) and writable
# Data (/Library/Apple, /Library/LaunchDaemons).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"

SET="${1:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
if [ $# -gt 0 ] && [[ "$1" != --* ]]; then
    shift
fi

TARGET_MODE="auto"
REMOVE_MODE=0
SSH_TARGET="${IPAD_SSH:-}"
SSH_PORT="${IPAD_SSH_PORT:-2222}"
PREBOOT_DEV="${PREBOOT_SPEC:-}"
DATA_DEV="${DATA_SPEC:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --ssh)
            TARGET_MODE="ssh"
            spec="${2:?--ssh requires user@host[:port]}"
            if [[ "$spec" == *:* ]]; then
                SSH_TARGET="${spec%:*}"
                SSH_PORT="${spec##*:}"
            else
                SSH_TARGET="$spec"
            fi
            [[ "$SSH_TARGET" == *@* ]] || SSH_TARGET="root@$SSH_TARGET"
            shift 2
            ;;
        --ramdisk)
            TARGET_MODE="ramdisk"
            shift
            ;;
        --remove|--uninstall)
            REMOVE_MODE=1
            shift
            ;;
        *)
            echo "Error: unknown option: $1" >&2
            exit 1
            ;;
    esac
done

set_cfg_var() {
    local key="$1" val="$2"
    [ -f "$REPO/config.env" ] || cp "$REPO/config.env.example" "$REPO/config.env"
    "$PYTHON" - "$REPO/config.env" "$key" "$val" <<'PY'
import re, sys
from pathlib import Path
cfg, key, val = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = cfg.read_text(encoding="utf-8")
line = f'export {key}="{val}"'
pat = re.compile(rf'^(?:export\s+)?{re.escape(key)}=.*$', re.M)
if pat.search(text):
    text = pat.sub(lambda _m: line, text, count=1)
else:
    if text and not text.endswith("\n"):
        text += "\n"
    text += line + "\n"
cfg.write_text(text, encoding="utf-8")
PY
}

# Auto-detect delivery method when no explicit target flag was supplied
if [ "$TARGET_MODE" = "auto" ]; then
    if [ "$REMOVE_MODE" -eq 0 ] && [ -n "$PREBOOT_DEV" ] && [ -n "$DATA_DEV" ] && \
       "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1; then
        echo "[*] Auto-detected ipad_ramdiskd over USB — installing Rosetta 2 via ramdisk ($PREBOOT_DEV + $DATA_DEV)"
        TARGET_MODE="ramdisk"
    elif [ -n "$SSH_TARGET" ]; then
        TARGET_MODE="ssh"
    else
        if [ -e /dev/cu.debug-console ] && [ -f "$REPO/tools/uart_shell.py" ]; then
            echo "[*] Querying booted iPad Wi-Fi IP over SBU UART..."
            UART_IP="$("$PYTHON" "$REPO/tools/uart_shell.py" exec "ifconfig en0 | awk '/inet /{print \$2; exit}'" --timeout 8 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)"
            if [ -n "$UART_IP" ]; then
                echo "[*] Discovered iPad IP over UART: $UART_IP"
                SSH_TARGET="root@$UART_IP"
                TARGET_MODE="ssh"
            fi
        fi
        if [ "$TARGET_MODE" = "auto" ]; then
            if [ -t 0 ] && [ -t 1 ]; then
                printf 'Enter booted iPad Wi-Fi IP address (default SSH port %s, or user@ip:port; Enter to abort): ' "$SSH_PORT"
                read -r user_ip
                if [ -z "$user_ip" ]; then
                    echo "Error: No target specified. Re-run with --ssh root@<IP>:2222 or --ramdisk." >&2
                    exit 1
                fi
                if [[ "$user_ip" == *:* ]]; then
                    SSH_PORT="${user_ip##*:}"
                    user_ip="${user_ip%:*}"
                fi
                if [[ "$user_ip" == *@* ]]; then
                    SSH_TARGET="$user_ip"
                else
                    SSH_TARGET="root@$user_ip"
                fi
                TARGET_MODE="ssh"
            else
                echo "Error: No iPad target detected. Pass --ssh root@<IP>:2222 or --ramdisk." >&2
                exit 1
            fi
        fi
    fi
fi

# --- Optional uninstall path to reclaim ~16.5 GB ---
if [ "$REMOVE_MODE" -eq 1 ]; then
    [ "$TARGET_MODE" = "ssh" ] || { echo "Error: --remove requires --ssh to a booted macOS iPad." >&2; exit 1; }
    echo "[*] Removing Rosetta 2 caches & userspace libraries from $SSH_TARGET:$SSH_PORT (reclaiming ~16.5 GB)..."
    ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" '
        launchctl bootout system/com.macosonipad.agx_metal_proxy 2>/dev/null || true
        rm -f /Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist
        rm -rf /System/Volumes/Preboot/Cryptexes/Rosetta \
               /private/var/db/oah \
               /Library/Apple/usr/libexec/oah \
               /Library/Apple/usr/lib/libRosettaAot.dylib \
               /Library/Apple/usr/share/rosetta
        sync
        df -h /System/Volumes/Preboot
    '
    rm -f "$PERSONAL_DIR/.rosetta_installed"
    set_cfg_var "MACOSONIPAD_STAGE_ROSETTA_CRYPTEX" "0"
    echo "[OK] Rosetta 2 removed from iPad and MACOSONIPAD_STAGE_ROSETTA_CRYPTEX=0 saved to config.env."
    exit 0
fi

# --- 1. Ensure host Mac has Rosetta 2 installed ---
if [ ! -f "/Library/Apple/usr/libexec/oah/libRosettaRuntime" ] || \
   [ ! -f "/Library/Apple/usr/lib/libRosettaAot.dylib" ] || \
   [ ! -x "/usr/libexec/rosetta/oahd-helper" ]; then
    echo "[!] Apple Rosetta 2 must be installed on this host Mac first to build ARMv8.3-A AOT caches."
    if [ -t 0 ] && [ -t 1 ]; then
        printf 'Install Rosetta 2 on this host Mac now via softwareupdate? [Y/n]: '
        read -r ans
        ans="${ans:-Y}"
        case "$ans" in
            [Yy]|[Yy][Ee][Ss])
                /usr/sbin/softwareupdate --install-rosetta --agree-to-license
                ;;
            *)
                echo "Aborted. Run: softwareupdate --install-rosetta --agree-to-license" >&2
                exit 1
                ;;
        esac
    else
        echo "Error: Run 'softwareupdate --install-rosetta --agree-to-license' on this host Mac first." >&2
        exit 1
    fi
fi

MB="${MAC_BUILD:?MAC_BUILD unset}"
DMG_ROSETTA_DIR="$SCRATCH_DIR/dmg/mac_${MB}_rosetta"
AOT_SC_CACHE_DIR="$SCRATCH_DIR/aot_sc_${MB}"
[ ! -f "$AOT_SC_CACHE_DIR/aot_sc_cdhashes.txt" ] && [ -f "$SCRATCH_DIR/aot_sc_arm83/aot_sc_cdhashes.txt" ] && AOT_SC_CACHE_DIR="$SCRATCH_DIR/aot_sc_arm83"
TRANSPLANTED_DIR="$SCRATCH_DIR/transplanted"
mkdir -p "$DMG_ROSETTA_DIR" "$TRANSPLANTED_DIR" "$PERSONAL_DIR"

# --- 2. Extract & mount Cryptex1,RosettaOS DMG from macOS IPSW ---
find_plain_dmg() {
    find "$1" -maxdepth 2 -type f -name '*.dmg' ! -name '._*' 2>/dev/null | head -n 1 || true
}
ROSETTA_CRYPTEX_DMG="$(find_plain_dmg "$DMG_ROSETTA_DIR")"
if [ -z "$ROSETTA_CRYPTEX_DMG" ]; then
    [ -s "${MAC_IPSW:-}" ] || { echo "Error: Missing macOS IPSW at ${MAC_IPSW:-<unset>}. Run ./start.sh setup first." >&2; exit 1; }
    echo "[1/5] Extracting Cryptex1,RosettaOS (x86_64 shared cache) DMG from $(basename "$MAC_IPSW")..."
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
    [ -n "$ROSETTA_DMG_NAME" ] || { echo "Error: Cryptex1,RosettaOS not found in $MAC_IPSW" >&2; exit 1; }
    unzip -j -o "$MAC_IPSW" "$ROSETTA_DMG_NAME" -d "$DMG_ROSETTA_DIR" >/dev/null
    AEA="$(find "$DMG_ROSETTA_DIR" -type f -name '*.dmg.aea' ! -name '._*' | head -n 1 || true)"
    if [ -n "$AEA" ]; then
        "$IPSW" fw aea -o "$DMG_ROSETTA_DIR" "$AEA"
        rm -f "$AEA"
    fi
    ROSETTA_CRYPTEX_DMG="$(find_plain_dmg "$DMG_ROSETTA_DIR")"
fi
[ -s "$ROSETTA_CRYPTEX_DMG" ] || { echo "Error: Failed to locate Cryptex1,RosettaOS DMG in $DMG_ROSETTA_DIR" >&2; exit 1; }

ROSETTA_MNT="/tmp/macosonipad_install_rosetta_mnt_$$"
STAGE_DATA="$(mktemp -d "${TMPDIR:-/tmp}/rosetta-data.XXXXXX")"
TMP_DATA_TAR=""
TMP_PREBOOT_TAR=""
ATTACHED=0
cleanup() {
    [ "$ATTACHED" -eq 1 ] && hdiutil detach "$ROSETTA_MNT" -force >/dev/null 2>&1 || true
    rmdir "$ROSETTA_MNT" 2>/dev/null || true
    rm -rf "$STAGE_DATA"
    [ -n "$TMP_DATA_TAR" ] && rm -f "$TMP_DATA_TAR" || true
    [ -n "$TMP_PREBOOT_TAR" ] && rm -f "$TMP_PREBOOT_TAR" || true
}
trap cleanup EXIT

mkdir -p "$ROSETTA_MNT"
hdiutil attach -readonly -nobrowse -mountpoint "$ROSETTA_MNT" "$ROSETTA_CRYPTEX_DMG" >/dev/null
ATTACHED=1
ROSETTA_SRC_DYLD="$ROSETTA_MNT/System/Library/dyld"
[ -f "$ROSETTA_SRC_DYLD/dyld_shared_cache_x86_64" ] || { echo "Error: Missing dyld_shared_cache_x86_64 in $ROSETTA_MNT" >&2; exit 1; }

# --- 3. Patch Rosetta 2 translator libraries & build non-NEP aot_shared_cache.0..N on host Mac ---
echo "[2/5] Patching Rosetta 2 userspace libraries for ARMv8.3-A..."
mkdir -p \
    "$STAGE_DATA/Library/Apple/usr/libexec/oah" \
    "$STAGE_DATA/Library/Apple/usr/lib" \
    "$STAGE_DATA/Library/Apple/usr/share/rosetta" \
    "$STAGE_DATA/Library/LaunchDaemons"

install -m 755 "/Library/Apple/usr/libexec/oah/libRosettaRuntime" "$STAGE_DATA/Library/Apple/usr/libexec/oah/libRosettaRuntime"
install -m 755 "/Library/Apple/usr/lib/libRosettaAot.dylib" "$STAGE_DATA/Library/Apple/usr/lib/libRosettaAot.dylib"
if [ -f "/Library/Apple/usr/share/rosetta/rosetta" ]; then
    install -m 644 "/Library/Apple/usr/share/rosetta/rosetta" "$STAGE_DATA/Library/Apple/usr/share/rosetta/rosetta"
fi
ln -sfn "/usr/libexec/rosetta/runtime" "$STAGE_DATA/Library/Apple/usr/libexec/oah/runtime"
ln -sfn "/usr/libexec/rosetta/translate_tool" "$STAGE_DATA/Library/Apple/usr/libexec/oah/translate_tool"
ln -sfn "/usr/libexec/rosetta/debugserver" "$STAGE_DATA/Library/Apple/usr/libexec/oah/debugserver"
install -m 644 "$REPO/shims/com.macosonipad.agx_metal_proxy.plist" \
        "$STAGE_DATA/Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist"

"$PYTHON" "$REPO/tools/patch_rosetta.py" \
    --runtime-lib "$STAGE_DATA/Library/Apple/usr/libexec/oah/libRosettaRuntime" \
    --aot-lib "$STAGE_DATA/Library/Apple/usr/lib/libRosettaAot.dylib"

cp "$STAGE_DATA/Library/Apple/usr/libexec/oah/libRosettaRuntime" "$TRANSPLANTED_DIR/libRosettaRuntime"
cp "$STAGE_DATA/Library/Apple/usr/lib/libRosettaAot.dylib" "$TRANSPLANTED_DIR/libRosettaAot.dylib"

# Ensure patched host-matched runtime & oahd-helper are present in TRANSPLANTED_DIR for StaticTrustCache
if [ ! -f "$TRANSPLANTED_DIR/rosetta_runtime" ] && [ -f "/usr/libexec/rosetta/runtime" ]; then
    cp "/usr/libexec/rosetta/runtime" "$TRANSPLANTED_DIR/rosetta_runtime"
    "$PYTHON" "$REPO/tools/patch_rosetta.py" --runtime-bin "$TRANSPLANTED_DIR/rosetta_runtime"
fi
if [ ! -f "$TRANSPLANTED_DIR/oahd-helper" ] && [ -f "/usr/libexec/rosetta/oahd-helper" ]; then
    cp "/usr/libexec/rosetta/oahd-helper" "$TRANSPLANTED_DIR/oahd-helper"
    "$PYTHON" "$REPO/tools/patch_rosetta.py" --oahd-helper "$TRANSPLANTED_DIR/oahd-helper"
fi

if [ -f "$AOT_SC_CACHE_DIR/aot_sc_cdhashes.txt" ]; then
    echo "[3/5] Reusing cached non-NEP ARMv8.3-A aot_shared_cache.0..N from $AOT_SC_CACHE_DIR"
else
    echo "[3/5] Building non-NEP, zero-trap ARMv8.3-A aot_shared_cache.0..N on host Mac (~3 minutes, cached for future installs)..."
    "$PYTHON" "$REPO/tools/patch_rosetta.py" \
        --build-aot-sc \
        --dsc-dir "$ROSETTA_SRC_DYLD" \
        --aot-lib "$STAGE_DATA/Library/Apple/usr/lib/libRosettaAot.dylib" \
        --out-dir "$AOT_SC_CACHE_DIR"
fi

# Build root:wheel PAX archive for Data payload (Library/Apple + agx_metal_proxy LaunchDaemon)
TMP_DATA_TAR="$(mktemp "${TMPDIR:-/tmp}/rosetta-data.XXXXXX.tar")"
"$PYTHON" - "$STAGE_DATA" "$TMP_DATA_TAR" <<'PY'
import sys, tarfile
from pathlib import Path
src, out = Path(sys.argv[1]), Path(sys.argv[2])
def _norm(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = 0; ti.gid = 0; ti.uname = "root"; ti.gname = "wheel"
    if not ti.issym():
        ti.mode = 0o755 if (ti.isdir() or (ti.mode & 0o111)) else 0o644
    return ti
with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tf:
    tf.add(src / "Library/Apple", arcname="Library/Apple", recursive=True, filter=_norm)
    tf.add(src / "Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist",
           arcname="Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist", filter=_norm)
PY

# --- 4. Transfer Rosetta 2 payload onto iPad ---
echo "[4/5] Installing Rosetta 2 (~16.5 GB) onto iPad via $TARGET_MODE..."
case "$TARGET_MODE" in
    ssh)
        # Check free space on iPad Preboot (require >= 18 GiB free to be safe)
        AVAIL_GB="$(ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" 'df -g /System/Volumes/Preboot | awk "NR==2 {print \$4}"')"
        if [ -n "$AVAIL_GB" ] && [ "$AVAIL_GB" -lt 18 ]; then
            echo "Error: iPad Preboot/APFS container only has ${AVAIL_GB} GB free (need >= 18 GB for Rosetta 2)." >&2
            exit 1
        fi
        echo "  [*] Installing /Library/Apple Rosetta translator libraries & agx_metal_proxy LaunchDaemon..."
        ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" '
            mkdir -p /System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld
            tar --no-same-owner -C / -xf -
            chown -Rh root:wheel /Library/Apple/usr /Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist
            chmod 644 /Library/LaunchDaemons/com.macosonipad.agx_metal_proxy.plist
        ' < "$TMP_DATA_TAR"

        # If rootfs is writable, also refresh /usr/libexec/rosetta/{runtime,oahd-helper} & symlink
        if ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" '[ -w /usr/libexec/rosetta ]' 2>/dev/null; then
            echo "  [*] Refreshing /usr/libexec/rosetta/{runtime,oahd-helper} on writable System volume..."
            scp -P "$SSH_PORT" "$TRANSPLANTED_DIR/rosetta_runtime" "$SSH_TARGET:/usr/libexec/rosetta/runtime.new"
            scp -P "$SSH_PORT" "$TRANSPLANTED_DIR/oahd-helper" "$SSH_TARGET:/usr/libexec/rosetta/oahd-helper.new"
            ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" '
                mv -f /usr/libexec/rosetta/runtime.new /usr/libexec/rosetta/runtime
                mv -f /usr/libexec/rosetta/oahd-helper.new /usr/libexec/rosetta/oahd-helper
                chown root:wheel /usr/libexec/rosetta/runtime /usr/libexec/rosetta/oahd-helper
                chmod 755 /usr/libexec/rosetta/runtime /usr/libexec/rosetta/oahd-helper
                ln -sfn ../../System/Volumes/Preboot/Cryptexes/Rosetta /System/Cryptexes/Rosetta
            '
        fi

        echo "  [*] Uploading x86_64 dyld_shared_cache (~6.9 GB) to Preboot/Cryptexes/Rosetta..."
        rsync -a --progress -e "ssh -p $SSH_PORT" \
            "$ROSETTA_SRC_DYLD"/dyld_shared_cache_x86_64* \
            "$SSH_TARGET:/System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld/"

        echo "  [*] Uploading rebuilt non-NEP aot_shared_cache.0..N (~9.4 GB) to Preboot/Cryptexes/Rosetta..."
        rsync -a --progress -e "ssh -p $SSH_PORT" \
            "$AOT_SC_CACHE_DIR"/aot_shared_cache.* \
            "$SSH_TARGET:/System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld/"

        ssh -o ConnectTimeout=8 -p "$SSH_PORT" "$SSH_TARGET" '
            chown -R root:wheel /System/Volumes/Preboot/Cryptexes/Rosetta
            chmod 755 /System/Volumes/Preboot/Cryptexes/Rosetta/System/Library/dyld/*
            sync
        '
        ;;
    ramdisk)
        [ -n "$PREBOOT_DEV" ] && [ -n "$DATA_DEV" ] || {
            echo "Error: PREBOOT_SPEC and DATA_SPEC must be configured in config.env for --ramdisk mode." >&2
            exit 1
        }
        echo "  [*] Streaming Data payload (Library/Apple + agx_metal_proxy plist) -> $DATA_DEV..."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$TMP_DATA_TAR" --existing-dev "$DATA_DEV" --no-config-update

        echo "  [*] Packaging & streaming Preboot Rosetta Cryptex (~16.3 GB) -> $PREBOOT_DEV..."
        TMP_PREBOOT_TAR="$(mktemp "${TMPDIR:-/tmp}/rosetta-preboot.XXXXXX.tar")"
        "$PYTHON" - "$ROSETTA_SRC_DYLD" "$AOT_SC_CACHE_DIR" "$TMP_PREBOOT_TAR" <<'PY'
import sys, tarfile
from pathlib import Path
dsc_dir, aot_dir, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
prefix = "Cryptexes/Rosetta/System/Library/dyld"
def _dir_info(name: str) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name)
    ti.type = tarfile.DIRTYPE; ti.mode = 0o755; ti.uid = 0; ti.gid = 0; ti.uname = "root"; ti.gname = "wheel"
    return ti
def _norm(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = 0; ti.gid = 0; ti.uname = "root"; ti.gname = "wheel"; ti.mode = 0o755
    return ti
with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tf:
    parts = prefix.split("/")
    for i in range(1, len(parts) + 1):
        tf.addfile(_dir_info("/".join(parts[:i])))
    for p in sorted(dsc_dir.glob("dyld_shared_cache_x86_64*")):
        if p.is_file():
            tf.add(p, arcname=f"{prefix}/{p.name}", filter=_norm)
    for p in sorted(aot_dir.glob("aot_shared_cache.*")):
        if p.is_file():
            tf.add(p, arcname=f"{prefix}/{p.name}", filter=_norm)
PY
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$TMP_PREBOOT_TAR" --existing-dev "$PREBOOT_DEV" --no-config-update
        ;;
esac

# --- 5. Rebuild bootset (adds aot_shared_cache CDHashes + translator libs to StaticTrustCache) & stage Preboot ---
echo "[5/5] Updating config.env, rebuilding $SET bootset (StaticTrustCache), and staging NVMe Preboot..."
set_cfg_var "MACOSONIPAD_STAGE_ROSETTA_CRYPTEX" "1"
"$REPO/scripts/build-bootset.sh" "$SET"

if [ "$TARGET_MODE" = "ramdisk" ]; then
    "$REPO/scripts/stage-nvme-boot.sh" "$SET" --ramdisk "$PREBOOT_DEV"
else
    "$REPO/scripts/stage-nvme-boot.sh" "$SET" --ssh "${SSH_TARGET}:${SSH_PORT}"
fi

printf '%s (%s via %s)\n' "$SET" "$MB" "$TARGET_MODE" > "$PERSONAL_DIR/.rosetta_installed"
echo ""
echo "[OK] Full AOT Rosetta 2 installed! Reboot macOS on the iPad (./start.sh macos) so the updated StaticTrustCache takes effect."
