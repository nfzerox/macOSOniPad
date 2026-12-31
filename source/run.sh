#!/usr/bin/env bash
# run.sh - Durable, repeatable one-click controller & guided wizard for macOS on iPad.
#
# Subcommands (invoke via ./start.sh <subcommand> from repo root):
#   ./start.sh [wizard]                       Interactive one-click end-to-end guided setup, install & USB-stick wizard
#   ./start.sh setup                          Fresh-Mac bootstrap: Homebrew deps, venv, macvdmtool, KDK, RP2350 UF2, IPSWs, staging
#   ./start.sh flash-rp2350 [--board B]       Flash RP2350 passthrough firmware (default: waveshare_rp2350_usb_a)
#   ./start.sh fetch-ticket                   Guided per-device Apple TSS APTicket fetch (no extra IPSW download)
#   ./start.sh fetch-cellular-ticket          Guided per-device Apple baseband activation ticket fetch (cellular iPads)
#   ./start.sh dfu-menu                       Build, pre-auth (scoped sudoers), install & launch one-click iPadDFU.app menu extra
#   ./start.sh detect-board [--save]          Auto-detect connected iPad board (j417/j418/j420/j421/etc.) passively
#   ./start.sh rebuild                        Rebuild & strictly verify ramdisk + macOS bootsets (incl. NVMe fsboot & iBSS-stick)
#   ./start.sh stick [bootset] [--board B]    Guided standalone RP2350 USB-stick setup (stage NVMe + build + flash + DFU guide)
#   ./start.sh stage-stick [bootset]          Stage NVMe fsboot files onto iPad /System/Volumes/Preboot (auto: ramdisk/UART/SSH)
#   ./start.sh build-stick [bootset] [--board B]  Build standalone RP2350 USB-stick macOS boot .uf2
#   ./start.sh flash-stick [--fallback] [--board B] Flash standalone RP2350 USB-stick .uf2 (boots macOS without a Mac)
#   ./start.sh dfu-help                       Show button-DFU & experimental standalone USB-stick boot instructions
#   ./start.sh boot [bootset]                 Fast NVMe fsboot from pwned DFU over Mac USB + SBU UART (primary dev boot)
#   ./start.sh dfu                            Enter clean VDM DFU on Mac DFU port (NO USB probing!)
#   ./start.sh ibss <bootset>                 Upload verified 22G100 iBSS via RP2350 or direct USB-C & assert iBoot-11881
#   ./start.sh boot-from-recovery <bootset>   Upload IMG4s + all coprocessor FWs over Mac USB 2.0 + SBU UART + bootx
#   ./start.sh uart-exec <cmd> [--timeout N]  Run a shell command on live iPad over SBU UART (isolated base64 + watchdog)
#   ./start.sh uart-shell                     Interactive SBU UART shell (/dev/cu.debug-console)
#   ./start.sh wifi-join <SSID> [PASS]        Associate iPad en0 via CoreWLAN over UART, obtain DHCP IP, & install SSH pubkey
#   ./start.sh ramdisk                        Guided end-to-end ramdisk boot (DFU -> RP2350 -> Mac USB)
#   ./start.sh install [--existing-dev DEV]   Install macOS + keyboard overlay + NVMe fsboot via ipad_ramdiskd & rebuild
#   ./start.sh install-rosetta [opts]         Install (or --remove) optional full-AOT Rosetta 2 (~16.5 GB) on iPad
#   ./start.sh delete-install                 Delete existing macOS APFS volumes from iPad (keeps stock iPadOS intact)
#   ./start.sh macos                          Guided Mac-tethered macOS boot via NVMe fsboot + UART (default; fast)
#   ./start.sh macos-usb                      Guided Mac-tethered macOS boot via full USB IMG4 upload (fallback)
#   ./start.sh all                            Full end-to-end fresh-Mac pipeline -> install -> standalone USB stick
#
# Non-interactive flags:
#   --uart-secs N    Capture SBU UART for N seconds after bootx (default: 25 ramdisk, 45 macos)
#   --sudo-pass PW   Optional sudo password (or export SUDO_PASS / standard interactive sudo)
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

REPO="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
source "$REPO/scripts/rp2350-board.sh"

refresh_rp2350_paths() {
    RP2350_BOARD="${RP2350_BOARD:-waveshare_rp2350_usb_a}"
    RP2350_UF2="$REPO/out/rp2350/usbliter8.${RP2350_BOARD}.pt264.vdm.uf2"
    RP2350_STICK_UF2="$REPO/out/rp2350/usbliter8.${RP2350_BOARD}.stick264.vdm.uf2"
}

require_rp2350_board() {
    rp2350_resolve_board "${1:-${RP2350_BOARD:-waveshare_rp2350_usb_a}}"
    refresh_rp2350_paths
}

rp2350_uf2_needs_rebuild() {
    local uf2="$1"
    [ -s "$uf2" ] || return 0
    local dep
    for dep in "$REPO/rp2350/ace_wake.S" "$REPO/tools/usbliter8_ace_wake.py"; do
        [ -f "$dep" ] && [ "$uf2" -ot "$dep" ] && return 0
    done
    [ -n "${PYTHON:-}" ] && [ -x "$PYTHON" ] && [ -f "$REPO/tools/usbliter8_ace_wake.py" ] || return 1
    BOARD="$BOARD" MACOSONIPAD_ACE_WAKE="${MACOSONIPAD_ACE_WAKE:-auto}"         "$PYTHON" - "$REPO/tools" "$uf2" <<'PYEOF'
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import usbliter8_ace_wake as ace

want = ace.wanted()
raw = Path(sys.argv[2]).read_bytes()
# Reassemble 256-byte UF2 payload blocks so marker checks never split across a block boundary.
payload = b"".join(raw[i + 32 : i + 288] for i in range(0, len(raw) - 511, 512))
has_ace = b"PWND:[usbliter8] ACE:" in payload
sys.exit(0 if want != has_ace else 1)
PYEOF
}

reload_config() {
    if [ "${1:-}" = "--reset-derived" ]; then
        unset DEVICE_MODEL IBOOT_TAG IPAD_VERSION IPAD_BUILD BOARD_IPAD_BUILD \
              MAC_VERSION MAC_BUILD IPAD_IPSW_URL BOARD_IPSW_URL MAC_IPSW_URL \
              KDK_URL IPAD_IPSW MAC_IPSW BOOTSET_NAME RAMDISK_NAME ROOTFS_TAR \
              IBSS_FALLBACK_RAW IBEC_FALLBACK_RAW PERSONAL_DIR APTICKET FILLER_IM4M CELLULAR_TICKET
    fi
    if [ -f "$REPO/config.env" ]; then
        # shellcheck disable=SC1091
        source "$REPO/config.env"
    else
        # shellcheck disable=SC1091
        source "$REPO/config.env.example"
    fi
    refresh_rp2350_paths
    MACVDMTOOL="$REPO/out/tools/macvdmtool"
    SEND_IBSS="${SEND_IBSS:-$REPO/tools/send_ibss.py}"
    LOG_DIR="$SCRATCH_DIR/logs"
    mkdir -p "$LOG_DIR" "$PERSONAL_DIR"
}

auto_recover_config() {
    # Guard against accidental nested clone (e.g. re-pasting `git clone ... && cd macOSOniPad`
    # while already inside an existing macOSOniPad checkout).
    local root_dir parent_dir
    root_dir="$(dirname "$REPO")"
    parent_dir="$(dirname "$root_dir")"
    if [ -f "$parent_dir/start.sh" ] && [ -f "$parent_dir/source/run.sh" ] && [ "$parent_dir" != "$root_dir" ]; then
        warn "Detected nested checkout at '$root_dir' inside existing repo '$parent_dir'!"
        if [ -f "$parent_dir/source/config.env" ] || [ -d "$parent_dir/source/scratch/ipsw" ]; then
            if [ ! -f "$REPO/config.env" ] && [ ! -d "$REPO/scratch/ipsw" ]; then
                warn "Switching automatically to your existing checkout at '$parent_dir' so your IPSWs, KDK, and config are preserved."
                warn "(You can remove the empty nested folder later with: rm -rf \"$root_dir\")"
                cd "$parent_dir"
                exec "$parent_dir/source/run.sh" "$@"
            fi
        fi
        warn "Consider running from '$parent_dir' instead so you don't duplicate ~90 GB of IPSWs/scratch data."
    fi

    # Auto-recover from an invalid relative SCRATCH_DIR (e.g. accidental "n" reply saved to config.env)
    if [ -f "$REPO/config.env" ] && [ -n "${SCRATCH_DIR:-}" ] && [[ "$SCRATCH_DIR" != /* ]]; then
        local bad_scratch="$SCRATCH_DIR"
        local recover_to="$REPO/scratch"
        case "$bad_scratch" in
            [Yy]|[Nn]|[Yy][Ee][Ss]|[Nn][Oo])
                warn "Auto-recovering invalid SCRATCH_DIR ('$bad_scratch') -> '$recover_to'"
                set_config_var "SCRATCH_DIR" "$recover_to"
                reload_config --reset-derived
                if [ -d "$PWD/$bad_scratch" ] || [ -d "$root_dir/$bad_scratch" ]; then
                    warn "You can safely delete the stray folder created by the typo: rm -rf \"$bad_scratch\""
                fi
                ;;
            *)
                if [ ! -d "$bad_scratch/ipsw" ] && [ -d "$recover_to/ipsw" ]; then
                    warn "Auto-recovering relative SCRATCH_DIR ('$bad_scratch', missing ipsw/) -> '$recover_to'"
                    set_config_var "SCRATCH_DIR" "$recover_to"
                    reload_config --reset-derived
                fi
                ;;
        esac
    fi
}

EXPECTED_J417_IBSS_SHA256="c5929850344b8bee222894572223837dad95201c47343168a8844f515467a1f2"

# Initial load (bootstrap-safe even on a fresh Mac before Xcode CLT / .venv exists)
if [ -x "$REPO/.venv/bin/python" ]; then
    reload_config
elif xcode-select -p >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
    export PYTHON
    reload_config
else
    BOARD="${BOARD:-j417}"
    refresh_rp2350_paths
    RELEASE_PROFILE="${RELEASE_PROFILE:-macos27.3.1}"
    MAC_VERSION="${MAC_VERSION:-27.3.1}"
    IPAD_VERSION="${IPAD_VERSION:-27.3.1}"
    MAC_BUILD="${MAC_BUILD:-26C91}"
    IPAD_BUILD="${IPAD_BUILD:-24C101}"
    BOOTSET_NAME="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
    RAMDISK_NAME="${RAMDISK_NAME:-ramdisk${IPAD_VERSION}-${BOARD}}"
    SCRATCH_DIR="${SCRATCH_DIR:-$REPO/scratch}"
    PERSONAL_DIR="${PERSONAL_DIR:-$SCRATCH_DIR/personal}"
    APTICKET="${APTICKET:-$PERSONAL_DIR/apticket.im4m}"
    CELLULAR_TICKET="${CELLULAR_TICKET:-$PERSONAL_DIR/activation_ticket}"
    MACVDMTOOL="$REPO/out/tools/macvdmtool"
    LOG_DIR="$SCRATCH_DIR/logs"
    mkdir -p "$LOG_DIR" "$PERSONAL_DIR"
fi

die()  { printf 'Error: %s\n' "$*" >&2; exit 1; }
info() { printf '[macOSOniPad] %s\n' "$*"; }
warn() { printf '[macOSOniPad] Warning: %s\n' "$*" >&2; }

banner() {
    printf '\n====================================================================\n'
    printf '  %s\n' "$*"
    printf '====================================================================\n\n'
}

pause_enter() {
    local msg="${1:-Press Return to continue...}"
    printf '\n%s ' "$msg"
    read -r _
}

ask_yes_no() {
    local prompt="$1" default="${2:-Y}" ans
    if [ "$default" = "Y" ]; then
        printf '%s [Y/n]: ' "$prompt"
    else
        printf '%s [y/N]: ' "$prompt"
    fi
    read -r ans
    ans="${ans:-$default}"
    case "$ans" in
        [Yy]|[Yy][Ee][Ss]) return 0 ;;
        *) return 1 ;;
    esac
}

set_config_var() {
    local key="$1" val="$2"
    [ -f "$REPO/config.env" ] || cp "$REPO/config.env.example" "$REPO/config.env"
    python3 - "$REPO/config.env" "$key" "$val" <<'PY'
import re, sys
from pathlib import Path

cfg_path, key, val = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = cfg_path.read_text(encoding="utf-8")
escaped = val.replace("\\", "\\\\").replace('"', '\\"')
line = f'export {key}="{escaped}"' if key.startswith("MACOSONIPAD_") else f'{key}="{escaped}"'
pat = re.compile(rf'^(?:export\s+)?{re.escape(key)}=.*$', re.M)
if pat.search(text):
    text = pat.sub(lambda _m: line, text, count=1)
else:
    if text and not text.endswith("\n"):
        text += "\n"
    text += line + "\n"
cfg_path.write_text(text, encoding="utf-8")
PY
}

detect_kdk_root() {
    local mb="${MAC_BUILD:-26C91}"
    local exact_found=""
    for exact_cand in \
        "$SCRATCH_DIR/kdk_${mb}/KDK.pkg/Payload/System/Library" \
        "$SCRATCH_DIR/kdk_${mb}/Payload/System/Library"; do
        if [ -d "$exact_cand/Extensions" ]; then
            exact_found="$exact_cand"
            break
        fi
    done
    if [ -n "${MACOSONIPAD_KDK_ROOT:-}" ] && [ -d "${MACOSONIPAD_KDK_ROOT}/Extensions" ]; then
        if [[ "$MACOSONIPAD_KDK_ROOT" == *"$mb"* ]] || [ -z "$exact_found" ]; then
            printf '%s\n' "$MACOSONIPAD_KDK_ROOT"
            return 0
        fi
    fi
    if [ -n "$exact_found" ]; then
        printf '%s\n' "$exact_found"
        return 0
    fi
    local cand
    for cand in /Library/Developer/KDKs/KDK_*"${mb}"*.kdk/System/Library; do
        if [ -d "$cand/Extensions" ]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

run_sudo() {
    if [ -n "${SUDO_PASS:-}" ]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S "$@"
    else
        sudo "$@"
    fi
}

detect_usb_boot_state() {
    # Passive IOUSB inspection only (zero USB control transfers — never disturbs clean DFU heap).
    "$PYTHON" - <<'PY' 2>/dev/null || echo "none"
import re, subprocess
try:
    out = subprocess.check_output(["ioreg", "-p", "IOUSB", "-l", "-w", "0"], text=True, stderr=subprocess.DEVNULL)
except Exception:
    print("none")
    raise SystemExit(0)
blocks = re.split(r"\n(?=[ |]*\+-o )", out)
found_clean_dfu = False
found_recovery = False
for blk in blocks:
    if '"idVendor" = 1452' not in blk:
        continue
    if '"idProduct" = 4647' in blk:
        m = re.search(r'"USB Serial Number"\s*=\s*"([^"]*)"', blk)
        ser = m.group(1) if m else ""
        if "PWND:" in ser or "usbliter8" in ser.lower():
            print("pwned_dfu")
            raise SystemExit(0)
        found_clean_dfu = True
    elif '"idProduct" = 4737' in blk:
        found_recovery = True
if found_recovery:
    print("recovery")
elif found_clean_dfu:
    print("clean_dfu")
else:
    print("none")
PY
}

# The serial console runs over the two SBU wires, which USB 2.0 cables do not have. The chip in the cable says what
# it is: read it from the Mac's own registry (nothing is sent to the iPad). RID 0 = the DFU port, as in macvdmtool.
cable_is_usb2_only() {
    "$PYTHON" - <<'PY' 2>/dev/null
import plistlib, subprocess, sys

def walk(node):
    if isinstance(node, dict):
        yield node
        node = node.get("IORegistryEntryChildren", [])
    if isinstance(node, list):
        for child in node:
            yield from walk(child)

for port in plistlib.loads(subprocess.check_output(["ioreg", "-a", "-w0", "-l", "-r", "-c", "AppleHPM"])):
    if port.get("RID") != 0:
        continue
    for node in walk(port):
        vdos = (node.get("Metadata") or {}).get("VDOs") or []
        if node.get("IORegistryEntryName") == "SOP'" and len(vdos) >= 4:
            header, cable = (int.from_bytes(vdos[i], "little") for i in (0, 3))
            # Product type 3 = passive cable; highest speed 0 = USB 2.0 only
            sys.exit(0 if (header >> 27) & 7 == 3 and cable & 7 == 0 else 1)
sys.exit(1)
PY
}

# Succeeds, and says why, if the cable rules the serial console out.
no_serial_over_usb2_cable() {
    cable_is_usb2_only || return 1
    warn "This USB-C cable has USB 2.0 wires only and cannot carry the serial console. macOS starts without it:"
    warn "watch the iPad screen. For the boot log on this Mac use a USB 3 cable."
}

# Silence on the serial console (status 3) does not prove a failed boot: the iPad's screen decides.
silent_boot_ok() {
    [ -t 0 ] && ask_yes_no "Is the iPad starting anyway (Apple logo or text on its screen)?" "Y"
}

detect_rp2350_mode() {
    if [ -f "$PERSONAL_DIR/.rp2350_mode" ]; then
        local m
        m="$(tr -d '[:space:]' < "$PERSONAL_DIR/.rp2350_mode")"
        if [ "$m" = "stick" ] || [ "$m" = "passthrough" ]; then
            printf '%s\n' "$m"
            return 0
        fi
    fi
    if [ -s "$RP2350_STICK_UF2" ] && { [ ! -s "$RP2350_UF2" ] || [ "$RP2350_STICK_UF2" -nt "$RP2350_UF2" ]; }; then
        printf 'stick\n'
    elif [ -s "$RP2350_UF2" ]; then
        printf 'passthrough\n'
    else
        printf 'unknown\n'
    fi
}

is_macos_installed() {
    [ -f "$PERSONAL_DIR/.macos_installed" ] || [ -f "$PERSONAL_DIR/.nvme_stick_staged" ]
}

is_cellular_board() {
    case "${MACOSONIPAD_CELLULAR:-}" in
        1) return 0 ;;
        0) return 1 ;;
    esac
    case "${BOARD:-}" in
        j418|j421) return 0 ;;
        *) return 1 ;;
    esac
}

query_iboot_version() {
    local out
    out="$( (printf 'getenv build-version\n'; sleep 1; printf '/exit\n') | "$IRECOVERY" -s 2>/dev/null || true )"
    printf '%s\n' "$out" | grep -Eo '(iBoot|mBoot)-[0-9.]+' | head -n 1 || true
}

wait_recovery() {
    # Real time, not rounds: "irecovery -q" itself waits ~10 s when no device is connected.
    local secs="${1:-45}" m="" t0="$SECONDS"
    while [ $((SECONDS - t0)) -lt "$secs" ]; do
        m="$("$IRECOVERY" -q 2>/dev/null | sed -n 's/^MODE: *//p' | head -1 || true)"
        if [ "$m" = "Recovery" ]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

assert_iboot_11881() {
    local ver
    ver="$(query_iboot_version)"
    info "Detected bootloader build-version: ${ver:-<none>}"
    if [[ "$ver" != iBoot-11881* ]]; then
        die "Expected patched iBoot-11881 (22G100) in Recovery, got '${ver:-none}'. Refusing to continue (device fell back to stock on-disk mBoot or wrong stage!)."
    fi
}

verify_bootset() {
    local set="$1"
    local bd="$REPO/out/boot/$set"
    [ -d "$bd" ] || die "Bootset directory missing: $bd"

    for f in iBSS.patched.raw iBEC.img4 devicetree.img4 trustcache.img4 kernelcache.img4; do
        [ -s "$bd/$f" ] || die "Missing or empty $bd/$f"
    done

    if [ "$BOARD" = "j417" ]; then
        local sha
        sha="$(shasum -a 256 "$bd/iBSS.patched.raw" | awk '{print $1}')"
        [ "$sha" = "$EXPECTED_J417_IBSS_SHA256" ] || \
            die "$set iBSS.patched.raw SHA-256 mismatch: got $sha, expected $EXPECTED_J417_IBSS_SHA256 (verified 22G100 EKEY-only iBSS)"
    elif ! LC_ALL=C grep -aq 'iBoot-11881\.' "$bd/iBSS.patched.raw"; then
        die "$set iBSS.patched.raw is not the 22G100 iBoot-11881 (run scripts/fetch-firmware.sh, then ./start.sh rebuild)"
    fi

    # Verify kernelcache.img4 uses iBoot-11881-compatible LZFSE (bvx2) without incompatible PAYP
    "$PYTHON" - "$bd/kernelcache.img4" <<'PY' || die "$set kernelcache.img4 is not valid iBoot-11881 lzfse_iboot!"
import sys
data = open(sys.argv[1], "rb").read()
assert b"rkrn" in data[:64] and b"bvx2" in data[:128]
assert b"PAYP" not in data[:1024]
PY

    local kc_sz
    kc_sz="$(stat -f%z "$bd/kernelcache.img4")"
    [ $((kc_sz % 64)) -ne 0 ] || die "$set kernelcache.img4 size ($kc_sz) is a multiple of 64!"

    info "Verified $set: iBSS=22G100 OK, lzfse_iboot OK, kernelcache=${kc_sz}B (mod64=$((kc_sz % 64)))"
}

check_host_prereqs() {
    if [ "$(uname -s)" != "Darwin" ] || [ "$(uname -m)" != "arm64" ]; then
        warn "This project requires a Mac with Apple silicon (detected: $(uname -s)/$(uname -m))."
    fi
    if ! xcode-select -p >/dev/null 2>&1; then
        info "Xcode Command Line Tools are required. Launching Apple's installer..."
        xcode-select --install || true
        die "Finish installing Xcode Command Line Tools (and Xcode.app for iPhoneOS SDK), then re-run ./start.sh."
    fi
    if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
        warn "Full Xcode.app (with iPhoneOS SDK) is required to build ipad_ramdiskd & Keyboard.app."
        printf 'Install Xcode from the Mac App Store (or select it with: sudo xcode-select -s /Applications/Xcode.app).\n'
        die "Xcode iPhoneOS SDK not found."
    fi
    if ! command -v brew >/dev/null 2>&1; then
        info "Homebrew not found on PATH — installing Homebrew automatically (NONINTERACTIVE=1)..."
        if NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"; then
            [ -x /opt/homebrew/bin/brew ] && eval "$(/opt/homebrew/bin/brew shellenv)"
            [ -x /usr/local/bin/brew ] && eval "$(/usr/local/bin/brew shellenv)"
        else
            warn "Automatic Homebrew install failed — continuing (assuming ipsw/irecovery/iproxy/libusb/cmake/ninja/lzfse/python@3.12 are already on PATH)."
        fi
    fi
}

ensure_kdk() {
    if [ "${MACOSONIPAD_KEXTPORT:-1}" = "0" ]; then
        return 0
    fi
    local kdk_found=""
    if kdk_found="$(detect_kdk_root)"; then
        info "KDK ready: $kdk_found"
        return 0
    fi

    local mb="${MAC_BUILD:-26C91}"
    info "Auto-fetching macOS ${MAC_VERSION:-$mb} (${mb}) KDK from dortania/KdkSupportPkg..."
    local extra_args=()
    [ -n "${KDK_URL:-}" ] && extra_args+=(--fallback-url "$KDK_URL")
    kdk_found="$("$PYTHON" "$REPO/tools/fetch_kdk.py" --ensure "$mb" --scratch "$SCRATCH_DIR" "${extra_args[@]+"${extra_args[@]}"}")"
    [ -d "$kdk_found/Extensions" ] || die "Expanded KDK missing Extensions/ at $kdk_found"
    set_config_var "MACOSONIPAD_KEXTPORT" "1"
    reload_config
    info "KDK extracted and ready: $kdk_found"
}

stage_rootfs_tars() {
    local base_tar="${ROOTFS_TAR:-$SCRATCH_DIR/${RELEASE_PROFILE}-${MAC_BUILD}-ipad.tar}"
    local layout="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
    if [ ! -s "${APTICKET:-}" ]; then
        info "Note: APTicket not fetched yet; touchscreen FUD/Multitouch.img4 will be personalized automatically during ./start.sh install after ./start.sh fetch-ticket."
    fi
    if [ "$layout" = "split" ]; then
        local sys_tar="${base_tar%.tar}.system.tar"
        local data_tar="${base_tar%.tar}.data.tar"
        local preboot_tar="${base_tar%.tar}.preboot.tar"
        if [ ! -s "$sys_tar" ] || [ ! -s "$data_tar" ] || [ ! -s "$preboot_tar" ]; then
            info "Staging macOS $MAC_BUILD split-volume archives (Macintosh HD / Data / Preboot) (requires sudo to preserve exact daemon ownership)..."
            run_sudo env "PATH=$PATH" "BOARD=$BOARD" "MACOSONIPAD_VOLUME_LAYOUT=split" "$REPO/scripts/build-rootfs-tar.sh" "$base_tar"
        fi
    elif [ ! -s "$base_tar" ]; then
        info "Staging macOS $MAC_BUILD rootfs archive -> $base_tar (requires sudo to preserve exact daemon ownership)..."
        run_sudo env "PATH=$PATH" "BOARD=$BOARD" "MACOSONIPAD_VOLUME_LAYOUT=single" "$REPO/scripts/build-rootfs-tar.sh" "$base_tar"
    fi
}

cmd_setup() {
    local skip_rootfs=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --no-rootfs) skip_rootfs=1; shift ;;
            *) die "Unknown setup option: $1" ;;
        esac
    done
    info "Bootstrapping macOSOniPad for a self-contained macOS environment..."
    check_host_prereqs

    # 1. Config file
    if [ ! -f "$REPO/config.env" ]; then
        cp "$REPO/config.env.example" "$REPO/config.env"
        info "Created $REPO/config.env from config.env.example"
    fi

    # 2. Homebrew CLI dependencies
    if command -v brew >/dev/null 2>&1; then
        local need_brew=()
        command -v ipsw >/dev/null 2>&1 || need_brew+=(blacktop/tap/ipsw)
        command -v irecovery >/dev/null 2>&1 || need_brew+=(libirecovery)
        command -v iproxy >/dev/null 2>&1 || need_brew+=(libimobiledevice)
        brew list libusb >/dev/null 2>&1 || need_brew+=(libusb)
        command -v cmake >/dev/null 2>&1 || need_brew+=(cmake)
        command -v ninja >/dev/null 2>&1 || need_brew+=(ninja)
        command -v picotool >/dev/null 2>&1 || need_brew+=(picotool)
        command -v lzfse >/dev/null 2>&1 || need_brew+=(lzfse)
        command -v xz >/dev/null 2>&1 || need_brew+=(xz)
        command -v python3.12 >/dev/null 2>&1 || need_brew+=(python@3.12)
        command -v go >/dev/null 2>&1 || need_brew+=(go)
        if [ -n "${need_brew[*]-}" ]; then
            info "Installing missing Homebrew packages: ${need_brew[*]}"
            NONINTERACTIVE=1 HOMEBREW_NO_ENV_HINTS=1 brew install "${need_brew[@]}" </dev/null
        fi
        case "$BOARD" in j317*|j318*|j320*|j321*)
            # A12X: fetch-firmware.sh reads the board files with `ipsw extract --ranged` (v3.1.750 or newer)
            if [[ "$("$IPSW" extract --help 2>&1 || true)" != *"--ranged"* ]]; then
                info "Updating ipsw: $BOARD needs v3.1.750 or newer..."
                NONINTERACTIVE=1 HOMEBREW_NO_ENV_HINTS=1 brew upgrade blacktop/tap/ipsw </dev/null || \
                    warn "Could not update ipsw. Please run: brew upgrade blacktop/tap/ipsw"
            fi
        esac
    else
        info "Warning: Homebrew not found — assuming ipsw/irecovery/iproxy/libusb/cmake/ninja are already on PATH."
    fi

    # 3. Python virtualenv (prefer Homebrew python3.12 over older macOS system python3)
    if [ ! -x "$REPO/.venv/bin/python" ]; then
        local py_bin
        py_bin="$(command -v python3.12 2>/dev/null || command -v python3)"
        info "Creating Python virtualenv at $REPO/.venv using $py_bin..."
        "$py_bin" -m venv "$REPO/.venv"
    fi
    "$REPO/.venv/bin/pip" install -q --upgrade pip
    "$REPO/.venv/bin/pip" install -q -r "$REPO/requirements.txt"

    # Re-source config.env now that .venv/bin/python and Homebrew tools exist
    unset PYTHON
    reload_config
    mkdir -p "$SCRATCH_DIR/ipsw" "$SCRATCH_DIR/src" "$LOG_DIR" "$PERSONAL_DIR" "$REPO/out/tools"

    # 4. Build macvdmtool if missing
    if [ ! -x "$MACVDMTOOL" ]; then
        local vdm_src="$SCRATCH_DIR/src/macvdmtool"
        if [ ! -d "$vdm_src/.git" ]; then
            info "Cloning AsahiLinux/macvdmtool into $vdm_src..."
            git clone --depth 1 https://github.com/AsahiLinux/macvdmtool.git "$vdm_src"
        fi
        info "Building macvdmtool..."
        make -C "$vdm_src"
        cp "$vdm_src/macvdmtool" "$MACVDMTOOL"
    fi

    # 5. Build RP2350 passthrough UF2 if missing or stale (e.g. A12X ace_wake mismatch)
    require_rp2350_board
    if rp2350_uf2_needs_rebuild "$RP2350_UF2"; then
        info "Building RP2350 ($RP2350_BOARD) usbliter8-t8027 passthrough firmware (.uf2)..."
        "$REPO/scripts/build-rp2350.sh" --board "$RP2350_BOARD"
    fi

    # 5b. Auto-download & expand macOS KDK for ported kexts (BT, Pencil, Keychain/Passwords)
    ensure_kdk

    # 6. Auto-download iPadOS + macOS IPSWs (resumable curl) if missing
    if [ ! -s "$IPAD_IPSW" ]; then
        info "Downloading iPadOS IPSW ($IPAD_BUILD) -> $IPAD_IPSW..."
        curl -fL -C - --progress-bar "$IPAD_IPSW_URL" -o "$IPAD_IPSW"
    fi
    if [ ! -s "$MAC_IPSW" ]; then
        info "Downloading macOS IPSW ($MAC_BUILD) -> $MAC_IPSW..."
        curl -fL -C - --progress-bar "$MAC_IPSW_URL" -o "$MAC_IPSW"
    fi

    # 7. Extract firmware + 22G100 iBoot-11881 iBSS/iBEC
    info "Extracting firmware components and proven 22G100 iBoot-11881..."
    "$REPO/scripts/fetch-firmware.sh"

    # 8. Build shims + native Keyboard.app + Rotation Lock.app + Flashlight.app (incremental make ensures updates are never stale)
    info "Building arm64e shims, Keyboard.app, Rotation Lock.app & Flashlight.app..."
    make -C "$REPO/shims" all
    if [ -f "$REPO/keyboard/Makefile" ]; then
        make -C "$REPO/keyboard" SCRATCH_DIR="$SCRATCH_DIR" all
    fi
    if [ -f "$REPO/rotation_control/Makefile" ]; then
        make -C "$REPO/rotation_control" all
    fi
    if [ -f "$REPO/flashlight_control/Makefile" ]; then
        make -C "$REPO/flashlight_control" all
    fi

    # 9. Stage macOS rootfs tar(s) if missing (skipped when wizard stages after fetch-ticket)
    if [ "$skip_rootfs" -eq 0 ]; then
        stage_rootfs_tars
    fi

    info "Bootstrap complete! Next: flash RP2350 (./start.sh flash-rp2350), fetch APTicket (./start.sh fetch-ticket), and rebuild (./start.sh rebuild)."
}

print_dfu_port_guide() {
    printf '     DFU port by Mac model (see https://support.apple.com/120694):\n'
    printf '       - MacBook Pro (Apple silicon): leftmost USB-C port on the left side\n'
    printf '         (14-inch base M4/M5/M6 non-Pro/Max: rightmost USB-C port on the left side)\n'
    printf '       - MacBook Air (Apple silicon): leftmost USB-C port on the left side\n'
    printf '         (2025 or later: rightmost USB-C port on the left side)\n'
    printf '       - Mac mini (Apple silicon): leftmost USB-C port on the back\n'
    printf '         (2025 or later: middle USB-C port on the back)\n'
    printf '       - Mac Studio / iMac: rightmost USB-C port on the back\n'
    printf '       - Mac Pro: top port farthest from power button (tower) or front port closest (rack)\n'
}

print_button_dfu_instructions() {
    printf 'How to enter DFU with the iPad hardware buttons (USB-C Face ID iPad Pro):\n'
    printf '  Important — 3 details specific to USB-C Face ID iPad Pro:\n'
    printf '    1. Physical button mapping (always uses portrait orientation, even in landscape):\n'
    printf '         - Vol Up   = volume button closest to the Top (Power) button\n'
    printf '         - Vol Down = volume button farther from the Top (Power) button\n'
    printf '       (In landscape on a keyboard case with Power on top-left, Vol Up is the left\n'
    printf '        button and Vol Down is the right button — opposite of the software volume HUD.)\n'
    printf '    2. Cable: use a USB-A <-> USB-C data cable (ideally plugged directly into the\n'
    printf '       powered RP2350 USB-A port, or a USB-A hub/port — not a direct Mac USB-C PD cable).\n'
    printf '    3. Timing: hold Top + Vol Down for 3-4 seconds after the screen LED turns black\n'
    printf '       (5+ seconds is right on the edge of booting the Apple logo instead of DFU).\n\n'
    printf '  Button sequence (best done while already plugged into the powered RP2350 USB-A port\n'
    printf '  showing a steady amber LED so you get instant visual confirmation):\n'
    printf '    1. Wake the iPad screen (or start from the Apple logo / powered-on screen).\n'
    printf '    2. Quick-press physical Vol Up (closest to Top button).\n'
    printf '    3. Quick-press physical Vol Down (farther from Top button).\n'
    printf '    4. Press and hold the Top (Power) button until the screen LED turns completely black (~5-10s).\n'
    printf '    5. The instant the screen LED turns black, keep holding Top and immediately press & hold\n'
    printf '       physical Vol Down together for 3-4 seconds.\n'
    printf '    6. Release Top while continuing to hold physical Vol Down (~5-10s, screen stays black).\n'
    printf '       -> On the RP2350, the LED jumps from amber -> blue the instant DFU triggers!\n'
    printf '          You can release Vol Down as soon as the LED turns blue.\n'
}

print_stick_boot_instructions() {
    require_rp2350_board
    banner "Standalone RP2350 USB-Stick Boot Guide (No Mac Required)"
    printf 'Your %s dongle now boots macOS %s directly from the iPad NVMe.\n\n' "$RP2350_BOARD_LABEL" "${MAC_VERSION:-27.3.1}"
    printf 'Wiring:\n'
    printf '  1. Power the RP2350 from any USB-C/USB power source (wall charger, power bank, or Mac).\n'
    if [ "$RP2350_LED_TYPE" = "single" ]; then
        printf '     Wait ~2s for its LED to breathe (Stick Mode) or slow-blink (Dev Mode).\n'
    elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
        printf '     Wait ~2s for its LED to turn steady amber (armed and waiting for DFU).\n'
    else
        printf '     Wait ~2s for the board to finish booting and arm.\n'
    fi
    if [ "$RP2350_BOARD" = "waveshare_rp2350_usb_a" ]; then
        printf '  2. Connect the iPad to the RP2350 USB-A port using a short USB-A <-> USB-C data cable.\n\n'
    elif [ "$RP2350_BOARD" = "waveshare_rp2350_usb_c" ]; then
        printf '  2. Connect the iPad to the RP2350 PIO USB-C port (configured for host mode).\n\n'
    elif [ "$RP2350_BOARD" = "waveshare_rp2350_usb_cm" ]; then
        printf '  2. Plug the RP2350 USB-C plug into the iPad (its CC resistor has to be on "Source", see the README).\n\n'
    else
        printf '  2. Connect the iPad to your PIO-USB breakout on %s using a short USB data cable.\n\n' "$RP2350_PIO_PINS"
    fi
    local autostart=0
    case "$BOARD:$RP2350_BOARD" in
        j31[78]*:waveshare_rp2350_usb_[ac]|j32[01]*:waveshare_rp2350_usb_[ac]) autostart=1 ;;
    esac
    if [ "$autostart" -eq 1 ]; then
        # The recovery screen of an A12X iPad does not answer on USB behind these boards, so the LED cannot guide you
        printf 'How to enter DFU on the 2018 iPad Pro (A12X), starting from the switched-off iPad:\n'
        printf '  1. Shut the iPad down, unplug every cable from it, and wait 10 seconds.\n'
        printf '  2. Hold Top + physical Vol Down (farther from the Top button) and plug the RP2350 cable in.\n'
        printf '  3. Release Top after 4 seconds, keep holding Vol Down until the LED turns blue.\n'
        printf '  macOS starts by itself about 15 seconds after the LED has turned green. Leave the iPad plugged in.\n'
        printf '  If the iPad starts iPadOS instead, the exploit missed: start again at step 1.\n'
    elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
        printf 'Easiest way into DFU — let the LED guide you, starting from the iPad recovery screen:\n'
        printf '  1. Tap BOOT on the RP2350. The LED blinks amber for 3 seconds: get ready.\n'
        printf '  2. White/magenta: hold Top + physical Vol Down (farther from the Top button).\n'
        printf '  3. Steady magenta: release Top, keep holding Vol Down until the LED turns blue.\n'
        printf '     Red means the iPad did not reach DFU: tap BOOT and try again.\n'
        printf '  The RP2350 reboots the iPad itself at the right moment, so this works only from the\n'
        printf '  recovery screen (the LED flashes green while it sees the iPad there).\n\n'
        printf 'Without the recovery screen:\n'
    fi
    [ "$autostart" -eq 1 ] || print_button_dfu_instructions
    if [ "$RP2350_BOARD" = "waveshare_rp2350_usb_cm" ]; then
        printf '\nOne more step on this board, when the LED blinks white after blue:\n'
        printf '  Unplug the power cable from the RP2350 for ~3 seconds (the LED must go out), then plug it\n'
        printf '  back in. The RP2350 stays in the iPad and continues on its own. Without this macOS does not start.\n'
    fi
    printf '\nRP2350 LED sequence & dual-mode toggle (persisted in RP2350 flash):\n'
    if [ "$RP2350_LED_TYPE" = "single" ]; then
        printf '  - Breathing LED:  Standalone Stick Mode (Experimental) — waiting for DFU (boots macOS from NVMe, no Mac)\n'
        printf '  - Slow blink:     Dev Passthrough Mode — waiting for DFU (for Mac USB / UART / ramdisk)\n'
        printf '    -> Press BOOTSEL once while idle to toggle modes (persisted in flash across unplugs/reboots).\n'
        printf '  - Fast blink:     running DFU stage (~1-2s) / rapid blink = uploading iBSS-stick (~12s)\n'
        printf '  - Solid ON:       [Stick Mode] macOS %s booting directly from NVMe / [Dev Mode] pwned DFU ready\n' "${MAC_VERSION:-27.3.1}"
        printf '  - LED OFF:        DFU stage missed (auto-rearms in 1.5s — force-restart iPad & retry DFU).\n'
    elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
        printf '  - Steady amber:   Standalone Stick Mode (Experimental) — waiting for DFU (boots macOS from NVMe, no Mac)\n'
        printf '  - Steady magenta: Dev Passthrough Mode — waiting for DFU (for Mac USB / UART / ramdisk)\n'
        printf '    -> Hold the BOOT button for 3 seconds while idle (steady amber or magenta) to toggle modes;\n'
        printf '       the selection is saved in flash and persists across unplugs/reboots.\n'
        if [ "$RP2350_BOARD" = "waveshare_rp2350_usb_a" ] || [ "$RP2350_BOARD" = "waveshare_rp2350_usb_c" ]; then
            printf '       (Hold the RP2350 board upright with the USB-C port at the bottom: BOOT is the\n'
            printf '        button on the right. Holding BOOT before plugging in enters BOOTSEL flashing mode.)\n'
        fi
        printf '  - Solid blue:     running DFU stage (~1-2s)\n'
        printf '  - Blinking cyan:  [Stick Mode] uploading iBSS-stick (~12s) + triggering NVMe fsboot\n'
        printf '  - Solid green:    [Stick Mode] macOS %s booting directly from NVMe\n' "${MAC_VERSION:-27.3.1}"
        printf '                    [Dev Mode]   pwned DFU ready — move iPad to Mac DFU port\n'
        printf '                    (Auto-rearms back to amber/magenta within <1s after disconnect.)\n'
        printf '  - Solid red:      DFU stage missed (auto-rearms in 1.5s — force-restart iPad & retry DFU).\n'
    else
        printf '  - Onboard LED is not driven for generic board "%s" — check USB serial logs if needed.\n' "$RP2350_BOARD"
        printf '  - Tap BOOT/BOOTSEL while idle to toggle Stick Mode <-> Dev Passthrough Mode (persisted in flash).\n'
    fi
    printf '                    (If button-DFU consistently fails on another iPad/cable, flash\n'
    printf '                     the alternate layout with: ./start.sh flash-stick --fallback --board %s)\n\n' "$RP2350_BOARD"
    printf 'Notes:\n'
    printf '  - Stock iPadOS is untouched: a normal reboot (without the RP2350) boots iPadOS.\n'
    printf '  - Updating the macOS kernelcache/DT/TrustCache later only requires updating Preboot\n'
    printf '    (./start.sh rebuild && ./start.sh stage-stick) — no need to re-flash the RP2350.\n'
    printf '  - Fast dev iteration: toggle RP2350 to magenta (Dev Mode), then run ./start.sh boot\n'
    printf '    to boot from NVMe in ~5s with full SBU UART logging (no 46 MB USB upload).\n'
}

cmd_flash_rp2350() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --board) RP2350_BOARD="${2:?--board requires a board name}"; shift 2 ;;
            --board=*)
                RP2350_BOARD="${1#*=}"
                [ -n "$RP2350_BOARD" ] || die "--board requires a non-empty board name"
                shift
                ;;
            *) die "Unknown option: $1 (use --board <rp2350_board>)" ;;
        esac
    done
    require_rp2350_board
    banner "Flash $RP2350_BOARD_LABEL Dongle"

    if rp2350_uf2_needs_rebuild "$RP2350_UF2"; then
        info "RP2350 firmware (.uf2) for $RP2350_BOARD is missing or outdated for $BOARD — building it now..."
        "$REPO/scripts/build-rp2350.sh" --board "$RP2350_BOARD"
    fi

    printf 'Firmware ready: %s\n\n' "$RP2350_UF2"
    printf 'How to put your %s into BOOTSEL flashing mode:\n' "$RP2350_BOARD_LABEL"
    printf '  1. Unplug the RP2350 from your Mac (and make sure nothing is plugged into its PIO-USB port).\n'
    printf '  2. Press and hold the "BOOT" / "BOOTSEL" button on the RP2350 board\n'
    if [ "$RP2350_BOARD" = "waveshare_rp2350_usb_a" ] || [ "$RP2350_BOARD" = "waveshare_rp2350_usb_c" ]; then
        printf '     (hold the board upright with the USB-C port at the bottom — BOOT is the button on the right).\n'
    fi
    printf '  3. While still holding "BOOT", plug the RP2350 into any USB port on your Mac.\n'
    printf '  4. Wait 1 second, then release the "BOOT" button.\n'
    printf '     (A removable drive named "RP2350" will appear on your Mac.)\n'

    while true; do
        pause_enter "Press Return once the RP2350 is plugged in (BOOTSEL mode), or press Ctrl-C to abort..."

        local vol=""
        local i=0
        info "Looking for RP2350 in BOOTSEL mode..."
        while [ "$i" -lt 15 ]; do
            if command -v picotool >/dev/null 2>&1 && picotool info >/dev/null 2>&1; then
                vol="PICOTOOL"
                break
            fi
            for cand in /Volumes/RP2350 /Volumes/RPI-RP2; do
                if [ -d "$cand" ]; then
                    vol="$cand"
                    break 2
                fi
            done
            sleep 1
            i=$((i + 1))
        done

        if [ "$vol" = "PICOTOOL" ]; then
            info "Detected RP2350 via picotool — erasing flash & flashing passthrough UF2..."
            picotool erase -a
            picotool load -f -v -x "$RP2350_UF2"
            break
        elif [ -n "$vol" ]; then
            info "Detected BOOTSEL drive at $vol — copying UF2..."
            cp "$RP2350_UF2" "$vol/"
            sync
            sleep 2
            break
        else
            warn "Did not detect /Volumes/RP2350 (or BOOTSEL device via picotool)."
            printf 'Tip: Make sure you hold BOOT *before* plugging the RP2350 into your Mac.\n'
            if ! ask_yes_no "Try detecting the RP2350 again?" "Y"; then
                return 1
            fi
        fi
    done

    mkdir -p "$PERSONAL_DIR"
    printf 'passthrough\n' > "$PERSONAL_DIR/.rp2350_mode"
    printf '\n[+] %s flashed (passthrough mode).\n' "$RP2350_BOARD_LABEL"
    if [ "$RP2350_LED_TYPE" = "single" ]; then
        printf '    - Within ~2 seconds it should reboot and show a breathing LED (armed & ready).\n'
        printf '    - Fast blink = running, solid ON = pwned DFU ready, OFF = failed (auto-rearms).\n'
    elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
        printf '    - Within ~2 seconds it should reboot and show a steady orange LED.\n'
        printf '    - Steady orange means it is armed and ready to exploit an iPad in DFU.\n'
    else
        printf '    - Within ~2 seconds it should reboot and arm (no onboard LED is driven for "%s").\n' "$RP2350_BOARD"
        printf '    - Connect your PIO-USB breakout on %s.\n' "$RP2350_PIO_PINS"
    fi
    printf '    - You only need to flash the RP2350 once (you can keep it plugged into a Mac USB port).\n'
}

cmd_fetch_ticket() {
    banner "Fetch Device-Specific Apple APTicket (TSS)"

    if [ -s "$APTICKET" ]; then
        info "APTicket already present at $APTICKET — skipping fetch."
        return 0
    fi

    printf 'Each iPad needs its own Apple-signed APTicket (tied to your iPad ECID).\n'
    printf 'This fetches a small manifest (~100 KB) directly from Apple TSS — no extra IPSW download.\n\n'
    printf 'Steps:\n'
    printf '  1. Connect your iPad directly to your Mac DFU USB-C port with a USB-C to USB-C 3.0+ data cable\n'
    printf '     (any USB 3.0/5 Gbps+ USB-C cable — not a USB 2.0 charging cable such as the one from the box).\n'
    print_dfu_port_guide
    printf '  2. Unlock your iPad (or leave it in Recovery/DFU) — we will put it into DFU automatically.\n'

    while true; do
        pause_enter "Press Return once the iPad is plugged directly into your Mac DFU port..."

        local mode
        mode="$("$IRECOVERY" -q 2>/dev/null | sed -n 's/^MODE: *//p' | head -1 || true)"
        if [ "$mode" != "DFU" ] && [ "$mode" != "Recovery" ]; then
            info "Putting iPad into DFU via macvdmtool..."
            local vdm_out=""
            if ! vdm_out="$(run_sudo "$MACVDMTOOL" dfu 2>&1)" || \
               printf '%s\n' "$vdm_out" | grep -q "No connection detected" || \
               ! printf '%s\n' "$vdm_out" | grep -q "Rebooting target into DFU mode... OK"; then
                [ -n "$vdm_out" ] && printf '%s\n' "$vdm_out" >&2
                warn "macvdmtool dfu failed. Check that you are using the Mac's DFU USB-C port and a USB-C 3.0+ data cable (not a charging cable)."
                if ! ask_yes_no "Retry?" "Y"; then
                    return 1
                fi
                continue
            fi
            sleep 3
        fi

        info "Querying iPad ECID/nonce and requesting Apple TSS ticket..."
        if "$REPO/scripts/make-ticket.sh" fetch && [ -s "$APTICKET" ]; then
            info "APTicket saved to $APTICKET!"
            printf '\nNote: Because we queried DFU directly from your Mac to fetch the ticket,\n'
            printf 'the next step will cleanly re-enter DFU before using the RP2350.\n'
            return 0
        fi

        warn "Failed to fetch APTicket. Make sure your Mac is online and the iPad is detected in DFU/Recovery."
        if ! ask_yes_no "Retry fetching APTicket?" "Y"; then
            return 1
        fi
    done
}

cmd_fetch_cellular_ticket() {
    banner "Fetch Per-Device Apple Baseband Activation Ticket (Cellular iPads)"

    local force=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --force) force=1; shift ;;
            *) die "Unknown fetch-cellular-ticket option: $1" ;;
        esac
    done

    local dst="${CELLULAR_TICKET:-$PERSONAL_DIR/activation_ticket}"
    if [ "$force" -eq 0 ] && [ -s "$dst" ]; then
        info "Cellular activation ticket already present at $dst ($(stat -f%z "$dst") bytes) — skipping fetch."
        return 0
    fi

    printf 'Built-in LTE modems (Intel ICE19 on j418/j421) require your iPad'\''s own Apple activation\n'
    printf 'ticket on every macOS boot (without it, the modem caps cellular traffic at ~8 KB).\n'
    printf 'This step runs a ~3-second official Apple activation handshake while the iPad is booted\n'
    printf 'in stock iPadOS, extracts WildcardTicket to %s (mode 0600),\n' "$dst"
    printf 'and immediately restores iPadOS to Activated with zero data loss.\n\n'
    printf 'Before continuing:\n'
    printf '  1. Make sure this Mac has internet access (to reach albert.apple.com) and your iPad\n'
    printf '     has a SIM card inserted.\n'
    printf '  2. Boot the iPad into stock iPadOS, unlock the screen, and connect to this Mac via USB.\n'
    printf '     Tap "Trust This Computer" if prompted.\n'
    printf '  3. Temporarily turn OFF Find My iPad (required by Apple Activation Lock during\n'
    printf '     the 3-second re-activation handshake):\n'
    printf '       Settings -> [Your Name] -> Find My -> Find My iPad -> Off\n'
    printf '     (No data is erased; you can turn Find My iPad right back ON afterward.\n'
    printf '     If interrupted mid-step, simply connect to Wi-Fi on the iPad to re-activate.)\n'

    if ! "$PYTHON" -c "import pymobiledevice3" >/dev/null 2>&1; then
        info "Installing pymobiledevice3 into $REPO/.venv (first-time cellular setup)..."
        if [ -x "$REPO/.venv/bin/pip" ]; then
            "$REPO/.venv/bin/pip" install -q pymobiledevice3 || warn "Failed to install pymobiledevice3 — check internet access and retry."
        else
            "$PYTHON" -m pip install -q pymobiledevice3 || warn "Failed to install pymobiledevice3 — check internet access and retry."
        fi
    fi

    while true; do
        pause_enter "Press Return once your iPad is unlocked in iPadOS with Find My iPad temporarily OFF..."
        local rc=0
        local extra=()
        [ "$force" -eq 1 ] && extra+=(--force)
        "$PYTHON" "$REPO/tools/fetch_cellular_ticket.py" --out "$dst" "${extra[@]+"${extra[@]}"}" || rc=$?
        if [ "$rc" -eq 0 ] && [ -s "$dst" ]; then
            info "Cellular activation ticket saved to $dst (mode 0600)."
            printf '\n[+] You can now turn Find My iPad back ON in iPadOS Settings if desired.\n'
            return 0
        elif [ "$rc" -eq 2 ]; then
            warn "Find My iPad is still enabled — please turn it OFF temporarily in iPadOS Settings, then retry."
        else
            warn "Could not fetch cellular activation ticket (exit $rc)."
        fi
        if ! ask_yes_no "Retry fetching cellular activation ticket?" "Y"; then
            warn "Skipped cellular activation ticket. You can run './start.sh fetch-cellular-ticket' anytime later."
            return 1
        fi
    done
}

cmd_stage_stick() {
    local set="${1:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
    shift || true
    "$REPO/scripts/stage-nvme-boot.sh" "$set" "$@"
}

cmd_build_stick() {
    local set=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --board) RP2350_BOARD="${2:?--board requires a board name}"; shift 2 ;;
            --board=*)
                RP2350_BOARD="${1#*=}"
                [ -n "$RP2350_BOARD" ] || die "--board requires a non-empty board name"
                shift
                ;;
            -*) die "Unknown option: $1 (use [bootset] [--board <rp2350_board>])" ;;
            *)
                [ -z "$set" ] || die "Unexpected argument: $1"
                set="$1"; shift
                ;;
        esac
    done
    require_rp2350_board
    set="${set:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
    "$REPO/scripts/build-rp2350-stick.sh" "$set" --board "$RP2350_BOARD"
}

cmd_flash_stick() {
    local variant="vdm"
    while [ $# -gt 0 ]; do
        case "$1" in
            --fallback) variant="fallback"; shift ;;
            --vdm) variant="vdm"; shift ;;
            --board) RP2350_BOARD="${2:?--board requires a board name}"; shift 2 ;;
            --board=*)
                RP2350_BOARD="${1#*=}"
                [ -n "$RP2350_BOARD" ] || die "--board requires a non-empty board name"
                shift
                ;;
            *) die "Unknown option: $1 (use --vdm, --fallback, or --board <rp2350_board>)" ;;
        esac
    done
    require_rp2350_board
    local uf2="$REPO/out/rp2350/usbliter8.${RP2350_BOARD}.stick264.${variant}.uf2"
    if rp2350_uf2_needs_rebuild "$uf2" || [ "$uf2" -ot "$REPO/scripts/rp2350-stick-dfu-guide.patch" ]; then
        info "Stick UF2 for $RP2350_BOARD is missing or outdated for $BOARD — building now..."
        cmd_build_stick --board "$RP2350_BOARD"
    fi
    [ -s "$uf2" ] || die "Missing stick UF2: $uf2"

    banner "Flash Experimental Standalone $RP2350_BOARD_LABEL macOS Boot Stick ($variant)"
    printf 'UF2: %s (%s)\n\n' "$uf2" "$(du -h "$uf2" | awk '{print $1}')"
    printf 'Steps:\n'
    printf '  1. Unplug the %s dongle.\n' "$RP2350_BOARD_LABEL"
    printf '  2. Hold down its BOOT / BOOTSEL button'
    if [ "$RP2350_BOARD" = "waveshare_rp2350_usb_a" ] || [ "$RP2350_BOARD" = "waveshare_rp2350_usb_c" ]; then
        printf ' (hold the board upright with the USB-C port at the\n     bottom — BOOT is the button on the right)'
    fi
    printf ', plug it into your Mac, then release BOOT.\n'
    printf '  3. Press Return once plugged in.\n'

    while true; do
        pause_enter "Press Return once the RP2350 is plugged in while holding BOOT..."
        local vol="" i=0
        info "Looking for RP2350 in BOOTSEL mode..."
        while [ "$i" -lt 15 ]; do
            if command -v picotool >/dev/null 2>&1 && picotool info >/dev/null 2>&1; then
                vol="PICOTOOL"
                break
            fi
            for cand in /Volumes/RP2350 /Volumes/RPI-RP2; do
                if [ -d "$cand" ]; then
                    vol="$cand"
                    break 2
                fi
            done
            sleep 1
            i=$((i + 1))
        done

        if [ "$vol" = "PICOTOOL" ]; then
            info "Detected RP2350 via picotool — erasing flash & flashing standalone stick UF2..."
            picotool erase -a
            picotool load -f -v -x "$uf2"
            break
        elif [ -n "$vol" ]; then
            info "Detected BOOTSEL drive at $vol — copying standalone stick UF2..."
            cp "$uf2" "$vol/"
            sync
            sleep 2
            break
        else
            warn "Did not detect RP2350 in BOOTSEL mode."
            if ! ask_yes_no "Retry?" "Y"; then
                return 1
            fi
        fi
    done

    mkdir -p "$PERSONAL_DIR"
    printf 'stick\n' > "$PERSONAL_DIR/.rp2350_mode"
    printf '\n[+] Standalone macOS boot stick flashed!\n\n'
    print_stick_boot_instructions
}

cmd_setup_stick() {
    local set=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --board) RP2350_BOARD="${2:?--board requires a board name}"; shift 2 ;;
            --board=*)
                RP2350_BOARD="${1#*=}"
                [ -n "$RP2350_BOARD" ] || die "--board requires a non-empty board name"
                shift
                ;;
            -*) die "Unknown option: $1 (use [bootset] [--board <rp2350_board>])" ;;
            *)
                [ -z "$set" ] || die "Unexpected argument: $1"
                set="$1"; shift
                ;;
        esac
    done
    require_rp2350_board
    set="${set:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
    banner "Experimental: Standalone RP2350 USB-Stick Mode (Untethered)"
    printf 'This experimental mode configures your iPad and %s dongle so you\n' "$RP2350_BOARD_LABEL"
    printf 'can boot macOS %s anywhere with no Mac connected — just plug into the RP2350 & enter DFU.\n' "${MAC_VERSION:-27.3.1}"
    printf '(You can switch back to standard Mac-tethered RP2350 passthrough mode anytime from the menu.)\n\n'

    # 1. Ensure bootset with iBSS-stick.patched.raw & fsboot/ objects exists
    local bd="$REPO/out/boot/$set"
    if [ ! -s "$bd/iBSS-stick.patched.raw" ] || [ ! -s "$bd/fsboot/kernelcache" ] || [ ! -s "$bd/fsboot/devicetree.img4" ]; then
        info "Building $set bootset (including iBSS-stick & NVMe fsboot objects)..."
        "$REPO/scripts/build-bootset.sh" "$set"
        verify_bootset "$set"
    fi

    # 2. Ensure NVMe fsboot payload is staged onto iPad Preboot volume
    local need_stage=1
    if [ -f "$PERSONAL_DIR/.nvme_stick_staged" ]; then
        local prev_stage
        prev_stage="$(cat "$PERSONAL_DIR/.nvme_stick_staged")"
        printf 'NVMe fsboot files were previously staged: %s\n' "$prev_stage"
        if ! ask_yes_no "Re-stage updated NVMe boot files onto the iPad Preboot volume?" "N"; then
            need_stage=0
        fi
    fi

    if [ "$need_stage" -eq 1 ]; then
        printf '\nStep 1/3 — Stage NVMe boot files (~46 MB) onto iPad Preboot (%s):\n' "${PREBOOT_SPEC:-/System/Volumes/Preboot}"
        printf '  Works automatically via either:\n'
        printf '    - USB installer ramdisk (if iPad is currently in ramdisk mode), OR\n'
        printf '    - SSH over Wi-Fi (port 2222) while macOS is booted on the iPad.\n\n'
        while true; do
            if cmd_stage_stick "$set"; then
                break
            fi
            warn "Could not stage NVMe boot files onto the iPad."
            printf 'Options:\n'
            printf '  - Make sure macOS is booted on the iPad and joined to the same Wi-Fi (or boot ramdisk).\n'
            if ask_yes_no "Retry staging NVMe boot files?" "Y"; then
                continue
            fi
            if ask_yes_no "Skip staging for now and still build/flash the RP2350 stick UF2?" "N"; then
                break
            fi
            return 1
        done
    fi

    # 3. Build standalone RP2350 stick UF2
    printf '\nStep 2/3 — Build standalone RP2350 (%s) USB-stick firmware (.uf2)...\n' "$RP2350_BOARD"
    cmd_build_stick "$set" --board "$RP2350_BOARD"

    # 4. Flash standalone RP2350 stick UF2
    printf '\nStep 3/3 — Flash standalone USB-stick firmware onto your %s...\n' "$RP2350_BOARD_LABEL"
    if ask_yes_no "Flash the standalone USB-stick firmware onto your RP2350 now?" "Y"; then
        cmd_flash_stick --board "$RP2350_BOARD"
    else
        printf '\nYou can flash it anytime with: ./start.sh flash-stick --board %s\n\n' "$RP2350_BOARD"
        print_stick_boot_instructions
    fi
}

cmd_boot_nvme() {
    local set="${1:-${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}}"
    shift || true
    local uart_secs=45
    local from_recovery=0 serial_ok=1
    while [ $# -gt 0 ]; do
        case "$1" in
            --uart-secs) uart_secs="${2:?--uart-secs requires integer}"; shift 2 ;;
            --from-recovery) from_recovery=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done
    local bd="$REPO/out/boot/$set"
    [ -s "$bd/iBSS-stick.patched.raw" ] || die "Missing $bd/iBSS-stick.patched.raw — run ./start.sh rebuild first."

    if [ "$from_recovery" -eq 0 ]; then
        info "Uploading iBSS-stick.patched.raw ($set) to pwned DFU (NVMe fsboot)..."
        "$PYTHON" "$SEND_IBSS" "$bd/iBSS-stick.patched.raw" --pwned-timeout 120 || \
            die "iBSS upload failed (no iPad in pwned DFU?)."
        info "Waiting for iBoot-11881 Recovery mode..."
        wait_recovery 45 || die "Timed out waiting for Recovery mode after iBSS-stick upload."
        sleep 1
    fi
    assert_iboot_11881

    local rc=0
    if no_serial_over_usb2_cable; then
        serial_ok=0
    elif [ "${MACOSONIPAD_AUTO_SERIAL:-1}" = "1" ] && [ -x "$MACVDMTOOL" ]; then
        info "Enabling USB-C SBU UART serial console (/dev/cu.debug-console)..."
        run_sudo "$MACVDMTOOL" serial || { serial_ok=0; warn "macvdmtool serial returned non-zero (continuing)"; }
    fi

    if [ "$serial_ok" -eq 0 ] || [ ! -e /dev/cu.debug-console ]; then
        info "Triggering NVMe fsboot via 'bootx' without UART log (no serial connection) — watch the iPad screen."
        "$IRECOVERY" -c bootx
        return 0
    fi

    local log_file="$LOG_DIR/${set}-nvme-$(date +%Y%m%d-%H%M%S).log"
    info "Triggering NVMe fsboot via 'bootx' and capturing SBU UART (up to ${uart_secs}s) -> $log_file"
    "$PYTHON" - "$IRECOVERY" "$log_file" "$uart_secs" <<'PY' || rc=$?
import os, select, subprocess, sys, termios, time

irec, log_path, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
fd = os.open("/dev/cu.debug-console", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
attrs = termios.tcgetattr(fd)
attrs[0] = attrs[1] = attrs[3] = 0
attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
attrs[4] = attrs[5] = termios.B115200
termios.tcsetattr(fd, termios.TCSANOW, attrs)
while select.select([fd], [], [], 0.1)[0]:
    try:
        os.read(fd, 4096)
    except BlockingIOError:
        break

p = subprocess.Popen([irec, "-c", "bootx"])
total = 0
panic_seen_at = None
panic_done_at = None
last_rx_at = time.monotonic()
tail_buf = b""
milestones: list[str] = []
MILESTONE_MARKERS = [
    ("kernel", (b"Darwin Kernel Version", b"iBoot", b"Kernel slide:")),
    ("rootfs", (b"apfs_vfsop_mountroot", b"BSD root:", b"root device")),
    ("userspace", (b"launchd", b"WindowServer", b"ipad#")),
]
PANIC_START = (b"panic(cpu ", b"Debugger message: panic", b"AppleSMC detected kPanicBegin")
PANIC_END = (
    b"Please go to https://panic.apple.com",
    b"Attempting system restart",
    b"Debugger synchronization timed out",
)
stopped_reason = None
try:
    with open(log_path, "wb") as lf:
        t0 = time.monotonic()
        while True:
            now = time.monotonic()
            elapsed = now - t0
            if elapsed >= secs:
                break
            if panic_done_at is not None and (now - panic_done_at) >= 1.5:
                stopped_reason = f"panic finished at {elapsed:.1f}s"
                break
            if panic_seen_at is not None and (now - last_rx_at) >= 4.0:
                stopped_reason = f"panic quiet for 4s at {elapsed:.1f}s"
                break
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    chunk = b""
                if chunk:
                    total += len(chunk)
                    last_rx_at = time.monotonic()
                    lf.write(chunk); lf.flush()
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                    tail_buf = (tail_buf + chunk)[-8192:]
                    for label, pats in MILESTONE_MARKERS:
                        if label not in milestones and any(m in tail_buf for m in pats):
                            milestones.append(label)
                    if panic_seen_at is None and any(m in tail_buf for m in PANIC_START):
                        panic_seen_at = last_rx_at
                    if panic_done_at is None and any(m in tail_buf for m in PANIC_END):
                        panic_done_at = last_rx_at
                        if panic_seen_at is None:
                            panic_seen_at = last_rx_at
finally:
    os.close(fd)

try:
    rc = p.wait(timeout=10)
except subprocess.TimeoutExpired:
    p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
    rc = 0 if total > 0 else 1
if panic_seen_at is not None:
    print(f"\n[macOSOniPad] Error: kernel panic detected ({stopped_reason or 'panic'}; {total} bytes saved to {log_path})", file=sys.stderr)
    sys.exit(2)
if rc != 0:
    print(f"\n[macOSOniPad] Error: irecovery bootx exited with status {rc}", file=sys.stderr)
    sys.exit(rc)
if total == 0:
    print(f"\n[macOSOniPad] Error: no UART output received after bootx ({secs:.0f}s): the kernel hangs early, or its serial console does not reach this Mac (log: {log_path})", file=sys.stderr)
    sys.exit(3)
ms_str = ", ".join(milestones) if milestones else "serial-active"
print(f"\n[macOSOniPad] Boot UART verified (milestones: {ms_str}; {total} bytes saved to {log_path})")
PY
    if [ "$rc" -eq 3 ] && silent_boot_ok; then rc=0; fi
    return "$rc"
}

cmd_rebuild() {
    local rd_set="${RAMDISK_NAME:-ramdisk${IPAD_VERSION:-27.3.1}-${BOARD}}"
    local mac_set="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
    info "Rebuilding ${rd_set} and ${mac_set}..."
    "$REPO/scripts/build-ramdisk.sh" "$rd_set"
    "$REPO/scripts/build-bootset.sh" "$mac_set"
    verify_bootset "$rd_set"
    verify_bootset "$mac_set"
    PYTHONPATH="$REPO" "$PYTHON" -m patcher.verify_static --board "$BOARD"
    info "All bootsets built and strictly verified."
}

cmd_dfu() {
    [ -x "$MACVDMTOOL" ] || die "Missing $MACVDMTOOL — run ./run.sh setup first."
    info "Triggering clean USB-PD VDM DFU on Mac DFU port (zero USB probing afterwards)..."
    local out
    out="$(run_sudo "$MACVDMTOOL" dfu 2>&1)" || { printf '%s\n' "$out" >&2; die "macvdmtool dfu failed"; }
    printf '%s\n' "$out"
    if printf '%s\n' "$out" | grep -q "No connection detected"; then
        die "No iPad detected on Mac DFU port. Reseat USB-C cable (or force-restart iPad: VolUp, VolDown, hold Power)."
    fi
    if ! printf '%s\n' "$out" | grep -q "Rebooting target into DFU mode... OK"; then
        die "macvdmtool did not confirm DFU reboot."
    fi
    # CRITICAL RULE: NEVER run `irecovery -q` or open the USB DFU device on the Mac here!
    # Any USB control transfer on the Mac alters SecureROM's heap layout before RP2350 sees it.
    info "Clean VDM DFU active! Move iPad straight to the freshly power-cycled RP2350 USB-A port."
}

cmd_ibss() {
    local set="${1:?usage: ./run.sh ibss <bootset>}"
    local bd="$REPO/out/boot/$set"
    verify_bootset "$set"
    [ -f "$SEND_IBSS" ] || die "Missing $SEND_IBSS"

    info "Uploading verified 22G100 iBSS ($set) to pwned DFU (works on RP2350 or direct Mac USB-C!)..."
    "$PYTHON" "$SEND_IBSS" "$bd/iBSS.patched.raw" --pwned-timeout 120 || \
        die "iBSS upload failed (no iPad in pwned DFU?)."
    info "Waiting for iBoot-11881 Recovery mode..."
    wait_recovery 45 || die "Timed out waiting for Recovery mode after iBSS upload."
    sleep 1
    assert_iboot_11881
    info "Success: Patched 22G100 iBoot-11881 is live."
}

cmd_boot_from_recovery() {
    local set="${1:?usage: ./run.sh boot-from-recovery <bootset> [--uart-secs N] [--single-user]}"
    shift
    local uart_secs=25
    local single_user=0 serial_ok=1
    while [ $# -gt 0 ]; do
        case "$1" in
            --uart-secs) uart_secs="${2:?--uart-secs requires integer}"; shift 2 ;;
            --single-user|-s) single_user=1; shift ;;
            *) die "Unknown option: $1" ;;
        esac
    done

    local bd="$REPO/out/boot/$set"
    verify_bootset "$set"

    local ibec_img="$bd/iBEC.img4"
    local bootargs_file="$bd/BOOTARGS.txt"
    if [ "$single_user" -eq 1 ]; then
        [ -s "$bd/iBEC-single.img4" ] || die "Missing $bd/iBEC-single.img4 — rebuild bootset first."
        ibec_img="$bd/iBEC-single.img4"
        bootargs_file="$bd/BOOTARGS-single.txt"
    fi

    info "Verifying iPad is in patched iBoot-11881 Recovery on direct Mac USB..."
    wait_recovery 15 || die "iPad not detected in Recovery mode on Mac USB."
    assert_iboot_11881

    local rc=0
    if no_serial_over_usb2_cable; then
        serial_ok=0
    elif [ "${MACOSONIPAD_AUTO_SERIAL:-1}" = "1" ] && [ -x "$MACVDMTOOL" ]; then
        info "Enabling USB-C SBU UART serial console (/dev/cu.debug-console)..."
        run_sudo "$MACVDMTOOL" serial || { serial_ok=0; warn "macvdmtool serial returned non-zero (continuing boot)"; }
    fi

    info "[1/6] Chainloading patched 22G100 iBEC with boot-args ($(cat "$bootargs_file"))..."
    "$IRECOVERY" -f "$ibec_img"
    "$IRECOVERY" -c go
    sleep 3
    wait_recovery 45 || die "Timed out waiting for iBEC Recovery mode after 'go'."
    assert_iboot_11881

    info "[2/6] Loading DeviceTree + TrustCache..."
    "$IRECOVERY" -f "$bd/devicetree.img4"
    "$IRECOVERY" -c devicetree
    "$IRECOVERY" -f "$bd/trustcache.img4"
    "$IRECOVERY" -c firmware

    if [ -f "$bd/ramdisk.img4" ]; then
        info "[3/6] Loading RestoreRamDisk ($(du -h "$bd/ramdisk.img4" | awk '{print $1}')) at full USB 2.0 speed..."
        "$IRECOVERY" -f "$bd/ramdisk.img4"
        "$IRECOVERY" -c ramdisk
    else
        info "[3/6] No ramdisk (direct APFS root boot)."
    fi

    info "[4/6] Loading personalized coprocessor firmwares (GPU, SIO, AOP, ISP, AVE2, ANE)..."
    local ib="${IPAD_BUILD:?IPAD_BUILD unset}"
    local ipad_fw
    ipad_fw="$(find "$SCRATCH_DIR/fw/ipad_${ib}" -maxdepth 1 -mindepth 1 -type d -name "${ib}__*" ! -name '._*' | head -n 1)"
    local boot_board gfx_im4p sio_im4p board_aop board_isp board_ave board_ane
    boot_board="$(sed -n '1p' "$bd/BOARD.txt")"
    gfx_im4p="$(sed -n '2p' "$bd/BOARD.txt")"
    sio_im4p="$(sed -n '3p' "$bd/BOARD.txt")"
    board_aop="$(sed -n '4p' "$bd/BOARD.txt")"
    board_isp="$(sed -n '5p' "$bd/BOARD.txt")"
    board_ave="$(sed -n '6p' "$bd/BOARD.txt")"
    board_ane="$(sed -n '7p' "$bd/BOARD.txt")"
    "$IPSW" img4 create --im4p "$gfx_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/gfx-${boot_board}.img4" >/dev/null
    "$IPSW" img4 create --im4p "$sio_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/sio-${boot_board}.img4" >/dev/null
    "$IRECOVERY" -f "$PERSONAL_DIR/gfx-${boot_board}.img4"
    "$IRECOVERY" -c firmware
    sleep 1
    "$IRECOVERY" -f "$PERSONAL_DIR/sio-${boot_board}.img4"
    "$IRECOVERY" -c firmware
    sleep 1

    local board_lines
    board_lines="$(wc -l < "$bd/BOARD.txt" | tr -d ' ')"
    local aop_im4p isp_im4p ave_im4p ane_im4p
    if [ "$board_lines" -ge 7 ]; then
        # Modern 7-line BOARD.txt explicitly lists optional board FWs (blank = none)
        aop_im4p="${AOP_IM4P:-$board_aop}"
        isp_im4p="${ISP_IM4P:-$board_isp}"
        ave_im4p="${AVE_IM4P:-$board_ave}"
        ane_im4p="${ANE_IM4P:-$board_ane}"
    else
        # Legacy 3-line BOARD.txt fallback (A12Z j417..j421)
        aop_im4p="${AOP_IM4P:-$ipad_fw/Firmware/AOP/aopfw-ipad8baop.RELEASE.im4p}"
        isp_im4p="${ISP_IM4P:-$ipad_fw/Firmware/isp_bni/adc-petra-j4x.im4p}"
        ave_im4p="${AVE_IM4P:-$ipad_fw/Firmware/ave/AppleAVE2FW_H11G.im4p}"
        ane_im4p="${ANE_IM4P:-$ipad_fw/Firmware/ane/h11_ane_fw_pontus_release.im4p}"
    fi
    if [ "${MACOSONIPAD_LOAD_AOP:-1}" = "1" ] && [ -n "$aop_im4p" ] && [ -f "$aop_im4p" ]; then
        info "  Loading AOP firmware..."
        "$IPSW" img4 create --im4p "$aop_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/aop-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/aop-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    if [ "${MACOSONIPAD_LOAD_ISP:-1}" = "1" ] && [ -n "$isp_im4p" ] && [ -f "$isp_im4p" ]; then
        info "  Loading ISP (camera) firmware..."
        "$IPSW" img4 create --im4p "$isp_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/isp-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/isp-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    if [ "${MACOSONIPAD_LOAD_AVE:-1}" = "1" ] && [ -n "$ave_im4p" ] && [ -f "$ave_im4p" ]; then
        info "  Loading AVE2 (video encoder) firmware..."
        "$IPSW" img4 create --im4p "$ave_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/ave-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/ave-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    if [ "${MACOSONIPAD_LOAD_ANE:-1}" = "1" ] && [ -n "$ane_im4p" ] && [ -f "$ane_im4p" ]; then
        info "  Loading ANE (Neural Engine) firmware..."
        "$IPSW" img4 create --im4p "$ane_im4p" --im4m "$APTICKET" --output "$PERSONAL_DIR/ane-${boot_board}.img4" >/dev/null
        "$IRECOVERY" -f "$PERSONAL_DIR/ane-${boot_board}.img4"
        "$IRECOVERY" -c firmware
        sleep 1
    fi

    info "[5/6] Uploading patched kernelcache.img4 last..."
    "$IRECOVERY" -f "$bd/kernelcache.img4"

    # /dev/cu.debug-console always exists on Apple silicon, so it says nothing about the connection.
    if [ "$serial_ok" -eq 0 ] || [ ! -e /dev/cu.debug-console ]; then
        warn "[6/6] No serial connection — executing bootx without UART verification (watch the iPad screen)."
        "$IRECOVERY" -c bootx
        return 0
    fi

    local log_file="$LOG_DIR/${set}-$(date +%Y%m%d-%H%M%S).log"
    info "[6/6] Executing bootx and capturing SBU UART (up to ${uart_secs}s; fails non-zero on panic or silent hang) -> $log_file"
    "$PYTHON" - "$IRECOVERY" "$log_file" "$uart_secs" "$single_user" <<'PY' || rc=$?
import os, select, subprocess, sys, termios, time

irecovery, log_path, secs, single_user = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4] == "1"
fd = os.open("/dev/cu.debug-console", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
attrs = termios.tcgetattr(fd)
attrs[0] = 0; attrs[1] = 0
attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
attrs[3] = 0
attrs[4] = termios.B115200; attrs[5] = termios.B115200
termios.tcsetattr(fd, termios.TCSANOW, attrs)
while select.select([fd], [], [], 0.1)[0]:
    try:
        os.read(fd, 4096)
    except BlockingIOError:
        break

p = subprocess.Popen([irecovery, "-c", "bootx"])
total = 0
panic_seen_at = None
panic_done_at = None
shell_ready_at = None
last_rx_at = time.monotonic()
tail_buf = b""
milestones: list[str] = []
MILESTONE_MARKERS = [
    ("kernel", (b"Darwin Kernel Version", b"iBoot", b"Kernel slide:")),
    ("rootfs", (b"apfs_vfsop_mountroot", b"BSD root:", b"root device")),
    ("userspace", (b"launchd", b"WindowServer", b"ipad#", b"ipad_ramdiskd")),
]
PANIC_START = (b"panic(cpu ", b"Debugger message: panic", b"AppleSMC detected kPanicBegin")
PANIC_END = (
    b"Please go to https://panic.apple.com",
    b"Attempting system restart",
    b"Debugger synchronization timed out",
)
SHELL_READY = (b"Single-user boot", b"sh-3.2#", b":/# ")
stopped_reason = None
try:
    with open(log_path, "wb") as lf:
        t0 = time.monotonic()
        while True:
            now = time.monotonic()
            elapsed = now - t0
            if elapsed >= secs:
                break
            if panic_done_at is not None and (now - panic_done_at) >= 1.5:
                stopped_reason = f"panic finished at {elapsed:.1f}s"
                break
            if panic_seen_at is not None and (now - last_rx_at) >= 4.0:
                stopped_reason = f"panic quiet for 4s at {elapsed:.1f}s"
                break
            if single_user and shell_ready_at is not None and (now - last_rx_at) >= 2.0:
                stopped_reason = f"Single-user shell ready at {elapsed:.1f}s"
                break
            r, _, _ = select.select([fd], [], [], 0.2)
            if r:
                try:
                    d = os.read(fd, 8192)
                except BlockingIOError:
                    d = b""
                if d:
                    total += len(d)
                    last_rx_at = time.monotonic()
                    lf.write(d); lf.flush()
                    sys.stdout.write(d.decode("latin1", "replace"))
                    sys.stdout.flush()
                    tail_buf = (tail_buf + d)[-8192:]
                    for label, pats in MILESTONE_MARKERS:
                        if label not in milestones and any(m in tail_buf for m in pats):
                            milestones.append(label)
                    if panic_seen_at is None and any(m in tail_buf for m in PANIC_START):
                        panic_seen_at = last_rx_at
                    if panic_done_at is None and any(m in tail_buf for m in PANIC_END):
                        panic_done_at = last_rx_at
                        if panic_seen_at is None:
                            panic_seen_at = last_rx_at
                    if single_user and shell_ready_at is None and any(m in tail_buf for m in SHELL_READY):
                        shell_ready_at = last_rx_at
finally:
    os.close(fd)
try:
    rc = p.wait(timeout=10)
except subprocess.TimeoutExpired:
    p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
    rc = 0 if total > 0 else 1
if panic_seen_at is not None:
    print(f"\n[macOSOniPad] Error: kernel panic detected ({stopped_reason or 'panic'}; {total} bytes saved to {log_path})", file=sys.stderr)
    sys.exit(1)
if rc != 0:
    print(f"\n[macOSOniPad] Error: irecovery bootx exited with status {rc}", file=sys.stderr)
    sys.exit(rc)
if total == 0:
    print(f"\n[macOSOniPad] Error: no UART output received after bootx ({secs:.0f}s): the kernel hangs early, or its serial console does not reach this Mac (log: {log_path})", file=sys.stderr)
    sys.exit(3)
ms_str = ", ".join(milestones) if milestones else "serial-active"
if stopped_reason:
    print(f"\n[macOSOniPad] Boot UART verified ({stopped_reason}; milestones: {ms_str}; {total} bytes saved to {log_path})")
else:
    print(f"\n[macOSOniPad] Boot UART verified (milestones: {ms_str}; {total} bytes saved to {log_path})")
PY
    if [ "$rc" -eq 3 ] && silent_boot_ok; then rc=0; fi
    return "$rc"
}

overlay_multitouch_if_needed() {
    local ref_tar="$1" sys_dev="$2" preboot_dev="${3:-}"
    [ -s "${APTICKET:-}" ] || return 0
    [ "$APTICKET" -nt "$ref_tar" ] || return 0

    # The touch firmware comes with the board's own iPadOS release (A12X: not the one of the kernelcache)
    local mt_im4p="" mt_tag="" board_fw=""
    board_fw="$(PYTHONPATH="$REPO" "$PYTHON" -m patcher.boards "$BOARD" "$SCRATCH_DIR" \
        | "$PYTHON" -c 'import json,sys; print(json.load(sys.stdin)["manifest_dir"])')"
    for mt_tag in "${BOARD:-j417}" "${IBOOT_TAG:-j417}"; do
        mt_im4p="$(find "$board_fw" \
            -iname "${mt_tag}_Multitouch.im4p" ! -name '._*' -size +100k 2>/dev/null | head -n 1 || true)"
        [ -n "$mt_im4p" ] && break
    done
    [ -n "$mt_im4p" ] && [ -s "$mt_im4p" ] || return 0

    info "APTicket is newer than staged rootfs tar — overlaying personalized FUD/Multitouch.img4 onto $sys_dev..."
    local tmp_mt
    tmp_mt="$(mktemp -d "${TMPDIR:-/tmp}/macosonipad_mt_overlay.XXXXXX")"
    local bmh
    bmh="$("$PYTHON" -c 'import hashlib,sys; print(hashlib.sha384(open(sys.argv[1],"rb").read()).hexdigest().upper())' "$APTICKET")"
    mkdir -p "$tmp_mt/sys/usr/standalone/firmware/FUD" \
             "$tmp_mt/sys/System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07/boot/$bmh/usr/standalone"
    "$IPSW" img4 create --im4p "$mt_im4p" --im4m "$APTICKET" \
        --output "$tmp_mt/sys/usr/standalone/firmware/FUD/Multitouch.img4" >/dev/null
    ln -sfn /usr/standalone/firmware \
        "$tmp_mt/sys/System/Volumes/iSCPreboot/61706673-7575-6964-0000-766F6C756D07/boot/$bmh/usr/standalone/firmware"
    COPYFILE_DISABLE=1 tar --format pax --uid 0 --gid 0 --uname root --gname wheel \
        -cf "$tmp_mt/mt_sys.tar" -C "$tmp_mt/sys" .
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$tmp_mt/mt_sys.tar" --existing-dev "$sys_dev" --no-config-update

    if [ -n "$preboot_dev" ]; then
        mkdir -p "$tmp_mt/preboot/61706673-7575-6964-0000-766F6C756D07/boot/$bmh/usr/standalone"
        ln -sfn /usr/standalone/firmware \
            "$tmp_mt/preboot/61706673-7575-6964-0000-766F6C756D07/boot/$bmh/usr/standalone/firmware"
        ln -sfn 61706673-7575-6964-0000-766F6C756D07 \
            "$tmp_mt/preboot/4D61634F-5369-4050-8061-64566F6C4731"
        COPYFILE_DISABLE=1 tar --format pax --uid 0 --gid 0 --uname root --gname wheel \
            -cf "$tmp_mt/mt_preboot.tar" -C "$tmp_mt/preboot" .
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$tmp_mt/mt_preboot.tar" --existing-dev "$preboot_dev" --no-config-update
    fi
    rm -rf "$tmp_mt"
}

cmd_install() {
    local existing_dev=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --existing-dev) existing_dev="${2:?--existing-dev requires /dev/disk1sN}"; shift 2 ;;
            *) die "Unknown install option: $1" ;;
        esac
    done
    local base_tar="${ROOTFS_TAR:-$SCRATCH_DIR/${RELEASE_PROFILE}-${MAC_BUILD}-ipad.tar}"
    local kb_tar="$SCRATCH_DIR/keyboard_overlay.tar"
    local layout="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
    local mac_set="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"

    info "Checking ipad_ramdiskd connection..."
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping
    info "Existing APFS slices:"
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" lsdev

    if [ "$layout" = "split" ] && [ -z "$existing_dev" ]; then
        local sys_tar="${base_tar%.tar}.system.tar"
        local data_tar="${base_tar%.tar}.data.tar"
        local preboot_tar="${base_tar%.tar}.preboot.tar"
        [ -s "$sys_tar" ] && [ -s "$data_tar" ] && [ -s "$preboot_tar" ] || \
            die "Missing staged split-volume tarballs (${base_tar%.tar}.{system,data,preboot}.tar) — run ./start.sh setup first."
        info "Installing real-Mac split APFS layout (Macintosh HD, Data, Preboot, VM) over USB..."
        info "Note: The progress bar on the iPad screen does not move while installing — this is expected; live transfer progress prints below."
        "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install-split "$sys_tar" "$data_tar" "$preboot_tar"
        reload_config
        if [ -s "$kb_tar" ] && [ "$kb_tar" -nt "$data_tar" ]; then
            info "Overlaying newer Keyboard.app onto Data ($DATA_SPEC)..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$kb_tar" --existing-dev "$DATA_SPEC" --no-config-update
        fi
        overlay_multitouch_if_needed "$sys_tar" "$SYSTEM_SPEC" "$PREBOOT_SPEC"
        printf '%s (Data=%s Preboot=%s VM=%s)\n' "$SYSTEM_SPEC" "$DATA_SPEC" "$PREBOOT_SPEC" "$VM_SPEC" > "$PERSONAL_DIR/.macos_installed"
    else
        [ -s "$base_tar" ] || die "Missing staged rootfs tar: $base_tar — run ./start.sh setup first."
        if [ -n "$existing_dev" ]; then
            info "Streaming $(du -h "$base_tar" | awk '{print $1}') macOS rootfs into existing volume '$existing_dev'..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$base_tar" --existing-dev "$existing_dev"
        else
            info "Streaming $(du -h "$base_tar" | awk '{print $1}') macOS rootfs into dedicated unencrypted volume '$MACOS_VOLNAME'..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$base_tar" --volname "$MACOS_VOLNAME"
        fi
        reload_config
        if [ -s "$kb_tar" ] && [ "$kb_tar" -nt "$base_tar" ]; then
            info "Overlaying newer Keyboard.app onto $SYSTEM_SPEC..."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" install "$kb_tar" --existing-dev "$SYSTEM_SPEC" --no-config-update
        fi
        overlay_multitouch_if_needed "$base_tar" "$SYSTEM_SPEC"
        printf '%s\n' "$SYSTEM_SPEC" > "$PERSONAL_DIR/.macos_installed"
    fi

    info "Rebuilding ${mac_set} bootset for $ROOT_DEV ($SYSTEM_SPEC)..."
    cmd_rebuild

    if [ "$layout" = "split" ] && [ -n "${PREBOOT_SPEC:-}" ] && [ -s "$REPO/out/boot/${mac_set}/fsboot/kernelcache" ]; then
        info "Staging NVMe fsboot files onto $PREBOOT_SPEC over USB (for standalone RP2350 USB-stick mode)..."
        "$REPO/scripts/stage-nvme-boot.sh" "$mac_set" --ramdisk "$PREBOOT_SPEC"
    fi

    info "Install complete! Target volume: $SYSTEM_SPEC ($ROOT_DEV)"
}

cmd_delete_install() {
    banner "Delete Existing macOS Install from iPad"
    printf 'This deletes only the unencrypted macOS APFS volumes (Macintosh HD / Data / Preboot / VM)\n'
    printf 'on slices disk1s8+ with APFS role 0. Stock iPadOS (disk1s1..disk1s7) is never touched.\n\n'

    if ! "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1; then
        info "Installer ramdisk is not currently connected — booting lightweight USB ramdisk first..."
        cmd_guided_boot ramdisk
    else
        info "Connected to running ipad_ramdiskd over USB."
    fi

    printf '\nCurrent APFS volumes on iPad (/dev/disk1):\n'
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" lsvol

    printf '\nVolumes eligible for deletion (dry run):\n'
    local preview
    preview="$("$PYTHON" "$REPO/scripts/install-ramdisk.sh" delete-install --dry-run)"
    printf '%s\n' "$preview"
    if printf '%s\n' "$preview" | grep -q "nothing to delete"; then
        return 0
    fi

    printf '\n'
    if ! ask_yes_no "Permanently delete these macOS APFS volumes from your iPad?" "N"; then
        info "Aborted — no volumes were modified."
        return 0
    fi

    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" delete-install
    info "macOS install removed. You can reboot normally into stock iPadOS or run ./start.sh to reinstall."
}

ramdisk_answers() {
    # A silent UART does not mean that the ramdisk failed, so ask it before starting over.
    [ "$1" = "ramdisk" ] || return 1
    "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1 || return 1
    info "The boot step reported an error, but the ramdisk answers over USB."
}

cmd_guided_boot() {
    local mode="$1"
    local set uart_secs label use_nvme=0
    if [ "$mode" = "ramdisk" ]; then
        set="${RAMDISK_NAME:-ramdisk${IPAD_VERSION:-27.3.1}-${BOARD}}"
        uart_secs=25
        label="Installer Ramdisk (${IPAD_VERSION:-27.3.1})"
    else
        set="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
        uart_secs=45
        if [ "$mode" != "macos-usb" ] && [ "${MACOSONIPAD_VOLUME_LAYOUT:-split}" = "split" ] && [ -s "$REPO/out/boot/$set/iBSS-stick.patched.raw" ]; then
            use_nvme=1
            label="macOS ${MAC_VERSION:-27.3.1} (NVMe fsboot + UART)"
        else
            label="macOS ${MAC_VERSION:-27.3.1} (USB upload + UART)"
        fi
    fi

    verify_bootset "$set"
    banner "Tethered Boot: $label"
    if [ "$use_nvme" -eq 1 ]; then
        if [ ! -f "$PERSONAL_DIR/.nvme_stick_staged" ]; then
            warn "NVMe Preboot files have not been marked staged yet; if boot fails, run ./start.sh stage-stick (or ./start.sh macos-usb to upload directly over USB)."
        elif [ -s "$REPO/out/boot/$set/fsboot/kernelcache" ] && [ "$REPO/out/boot/$set/fsboot/kernelcache" -nt "$PERSONAL_DIR/.nvme_stick_staged" ]; then
            warn "Bootset '$set' was rebuilt since Preboot was last staged; run ./start.sh stage-stick to update NVMe Preboot (or ./start.sh macos-usb to test over USB)."
        fi
    fi

    local rp_mode
    rp_mode="$(detect_rp2350_mode)"

    while true; do
        local usb_state
        usb_state="$(detect_usb_boot_state)"

        if [ "$usb_state" = "pwned_dfu" ]; then
            info "Detected iPad already in pwned DFU on Mac USB — skipping DFU entry and RP2350 steps."
            if [ "$use_nvme" -eq 1 ]; then
                if ( cmd_boot_nvme "$set" --uart-secs "$uart_secs" ); then
                    break
                fi
            elif ( cmd_ibss "$set" && cmd_boot_from_recovery "$set" --uart-secs "$uart_secs" ); then
                break
            fi
            if ramdisk_answers "$mode"; then break; fi
            warn "Direct boot from already-pwned DFU failed or timed out."
            if ! ask_yes_no "Start a fresh DFU -> RP2350 -> Mac cycle?" "Y"; then
                return 1
            fi
        elif [ "$usb_state" = "recovery" ]; then
            local rec_ver
            rec_ver="$(query_iboot_version)"
            if [[ "$rec_ver" == iBoot-11881* ]]; then
                info "Detected iPad already in patched ${rec_ver} Recovery on Mac USB — skipping DFU and RP2350 steps."
                if [ "$use_nvme" -eq 1 ]; then
                    if ( cmd_boot_nvme "$set" --from-recovery --uart-secs "$uart_secs" ); then
                        break
                    fi
                elif ( cmd_boot_from_recovery "$set" --uart-secs "$uart_secs" ); then
                    break
                fi
                if ramdisk_answers "$mode"; then break; fi
                warn "Direct boot from Recovery failed or timed out."
                if ! ask_yes_no "Start a fresh DFU -> RP2350 -> Mac cycle?" "Y"; then
                    return 1
                fi
            fi
        fi

        if [ "$usb_state" = "clean_dfu" ]; then
            info "Detected iPad already in clean DFU on Mac USB — skipping Step 1 (macvdmtool dfu)."
        else
            printf 'Step 1 of 3 — Enter clean DFU on your Mac:\n'
            printf '  1. Plug your iPad directly into your Mac DFU USB-C port using a USB-C to USB-C 3.0+ data cable\n'
            printf '     (any USB 3.0/5 Gbps+ cable — not a USB 2.0 charging cable such as the one from the box).\n'
            print_dfu_port_guide
            printf '  2. Make sure the iPad is powered on (iPadOS, macOS, or Recovery) — it does not need to be unlocked.\n'
            pause_enter "Press Return when the iPad is connected to your Mac DFU port..."

            # Re-check passively in case the user plugged in an already-pwned iPad right before pressing Return.
            usb_state="$(detect_usb_boot_state)"
            if [ "$usb_state" = "pwned_dfu" ]; then
                info "Detected iPad already in pwned DFU — skipping macvdmtool and RP2350 steps!"
                if [ "$use_nvme" -eq 1 ]; then
                    if ( cmd_boot_nvme "$set" --uart-secs "$uart_secs" ); then
                        break
                    fi
                elif ( cmd_ibss "$set" && cmd_boot_from_recovery "$set" --uart-secs "$uart_secs" ); then
                    break
                fi
                if ramdisk_answers "$mode"; then break; fi
                warn "Boot handoff failed or timed out."
                if ! ask_yes_no "Start this DFU -> RP2350 -> Mac cycle over?" "Y"; then
                    return 1
                fi
                continue
            fi

            if [ "$usb_state" != "clean_dfu" ]; then
                if ! ( cmd_dfu ); then
                    warn "Could not trigger DFU via macvdmtool."
                    printf 'Tips:\n'
                    printf '  - Confirm you are using your Mac'\''s DFU port (https://support.apple.com/120694) and a USB-C 3.0+ data cable (not a charging cable).\n'
                    printf '  - If the iPad screen is stuck black, force-restart it:\n'
                    printf '    quick physical Vol Up (closest to Top), quick Vol Down (farther from Top), hold Top ~10s.\n'
                    printf '  - Or use hardware button-DFU (run ./start.sh dfu-help for exact steps).\n'
                    if ask_yes_no "Retry Step 1?" "Y"; then
                        continue
                    fi
                    return 1
                fi
            else
                info "Detected iPad already in clean DFU — proceeding straight to RP2350."
            fi
        fi

        require_rp2350_board
        local rp_port_desc="RP2350 USB-A port using the short USB-C <-> USB-A cable"
        if [ "$RP2350_BOARD" = "waveshare_rp2350_usb_c" ]; then
            rp_port_desc="RP2350 PIO USB-C port (host mode)"
        elif [ "$RP2350_BOARD" != "waveshare_rp2350_usb_a" ]; then
            rp_port_desc="RP2350 PIO-USB port ($RP2350_PIO_PINS)"
        fi

        if [ "$rp_mode" = "stick" ]; then
            printf '\nStep 2 of 3 — Exploit DFU with %s (dual-mode stick firmware):\n' "$RP2350_BOARD_LABEL"
            printf '  1. Unplug the USB-C <-> USB-C cable from the iPad.\n'
            printf '  2. Make sure your %s is plugged into your Mac (or power) in Dev Passthrough Mode:\n' "$RP2350_BOARD_LABEL"
            if [ "$RP2350_LED_TYPE" = "single" ]; then
                printf '       - Slow blink = Dev Passthrough Mode (needed here); breathing = Stick Mode (tap BOOTSEL once to toggle).\n'
            elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
                printf '       - Steady magenta = Dev Passthrough Mode (needed here); steady amber = Stick Mode (hold BOOT for 3 seconds to toggle).\n'
            else
                printf '       - Onboard LED is not driven for "%s" (tap BOOT/BOOTSEL once if in Stick Mode).\n' "$RP2350_BOARD"
            fi
            printf '  3. Plug the iPad into the %s.\n' "$rp_port_desc"
            printf '  4. Wait for the exploit to finish (~1-2s):\n'
            if [ "$RP2350_LED_TYPE" = "single" ]; then
                printf '       slow blink -> fast blink (running) -> solid ON (pwned DFU ready)\n'
            elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
                printf '       magenta -> solid blue (running ~1-2s) -> solid green (pwned DFU ready)\n'
            else
                printf '       wait ~2-3s (or check USB serial logs) for pwned DFU ready\n'
            fi
        elif [ "$rp_mode" = "passthrough" ]; then
            printf '\nStep 2 of 3 — Exploit DFU with %s (passthrough firmware):\n' "$RP2350_BOARD_LABEL"
            printf '  1. Unplug the USB-C <-> USB-C cable from the iPad.\n'
            printf '  2. Make sure your %s is plugged into your Mac and armed.\n' "$RP2350_BOARD_LABEL"
            printf '  3. Plug the iPad into the %s.\n' "$rp_port_desc"
            printf '  4. Wait for the exploit to finish (~1-2s):\n'
            if [ "$RP2350_LED_TYPE" = "single" ]; then
                printf '       breathing -> fast blink (running) -> solid ON (pwned DFU ready)\n'
            elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
                printf '       orange -> solid blue (running ~1-2s) -> solid green (pwned DFU ready)\n'
            else
                printf '       wait ~2-3s (or check USB serial logs) for pwned DFU ready\n'
            fi
        else
            printf '\nStep 2 of 3 — Exploit DFU with %s:\n' "$RP2350_BOARD_LABEL"
            printf '  1. Unplug the USB-C <-> USB-C cable from the iPad.\n'
            printf '  2. Make sure your %s is plugged into your Mac and armed (Dev Mode if using stick firmware).\n' "$RP2350_BOARD_LABEL"
            printf '  3. Plug the iPad into the %s.\n' "$rp_port_desc"
            printf '  4. Wait for the exploit to finish (~1-2s):\n'
            if [ "$RP2350_LED_TYPE" = "single" ]; then
                printf '       breathing/slow blink -> fast blink (running) -> solid ON (pwned DFU ready)\n'
            elif [ "$RP2350_LED_TYPE" = "rgb" ]; then
                printf '       orange/magenta -> solid blue (running ~1-2s) -> solid green (pwned DFU ready)\n'
            else
                printf '       wait ~2-3s (or check USB serial logs) for pwned DFU ready\n'
            fi
        fi

        printf '     Missed more than once? Change the order: unplug the RP2350 from the Mac, plug the iPad into the\n'
        printf '     RP2350, then plug the RP2350 into the Mac (it starts, powers the iPad, and runs by itself).\n'

        printf '\nStep 3 of 3 — Move iPad back to your Mac DFU port:\n'
        printf '  1. As soon as the RP2350 LED turns solid green, unplug the iPad from the RP2350.\n'
        printf '  2. Plug the iPad directly back into your Mac DFU port using your USB-C to USB-C 3.0+ data cable.\n'
        printf '     (The screen stays completely black — that is normal in pwned DFU.)\n'
        printf '  If the LED never turned green, the exploit missed: type r and press Return to start over.\n'
        local led_ans=""
        printf '\nPress Return once the iPad is plugged back into your Mac DFU port (r = LED was not green)... '
        read -r led_ans
        if [ "$led_ans" = "r" ] || [ "$led_ans" = "R" ]; then
            printf '\n'
            continue
        fi

        if [ "$use_nvme" -eq 1 ]; then
            if ( cmd_boot_nvme "$set" --uart-secs "$uart_secs" ); then
                break
            fi
        elif ( cmd_ibss "$set" && cmd_boot_from_recovery "$set" --uart-secs "$uart_secs" ); then
            break
        fi

        if ramdisk_answers "$mode"; then break; fi
        warn "Boot handoff failed or timed out."
        printf 'Tip: Check that the RP2350 LED turned solid green before moving the iPad back to the Mac.\n'
        if ! ask_yes_no "Start this DFU -> RP2350 -> Mac cycle over?" "Y"; then
            return 1
        fi
    done

    if [ "$mode" = "ramdisk" ]; then
        info "Waiting for ipad_ramdiskd over USB..."
        local ok=0 t=0
        while [ "$t" -lt 90 ]; do
            if "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1; then
                ok=1
                break
            fi
            sleep 2
            t=$((t + 2))
        done
        if [ "$ok" -eq 1 ]; then
            info "ipad_ramdiskd is ready over USB."
        else
            warn "The installer ramdisk does not answer yet."
            "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping || true
            info "Check again with: source/scripts/install-ramdisk.sh ping"
        fi
    fi
}

cmd_dfu_menu() {
    "$REPO/tools/iPadDFUMenu/build.sh" --install
}

cmd_wifi_join() {
    local ssid="${1:?usage: ./run.sh wifi-join <SSID> [PASSWORD]}"
    local pass="${2:-}"
    local pubkey=""
    if [ -f "$HOME/.ssh/id_ed25519.pub" ]; then
        pubkey="$(cat "$HOME/.ssh/id_ed25519.pub")"
    elif [ -f "$HOME/.ssh/id_ecdsa.pub" ]; then
        pubkey="$(cat "$HOME/.ssh/id_ecdsa.pub")"
    elif [ -f "$HOME/.ssh/id_rsa.pub" ]; then
        pubkey="$(cat "$HOME/.ssh/id_rsa.pub")"
    fi
    info "Joining Wi-Fi '$ssid' on iPad en0 via CoreWLAN over SBU UART..."
    local py_cmd
    py_cmd="$("$PYTHON" - "$ssid" "$pass" "$pubkey" <<'PY'
import json, sys
ssid, pw, pub = sys.argv[1], sys.argv[2], sys.argv[3]
js = (
    'ObjC.import("CoreWLAN");'
    'var i=$.CWWiFiClient.sharedWiFiClient.interface;'
    'var e=Ref();'
    'if(!i.powerOn) i.setPowerError(true,e);'
    f'var n=i.scanForNetworksWithNameError({json.dumps(ssid)},e);'
    'console.log("SCAN_COUNT="+(n?n.count:0));'
    'if(n&&n.count>0){'
    f'var ok=i.associateToNetworkPasswordError(n.anyObject,{json.dumps(pw) if pw else "null"},e);'
    'console.log("ASSOC="+ok);'
    '}'
)
lines = [
    f"osascript -l JavaScript -e {json.dumps(js)} 2>&1",
    "ipconfig set en0 DHCP 2>/dev/null || true",
    "for t in 1 2 3 4 5 6; do",
    "  IP=$(ifconfig en0 | awk '/inet /{print $2; exit}')",
    "  [ -n \"$IP\" ] && break",
    "  sleep 1",
    "done",
    "echo \"IPAD_IP=$IP\"",
    "ifconfig en0 | grep -E 'inet |status'",
]
if pub:
    lines.append(
        f"mkdir -p /var/root/.ssh; chmod 700 /var/root/.ssh; "
        f"grep -qxF {json.dumps(pub)} /var/root/.ssh/authorized_keys 2>/dev/null || "
        f"printf '%s\\n' {json.dumps(pub)} >> /var/root/.ssh/authorized_keys; "
        f"chmod 600 /var/root/.ssh/authorized_keys"
    )
print("\n".join(lines))
PY
)"
    "$PYTHON" "$REPO/tools/uart_shell.py" exec "$py_cmd" --timeout 25
}

cmd_detect_board() {
    local save=0
    [ "${1:-}" = "--save" ] && save=1
    local det_json
    if det_json="$(PYTHONPATH="$REPO" "$PYTHON" -m patcher.boards --detect 2>/dev/null)"; then
        local det_board det_name det_soc det_via
        det_board="$("$PYTHON" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["board"])' "$det_json")"
        det_name="$("$PYTHON" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["name"])' "$det_json")"
        det_soc="$("$PYTHON" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["soc"])' "$det_json")"
        det_via="$("$PYTHON" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["detected_via"])' "$det_json")"
        info "Detected iPad: $det_board — $det_name ($det_soc) via $det_via"
        if [ "$save" -eq 1 ]; then
            set_config_var "BOARD" "$det_board"
            reload_config
            info "Saved BOARD=$det_board to $REPO/config.env"
        fi
        return 0
    else
        warn "No supported iPad detected over USB (checked passive IOUSB DFU/Recovery and ideviceinfo)."
        info "Supported A12Z boards:"
        PYTHONPATH="$REPO" "$PYTHON" -m patcher.boards --a12z
        info "A12X boards (j320 boots macOS, the others are not proven on a device yet):"
        PYTHONPATH="$REPO" "$PYTHON" -m patcher.boards --a12x
        return 1
    fi
}

wizard_configure_env() {
    banner "Step 1: Board, Workspace & KDK Configuration"

    if [ ! -f "$REPO/config.env" ]; then
        cp "$REPO/config.env.example" "$REPO/config.env"
        info "Created $REPO/config.env from config.env.example"
    fi
    reload_config

    # Passive hardware auto-detection (safe even in DFU; never opens USB endpoints)
    local det_board=""
    if det_board="$(PYTHONPATH="$REPO" "$PYTHON" -m patcher.boards --detect-board 2>/dev/null)" && [ -n "$det_board" ]; then
        info "Auto-detected connected iPad board: $det_board"
        if [ "$det_board" != "$BOARD" ]; then
            if ask_yes_no "Switch target BOARD from '$BOARD' to detected '$det_board'?" "Y"; then
                set_config_var "BOARD" "$det_board"
                reload_config --reset-derived
                info "Updated BOARD -> $BOARD"
            fi
        fi
    else
        printf 'Target iPad board (current: %s):\n' "$BOARD"
        printf '  A12Z configurations: j417 (11" Wi-Fi), j418 (11" Cellular), j420 (12.9" Wi-Fi), j421 (12.9" Cellular)\n'
        printf '  A12X configurations: j317 (11" Wi-Fi), j318 (11" Cellular), j320 (12.9" Wi-Fi), j321 (12.9" Cellular);\n'
        printf '                       add an x for the 1 TB models (j320x)\n'
        if ask_yes_no "Change target board?" "N"; then
            printf 'Enter board key [%s]: ' "$BOARD"
            local new_board
            read -r new_board
            if [ -n "$new_board" ]; then
                PYTHONPATH="$REPO" "$PYTHON" -c 'import sys; from patcher.boards import get_board; get_board(sys.argv[1])' "$new_board" \
                    || die "Unknown board '$new_board' (run: PYTHONPATH=source python3 -m patcher.boards --list)"
                set_config_var "BOARD" "$new_board"
                reload_config --reset-derived
                info "Updated BOARD -> $BOARD"
            fi
        fi
    fi

    # Scratch disk selection: ~90 GB for IPSWs and extracted files, plus ~70 GB while the archives are built
    local avail_gb need_gb used_gb
    mkdir -p "$SCRATCH_DIR"
    used_gb="$({ du -sg "$SCRATCH_DIR" 2>/dev/null || true; } | awk '{print $1}')"
    need_gb=$((${used_gb:-0} < 84 ? 150 - ${used_gb:-0} : 66))
    [ -s "$SCRATCH_DIR/${RELEASE_PROFILE}-${MAC_BUILD}-ipad.system.tar" ] && need_gb=10
    avail_gb="$(df -g "$SCRATCH_DIR" | awk 'NR==2 {print $4}')"
    printf 'Scratch directory (stores downloaded IPSWs, firmware, and staged rootfs — about 160 GB for a new setup):\n'
    printf '  Current: %s (%s GB free)\n' "$SCRATCH_DIR" "${avail_gb:-?}"

    local scratch_change_default="N"
    if [[ "$SCRATCH_DIR" != /* ]]; then
        warn "Current SCRATCH_DIR ('$SCRATCH_DIR') is a relative path — recommend switching to an absolute path (e.g. $REPO/scratch)."
        scratch_change_default="Y"
    elif [ "${avail_gb:-0}" -lt "$need_gb" ]; then
        warn "Current scratch volume has ${avail_gb:-?} GB free, about $need_gb GB are still needed."
        scratch_change_default="Y"
    fi

    if ask_yes_no "Change scratch directory (e.g. to an external SSD)?" "$scratch_change_default"; then
        printf '\nMounted volumes:\n'
        df -h / /Volumes/* 2>/dev/null | awk 'NR==1 || /^\/dev\//' || true
        while true; do
            printf '\nEnter absolute scratch directory path (or press Return to keep current) [%s]: ' "$SCRATCH_DIR"
            local new_scratch
            read -r new_scratch
            [ -z "$new_scratch" ] && break
            case "$new_scratch" in
                [Yy]|[Nn]|[Yy][Ee][Ss]|[Nn][Oo])
                    warn "Ignoring '$new_scratch' — enter an absolute path (e.g. $REPO/scratch), or press Return to keep current."
                    continue
                    ;;
            esac
            new_scratch="${new_scratch/#\~/$HOME}"
            if [[ "$new_scratch" != /* ]]; then
                warn "Please enter an absolute path starting with '/' (got '$new_scratch'), or press Return to keep current."
                continue
            fi
            mkdir -p "$new_scratch"
            set_config_var "SCRATCH_DIR" "$new_scratch"
            reload_config --reset-derived
            info "Updated SCRATCH_DIR -> $SCRATCH_DIR"
            break
        done
    fi

    # KDK check (auto-downloaded in Step 2 from Dortania mirror if not already installed)
    printf '\nKernel Debug Kit (KDK) for macOS %s (%s):\n' "${MAC_VERSION:-27.3.1}" "${MAC_BUILD:-26C91}"
    local kdk_found=""
    if kdk_found="$(detect_kdk_root)"; then
        printf '  [OK] Detected KDK at: %s\n' "$kdk_found"
        set_config_var "MACOSONIPAD_KEXTPORT" "1"
        reload_config
    else
        printf '  [*] No local KDK found yet — Step 2 will download & extract it automatically (~1.2 GB).\n'
        set_config_var "MACOSONIPAD_KEXTPORT" "1"
        reload_config
    fi

    # Optional built-in LTE cellular support on cellular A12Z iPads (j418 / j421)
    case "${BOARD:-}" in
        j418|j421)
            printf '\nBuilt-in LTE Cellular Data (%s / Intel ICE19 modem):\n' "$BOARD"
            local cell_default="Y"
            if [ -f "$REPO/config.env" ] && grep -Eq '^(export[[:space:]]+)?MACOSONIPAD_CELLULAR="?0"?' "$REPO/config.env"; then
                cell_default="N"
            fi
            printf '  Enables native ICE19 LTE data, Network pane integration, and Cellular Data menu bar app.\n'
            if ask_yes_no "Enable built-in LTE cellular support?" "$cell_default"; then
                set_config_var "MACOSONIPAD_CELLULAR" "1"
                info "Enabled built-in LTE cellular support (MACOSONIPAD_CELLULAR=1)."
            else
                set_config_var "MACOSONIPAD_CELLULAR" "0"
                info "Disabled built-in LTE cellular support (MACOSONIPAD_CELLULAR=0)."
            fi
            ;;
    esac

    # Optional Rosetta 2 (Intel x86_64 app support — saves ~16.5 GB on the iPad when skipped)
    printf '\nRosetta 2 (Intel x86_64 app support — requires ~16.5 GB on the iPad):\n'
    local ros_default="N"
    if [ -f "$REPO/config.env" ] && grep -Eq '^(export[[:space:]]+)?MACOSONIPAD_STAGE_ROSETTA_CRYPTEX="?1"?' "$REPO/config.env"; then
        ros_default="Y"
    fi
    printf '  You can skip Rosetta 2 now to save ~16.5 GB and install it anytime later from the menu.\n'
    if ask_yes_no "Install Rosetta 2 during setup?" "$ros_default"; then
        set_config_var "MACOSONIPAD_STAGE_ROSETTA_CRYPTEX" "1"
        info "Enabled Rosetta 2 staging (MACOSONIPAD_STAGE_ROSETTA_CRYPTEX=1)."
    else
        set_config_var "MACOSONIPAD_STAGE_ROSETTA_CRYPTEX" "0"
        info "Skipped Rosetta 2 staging (MACOSONIPAD_STAGE_ROSETTA_CRYPTEX=0, saves ~16.5 GB)."
    fi
    reload_config
}

cmd_install_rosetta() {
    local set="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
    if [ $# -gt 0 ]; then
        "$REPO/scripts/install-rosetta.sh" "$set" "$@"
        reload_config
        return 0
    fi

    banner "Install or Remove Rosetta 2 (Intel x86_64 App Support)"
    printf 'Full AOT Rosetta 2 adds Intel (x86_64) CLI & GUI app support using ~16.5 GB on the iPad.\n'
    printf 'All translation caches (aot_shared_cache.0..6) are built on this Mac — nothing heavy\n'
    printf 'is compiled on the iPad.\n\n'
    printf 'Delivery options:\n'
    printf '  1) Install onto a currently booted macOS iPad over Wi-Fi (SSH — works even with RO rootfs)\n'
    printf '  2) Install over USB via the installer ramdisk (boots ramdisk if not already connected)\n'
    printf '  3) Remove Rosetta 2 from a booted macOS iPad over Wi-Fi (SSH — reclaims ~16.5 GB)\n'
    printf '  q) Cancel\n\n'
    printf 'Choose [1]: '
    local rchoice
    read -r rchoice
    rchoice="${rchoice:-1}"
    case "$rchoice" in
        1)
            "$REPO/scripts/install-rosetta.sh" "$set"
            reload_config
            ;;
        2)
            if ! "$PYTHON" "$REPO/scripts/install-ramdisk.sh" ping >/dev/null 2>&1; then
                info "Booting installer ramdisk first..."
                cmd_guided_boot ramdisk
            fi
            "$REPO/scripts/install-rosetta.sh" "$set" --ramdisk
            reload_config
            ;;
        3)
            "$REPO/scripts/install-rosetta.sh" "$set" --remove
            reload_config
            ;;
        q|Q) return 0 ;;
        *) die "Unknown choice: $rchoice" ;;
    esac
}

wizard_print_status() {
    local base_tar="${ROOTFS_TAR:-$SCRATCH_DIR/${RELEASE_PROFILE}-${MAC_BUILD}-ipad.tar}"
    local mac_set="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
    local rd_set="${RAMDISK_NAME:-ramdisk${IPAD_VERSION:-27.3.1}-${BOARD}}"
    local layout="${MACOSONIPAD_VOLUME_LAYOUT:-split}"
    local m_tools="[ ]" m_uf2="[ ]" m_tar="[ ]" m_tkt="[ ]" m_boot="[ ]" m_inst="[ ]" m_nvme="[ ]" m_stick="[ ]"
    [ -x "$REPO/.venv/bin/python" ] && [ -x "$MACVDMTOOL" ] && m_tools="[x]"
    [ -s "$RP2350_UF2" ] && m_uf2="[x]"
    if [ "$layout" = "split" ]; then
        [ -s "${base_tar%.tar}.system.tar" ] && [ -s "${base_tar%.tar}.data.tar" ] && [ -s "${base_tar%.tar}.preboot.tar" ] && m_tar="[x]"
    else
        [ -s "$base_tar" ] && m_tar="[x]"
    fi
    [ -s "$APTICKET" ] && m_tkt="[x]"
    [ -s "$REPO/out/boot/${mac_set}/kernelcache.img4" ] && \
        [ -s "$REPO/out/boot/${mac_set}/iBSS-stick.patched.raw" ] && \
        [ -s "$REPO/out/boot/${rd_set}/ramdisk.img4" ] && m_boot="[x]"
    is_macos_installed && m_inst="[x]"
    [ -f "$PERSONAL_DIR/.nvme_stick_staged" ] && m_nvme="[x]"
    [ -s "$RP2350_STICK_UF2" ] && m_stick="[x]"

    printf 'Current setup status (%s / %s):\n' "$BOARD" "$SCRATCH_DIR"
    printf '  %s 1. Host tools, Python venv, & macvdmtool\n' "$m_tools"
    printf '  %s 2. RP2350 (%s) passthrough firmware (.uf2) built\n' "$m_uf2" "$RP2350_BOARD"
    printf '  %s 3. IPSWs & KDK downloaded, firmware extracted, & macOS rootfs staged\n' "$m_tar"
    printf '  %s 4. Per-device Apple APTicket fetched\n' "$m_tkt"
    if is_cellular_board; then
        local m_cell="[ ]"
        [ -s "${CELLULAR_TICKET:-$PERSONAL_DIR/activation_ticket}" ] && m_cell="[x]"
        printf '  %s 4b. Per-device Apple cellular activation ticket fetched (full LTE speed)\n' "$m_cell"
    fi
    printf '  %s 5. Ramdisk, macOS, & NVMe fsboot bootsets built and verified\n' "$m_boot"
    printf '  %s 6. macOS installed onto split APFS volumes (Macintosh HD / Data / Preboot / VM)\n' "$m_inst"
    printf '  %s 7. NVMe boot files staged onto iPad Preboot (fast boot & experimental USB stick)\n' "$m_nvme"
    printf '  %s 8. Experimental standalone RP2350 (%s) USB-stick firmware (.uf2) built\n' "$m_stick" "$RP2350_BOARD"
    if [ "${MACOSONIPAD_STAGE_ROSETTA_CRYPTEX:-1}" = "1" ] || [ -f "$PERSONAL_DIR/.rosetta_installed" ]; then
        printf '  Rosetta 2 (Intel x86_64): enabled (~16.5 GB)\n'
    else
        printf '  Rosetta 2 (Intel x86_64): skipped (saves ~16.5 GB — install anytime via option 10)\n'
    fi
}

wizard_post_boot_extras() {
    banner "macOS is Booting on Your iPad!"
    printf 'What to expect on first boot:\n'
    printf '  - The iPad will auto-log in to the desktop as user "%s" (password: "%s").\n' \
        "${IPAD_MACOS_USER:-mac}" "${IPAD_MACOS_PASSWORD:-123456}"
    printf '  - Stock iPadOS was not modified. Rebooting normally (without tethered boot) returns to iPadOS.\n'
    printf '  - To boot macOS again later from your Mac (default tethered mode), run: ./start.sh macos.\n'
    printf '  - Experimental untethered boot (no Mac needed): run ./start.sh stick anytime to switch.\n\n'

    if ask_yes_no "Join Wi-Fi and install your SSH public key on the booted iPad now?" "N"; then
        printf 'Wait until the macOS desktop is visible on the iPad, then enter your Wi-Fi details.\n'
        printf 'Wi-Fi SSID: '
        local ssid pass
        read -r ssid
        if [ -n "$ssid" ]; then
            printf 'Wi-Fi Password (leave empty for open network): '
            read -rs pass
            printf '\n'
            cmd_wifi_join "$ssid" "$pass" || warn "Wi-Fi join failed — you can also join Wi-Fi from the macOS menu bar."
        fi
    fi

    if [ ! -d "/Applications/iPadDFU.app" ] && ask_yes_no "Install optional iPadDFU.app menu bar helper on this Mac?" "N"; then
        cmd_dfu_menu || warn "iPadDFU.app install failed — you can run ./start.sh dfu-menu anytime."
    fi
}

cmd_wizard_full() {
    banner "macOS on iPad — Guided End-to-End Setup & Install Wizard"
    printf 'This wizard guides you through every step from a fresh Mac to a running macOS desktop\n'
    printf 'using Mac-tethered boot with your RP2350 dongle (default: Waveshare RP2350-USB-A, with an optional\n'
    printf 'experimental standalone USB-stick untethered mode at the end).\n'
    printf 'Stock iPadOS stays completely intact (macOS installs to its own split APFS volumes).\n\n'
    printf 'Hardware checklist:\n'
    printf '  - iPad Pro (A12Z, 2020: 11-inch j417/j418 or 12.9-inch j420/j421;\n'
    printf '    A12X, 2018: 11-inch j317/j318 or 12.9-inch j320/j321, only j320 is proven on a device)\n'
    printf '  - Waveshare RP2350-USB-A (or another RP2350 board via RP2350_BOARD)\n'
    printf '  - 1x USB-C to USB-C 3.0+ (5 Gbps+) data cable for Mac DFU port <-> iPad\n'
    printf '    (not the USB 2.0 charging cable included in the box — VDM DFU & serial require USB 3.0+ pins)\n'
    printf '  - 1x short USB-C to USB-A data cable (for RP2350 USB-A port <-> iPad)\n'
    printf '  - Apple silicon Mac with ~160 GB free space (~125 GB without Rosetta 2, only needed for initial setup)\n'
    pause_enter "Press Return to begin..."

    wizard_configure_env

    banner "Step 2: Build Tools, Download IPSWs & KDK, Fetch APTicket, & Stage Split-Volume macOS Rootfs"
    printf 'This downloads the iPadOS & macOS IPSWs + KDK, extracts firmware, compiles shims &\n'
    printf 'RP2350 firmware, fetches your per-device APTicket (needed to personalize touchscreen\n'
    printf 'firmware), and builds the staged split-volume macOS archives (already-completed parts\n'
    printf 'are skipped automatically).\n'
    cmd_setup --no-rootfs

    if is_cellular_board; then
        local cell_tkt="${CELLULAR_TICKET:-$PERSONAL_DIR/activation_ticket}"
        if [ ! -s "$cell_tkt" ]; then
            printf '\nCellular iPad detected (%s): fetch your baseband activation ticket now while the\n' "$BOARD"
            printf 'iPad is still in stock iPadOS (before entering DFU for APTicket).\n'
            if ask_yes_no "Fetch per-device cellular activation ticket now?" "Y"; then
                cmd_fetch_cellular_ticket || true
            else
                info "Skipped for now — you can run ./start.sh fetch-cellular-ticket anytime later."
            fi
        else
            info "Using existing cellular activation ticket at $cell_tkt"
        fi
    fi

    if [ ! -s "$APTICKET" ]; then
        cmd_fetch_ticket
    else
        info "Using existing APTicket at $APTICKET"
    fi

    stage_rootfs_tars

    local do_install=1
    if is_macos_installed; then
        local prev_spec
        if [ -f "$PERSONAL_DIR/.macos_installed" ]; then
            prev_spec="$(cat "$PERSONAL_DIR/.macos_installed")"
        else
            prev_spec="${SYSTEM_SPEC:-/dev/disk1s8} (inferred from staged Preboot)"
        fi
        printf '\nmacOS was previously installed to %s.\n' "$prev_spec"
        if ! ask_yes_no "Reinstall macOS onto the iPad (boots installer ramdisk first)?" "N"; then
            do_install=0
        fi
    fi

    if [ "$do_install" -eq 1 ]; then
        printf '\nThe default install & boot flow uses your RP2350 (%s) in passthrough mode.\n' "$RP2350_BOARD"
        printf '(You can optionally switch to experimental standalone USB-stick mode afterward.)\n'
        if ask_yes_no "Flash RP2350 passthrough firmware now? (Skip if already in passthrough mode)" "Y"; then
            cmd_flash_rp2350
        fi
    fi

    banner "Step 3: Build & Verify Bootsets"
    cmd_rebuild

    if [ "$do_install" -eq 1 ]; then
        banner "Step 4: Boot Installer Ramdisk, Install macOS, & Stage NVMe Boot Files"
        printf 'We will now boot the lightweight USB installer ramdisk on your iPad.\n'
        printf 'It creates real-Mac split APFS volumes (Macintosh HD, Data, Preboot, VM) alongside\n'
        printf 'iPadOS without touching iPadOS, installs macOS, rebuilds the bootset for the new\n'
        printf 'volumes, and stages the NVMe boot files for standalone USB-stick mode.\n'
        cmd_guided_boot ramdisk

        printf '\nStreaming macOS onto the iPad over USB...\n'
        while true; do
            if ( cmd_install ); then
                reload_config
                break
            fi
            warn "Install failed or ramdisk was not ready yet."
            if ! ask_yes_no "Retry installing onto the booted ramdisk?" "Y"; then
                return 1
            fi
        done
    fi

    banner "Step 5: Boot macOS — Mac-Tethered RP2350 (Default) or Experimental Untethered Stick"
    printf 'Default: Mac-tethered boot via your RP2350 passthrough board (fast Preboot NVMe boot +\n'
    printf 'live SBU UART logging, most reliable).\n'
    printf 'Experimental option: Standalone RP2350 USB-Stick Mode (untethered, boots from any USB-C\n'
    printf 'power source with hardware button-DFU; you can switch between the two anytime in the menu).\n\n'
    if ask_yes_no "Try Experimental Standalone RP2350 USB-Stick (Untethered) Mode instead of tethered boot?" "N"; then
        cmd_setup_stick "${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
        printf '\nTry booting macOS right now with the RP2350 USB stick using the button-DFU steps above!\n'
        printf '  - First login user: "%s" / password: "%s" (auto-logs in).\n' \
            "${IPAD_MACOS_USER:-mac}" "${IPAD_MACOS_PASSWORD:-123456}"
        printf '  - To switch back to Mac-tethered passthrough mode anytime, choose option 5 in ./start.sh.\n'
        printf '  - To view the button-DFU & LED guide again anytime, run: ./start.sh dfu-help\n'
    else
        printf '\nBooting macOS in default Mac-tethered mode (RP2350 in passthrough mode).\n'
        if [ "$do_install" -eq 0 ] && ask_yes_no "Flash RP2350 passthrough firmware now?" "N"; then
            cmd_flash_rp2350
        fi
        cmd_guided_boot macos
        wizard_post_boot_extras
    fi
}

cmd_wizard() {
    banner "macOS on iPad — One-Click Setup, Install & Boot Wizard"
    wizard_print_status
    local rp_mode_now
    rp_mode_now="$(detect_rp2350_mode)"
    printf '  Active RP2350 firmware mode: %s\n' "$rp_mode_now"
    printf '\nWhat would you like to do?\n'
    printf '  1) Full guided setup (fresh Mac -> install macOS -> Mac-tethered RP2350 boot)\n'
    printf '  2) Boot macOS via Mac USB-C (default tethered mode: fast Preboot NVMe boot + UART log)\n'
    printf '  3) Switch RP2350 to tethered passthrough mode (flash passthrough firmware)\n'
    printf '  4) [Experimental] Switch to / update untethered Standalone RP2350 USB-stick mode\n'
    printf '  5) Show experimental untethered USB-stick & button-DFU boot instructions\n'
    printf '  6) Install or reinstall macOS on iPad (boot ramdisk + install + stage NVMe + rebuild)\n'
    printf '  7) Rebuild bootsets only (after editing config/patches)\n'
    printf '  8) Join Wi-Fi & install SSH key on currently booted iPad (over UART)\n'
    printf '  9) Install iPadDFU.app menu bar helper on this Mac\n'
    printf ' 10) Install (or remove) Rosetta 2 on iPad (Intel x86_64 apps, ~16.5 GB)\n'
    printf ' 11) Delete existing macOS install from iPad (keeps stock iPadOS intact)\n'
    if is_cellular_board; then
        printf ' 12) Fetch per-device Apple cellular activation ticket (for full-speed LTE)\n'
    fi
    printf '  q) Quit\n\n'

    local mac_set="${BOOTSET_NAME:-${RELEASE_PROFILE}-${BOARD}}"
    local default_choice="1"
    if is_macos_installed && [ -s "$REPO/out/boot/${mac_set}/kernelcache.img4" ]; then
        default_choice="2"
    fi
    printf 'Choose [%s]: ' "$default_choice"
    local choice
    read -r choice
    choice="${choice:-$default_choice}"

    case "$choice" in
        1) cmd_wizard_full ;;
        2)
            cmd_guided_boot macos
            wizard_post_boot_extras
            ;;
        3) cmd_flash_rp2350 ;;
        4) cmd_setup_stick "$mac_set" ;;
        5) print_stick_boot_instructions ;;
        6)
            cmd_guided_boot ramdisk
            cmd_install
            if ask_yes_no "Boot macOS via Mac USB-C (default tethered mode) now?" "Y"; then
                cmd_guided_boot macos
                wizard_post_boot_extras
            elif ask_yes_no "Set up Experimental Standalone RP2350 USB-stick (untethered) mode instead?" "N"; then
                cmd_setup_stick "$mac_set"
            fi
            ;;
        7) cmd_rebuild ;;
        8)
            printf 'Wi-Fi SSID: '
            local ssid pass
            read -r ssid
            [ -n "$ssid" ] || die "SSID cannot be empty."
            printf 'Wi-Fi Password (leave empty for open network): '
            read -rs pass
            printf '\n'
            cmd_wifi_join "$ssid" "$pass"
            ;;
        9) cmd_dfu_menu ;;
        10) cmd_install_rosetta ;;
        11) cmd_delete_install ;;
        12) cmd_fetch_cellular_ticket ;;
        q|Q) exit 0 ;;
        *) die "Unknown choice: $choice" ;;
    esac
}

auto_recover_config "$@"

if [ $# -eq 0 ]; then
    if [ -t 0 ] && [ -t 1 ]; then
        SUB="wizard"
    else
        SUB="help"
    fi
else
    SUB="$1"
    shift
fi

case "$SUB" in
    wizard)             cmd_wizard "$@" ;;
    setup)              cmd_setup "$@" ;;
    flash-rp2350)       cmd_flash_rp2350 "$@" ;;
    fetch-ticket)       cmd_fetch_ticket "$@" ;;
    fetch-cellular-ticket) cmd_fetch_cellular_ticket "$@" ;;
    dfu-menu)           cmd_dfu_menu "$@" ;;
    detect-board)       cmd_detect_board "$@" ;;
    rebuild)            cmd_rebuild "$@" ;;
    stick|setup-stick)  cmd_setup_stick "$@" ;;
    stage-stick)        cmd_stage_stick "$@" ;;
    build-stick)        cmd_build_stick "$@" ;;
    flash-stick)        cmd_flash_stick "$@" ;;
    dfu-help)           print_stick_boot_instructions ;;
    boot|boot-nvme|test-stick-usb)
                        cmd_boot_nvme "$@" ;;
    dfu)                cmd_dfu "$@" ;;
    ibss)               cmd_ibss "$@" ;;
    boot-from-recovery) cmd_boot_from_recovery "$@" ;;
    uart-exec)          "$PYTHON" "$REPO/tools/uart_shell.py" exec "$@" ;;
    uart-shell)         "$PYTHON" "$REPO/tools/uart_shell.py" interactive "$@" ;;
    wifi-join)          cmd_wifi_join "$@" ;;
    ramdisk)
        cmd_guided_boot ramdisk "$@"
        info "The ramdisk only waits for commands now, the iPad keeps showing the Apple logo and progress bar."
        info "Next: ./start.sh install (install macOS) or ./start.sh delete-install (remove an earlier install)"
        ;;
    install)            cmd_install "$@" ;;
    install-rosetta)    cmd_install_rosetta "$@" ;;
    delete-install)     cmd_delete_install "$@" ;;
    macos)              cmd_guided_boot macos "$@" ;;
    macos-usb)          cmd_guided_boot macos-usb "$@" ;;
    all)                cmd_wizard_full "$@" ;;
    *)
        sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
esac
