#!/usr/bin/env bash
# build-ramdisk.sh - Build a native iPadOS APFS Installer & Rescue Ramdisk bootset.
#
# Injects our zero-dependency arm64e `ipad_ramdiskd` daemon (TCP :2222 over usbmuxd/iproxy)
# alongside stock `restored_external` inside the board's RestoreRamDisk (resolved dynamically from
# BuildManifest.plist), merges its cdhash with its RestoreTrustCache, and builds a `rd=md0` bootset.
#
# Usage:
#   scripts/build-ramdisk.sh [bootset-name]
#   BOARD=j420 scripts/build-ramdisk.sh ramdisk27.3-j420
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$REPO/config.env" ] && source "$REPO/config.env" || source "$REPO/config.env.example"
# RestoreRamDisk runs native iPadOS userland and only needs stock iPadOS USB/APFS drivers;
# inheriting MACOSONIPAD_KEXTPORT=1 injects macOS KDK kexts that can break USB restore-mode enumeration.
export MACOSONIPAD_KEXTPORT="${MACOSONIPAD_RAMDISK_KEXTPORT:-0}"
# The ramdisk does not use the modem, and without kextport a cellular kernel has no room for the patches.
export MACOSONIPAD_CELLULAR=0

IB="${IPAD_BUILD:?IPAD_BUILD unset}"
NAME="${1:-${RAMDISK_NAME:-ramdisk${IPAD_VERSION:-27.3.1}-${BOARD}}}"
OUT="$REPO/out/boot/$NAME"
RD_WORK="$SCRATCH_DIR/ramdisk_${IB}_${BOARD}"
DEC_IPAD="$SCRATCH_DIR/fw/dec/ipad_${IB}"
mkdir -p "$OUT" "$RD_WORK"

echo "[1/5] Building arm64e iOS ipad_ramdiskd..."
make -C "$REPO/shims" all

echo "[2/5] Extracting ${IB} RestoreRamDisk & TrustCache..."
RD_DMG_NAME="$("$PYTHON" - "$IPAD_IPSW" "$BOARD" <<'PY'
import plistlib, sys, zipfile
target_dc = sys.argv[2].lower()
if not target_dc.endswith("ap"):
    target_dc += "ap"
with zipfile.ZipFile(sys.argv[1]) as z:
    bm = plistlib.loads(z.read("BuildManifest.plist"))
erase_ids = [bi for bi in bm["BuildIdentities"] if bi["Info"].get("RestoreBehavior") == "Erase"]
match = next((bi for bi in erase_ids if bi["Info"].get("DeviceClass", "").lower() == target_dc), None)
if match is None and erase_ids:
    match = erase_ids[0]
if match is None:
    raise SystemExit(f"No Erase BuildIdentity found for {target_dc}")
m = match["Manifest"]
print(m["RestoreRamDisk"]["Info"]["Path"])
print(m["RestoreTrustCache"]["Info"]["Path"])
PY
)"
RD_DMG="$(echo "$RD_DMG_NAME" | sed -n '1p')"
RD_TC_PATH="$(echo "$RD_DMG_NAME" | sed -n '2p')"
RD_TC_BASE="$(basename "$RD_TC_PATH")"
if [ ! -f "$RD_WORK/$RD_DMG" ] || [ ! -f "$RD_WORK/$RD_TC_BASE" ]; then
    unzip -o -j "$IPAD_IPSW" "$RD_DMG" "$RD_TC_PATH" -d "$RD_WORK/" >/dev/null
fi
if [ ! -f "$RD_WORK/ramdisk.raw.dmg" ]; then
    "$IPSW" img4 im4p extract "$RD_WORK/$RD_DMG" -o "$RD_WORK/ramdisk.raw.dmg"
fi

echo "[3/5] Injecting ipad_ramdiskd + LaunchDaemon into writable APFS ramdisk copy..."
RD_TMP="$(mktemp -d "${TMPDIR:-/tmp}/macosonipad_rd_${BOARD}.XXXXXX")"
RW_DMG="$RD_TMP/ramdisk_rw.dmg"
RD_MNT="$RD_TMP/mnt"
mkdir -p "$RD_MNT"
cleanup() {
    diskutil eject "$RD_MNT" >/dev/null 2>&1 || hdiutil detach "$RD_MNT" -force >/dev/null 2>&1 || true
    rm -rf "$RD_TMP"
}
trap cleanup EXIT

cp "$RD_WORK/ramdisk.raw.dmg" "$RW_DMG"
# Grow slightly (+16 MB) if free space is tight, then mount read-write
hdiutil resize -size 270m "$RW_DMG" >/dev/null 2>&1 || true
hdiutil attach -readwrite -nobrowse -owners on -mountpoint "$RD_MNT" "$RW_DMG" >/dev/null

run_sudo() {
    if [ -n "${SUDO_PASS:-}" ]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S "$@"
    else
        sudo "$@"
    fi
}

run_sudo mkdir -p "$RD_MNT/mnt" "$RD_MNT/usr/local/bin" "$RD_MNT/System/Library/LaunchDaemons"
run_sudo install -o 0 -g 0 -m 755 "$REPO/out/shims/ipad_ramdiskd" "$RD_MNT/usr/local/bin/ipad_ramdiskd"
PLIST_TMP="$RD_TMP/com.macosonipad.ramdiskd.plist"
cat > "$PLIST_TMP" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.macosonipad.ramdiskd</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/ipad_ramdiskd</string>
        <string>2222</string>
    </array>
    <key>POSIXSpawnType</key>
    <string>Interactive</string>
    <key>EnablePressuredExit</key>
    <false/>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/dev/console</string>
    <key>StandardErrorPath</key>
    <string>/dev/console</string>
</dict>
</plist>
PLIST
run_sudo install -o 0 -g 0 -m 644 "$PLIST_TMP" "$RD_MNT/System/Library/LaunchDaemons/com.macosonipad.ramdiskd.plist"
rm -f "$PLIST_TMP"
run_sudo xattr -c "$RD_MNT/usr/local/bin/ipad_ramdiskd" "$RD_MNT/System/Library/LaunchDaemons/com.macosonipad.ramdiskd.plist" 2>/dev/null || true
OWN_CHECK="$(stat -f '%u:%g' "$RD_MNT/System/Library/LaunchDaemons/com.macosonipad.ramdiskd.plist")"
[ "$OWN_CHECK" = "0:0" ] || { echo "Error: ramdiskd plist ownership is $OWN_CHECK, expected 0:0" >&2; exit 1; }

# Patch restored_external's 120s idle timeout (mov w23, #0x78 -> b [no timeout]) so 28 GB USB installs never reboot mid-stream
RESTORED_ORIG="$RD_MNT/usr/local/bin/restored_external"
RESTORED_WORK="$RD_TMP/restored_external_patched"
RESTORED_ENT="$RD_TMP/restored_external_ent.plist"
cp "$RESTORED_ORIG" "$RESTORED_WORK"
codesign -d --entitlements :- "$RESTORED_ORIG" > "$RESTORED_ENT" 2>/dev/null
"$PYTHON" - "$RESTORED_WORK" <<'PY'
import struct, sys
from pathlib import Path
p = Path(sys.argv[1])
buf = bytearray(p.read_bytes())
# Locate the default 120s (0x78) timeout load right after CFRelease(x21) and jump to the [no timeout] branch (+0x154)
needle = struct.pack("<II", 0x52800f17, 0xf90003f7)  # mov w23, #0x78 ; str x23, [sp]
idx = buf.find(needle)
assert idx != -1, "Could not locate restored_external 120s timeout site"
# Verify target at idx+0x154 is `adrp x0, ...; add x0, ...; bl ...; mov x21, #0`
target = idx + 0x154
assert struct.unpack_from("<I", buf, target + 12)[0] == 0xd2800015, f"Unexpected insn at {target+12:#x}"
struct.pack_into("<I", buf, idx, 0x14000055)  # b #(+0x154) -> [no timeout], x21 = NULL
p.write_bytes(buf)
print(f"  Patched restored_external idle timeout @ {idx:#x} -> [no timeout] ({target:#x})")
PY
codesign -f -s - --timestamp=none --identifier com.apple.restored_external --entitlements "$RESTORED_ENT" "$RESTORED_WORK" >/dev/null 2>&1
run_sudo install -o 0 -g 0 -m 755 "$RESTORED_WORK" "$RESTORED_ORIG"
run_sudo xattr -c "$RESTORED_ORIG" 2>/dev/null || true
cp "$RESTORED_WORK" "$RD_WORK/restored_external.patched"
rm -f "$RESTORED_WORK" "$RESTORED_ENT"

sync
diskutil eject "$RD_MNT" >/dev/null 2>&1 || hdiutil detach "$RD_MNT" >/dev/null 2>&1 || hdiutil detach "$RD_MNT" -force >/dev/null
cp "$RW_DMG" "$OUT/ramdisk.raw.dmg"

echo "[4/5] Building rd=md0 iBSS/iBEC/DeviceTree/TrustCache/KernelCache for $BOARD..."
RD_BOOTARGS="rd=md0 -v serial=3 debug=0x14e wdt=-1 keepsyms=1 cs_enforcement_disable=1 amfi_enforce_launch_constraints=0"
"$PYTHON" - "$REPO" "$SCRATCH_DIR" "$RD_WORK" "$OUT" "$BOARD" "$RD_BOOTARGS" "${IBSS_FALLBACK_RAW:-}" "${IBEC_FALLBACK_RAW:-}" "$RD_TC_BASE" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])

from patcher.boards import get_board, ramdisk_bootargs, resolve_paths
from patcher.devicetree_patch import patch_devicetree_for_macos
from patcher.iboot_patch import patch_iboot
from patcher.kernel_patches import apply_all_kernel_patches
from patcher.trustcache import merge_trustcaches

repo, scratch_dir, rd_work, out = map(Path, sys.argv[1:5])
board, bootargs, ibss_fb, ibec_fb, rd_tc_base = sys.argv[5:10]

spec = get_board(board)
bootargs = f"{bootargs} {ramdisk_bootargs(spec)}".strip()
paths = resolve_paths(spec, scratch_dir)
print(f"  Ramdisk target: {spec.board} ({spec.product} — {spec.name}, {spec.soc})")

ibss_src = Path(ibss_fb) if ibss_fb and Path(ibss_fb).is_file() else paths["ibss"]
ibec_src = Path(ibec_fb) if ibec_fb and Path(ibec_fb).is_file() else paths["ibec"]
r_ibss = patch_iboot(ibss_src, out / "iBSS.patched.raw")
r_ibec = patch_iboot(ibec_src, out / "iBEC.patched.raw", bootargs=bootargs, redirect_ramdisk=True)
print(f"  iBSS ({ibss_src.name}) img4_cb={r_ibss.img4_cb_off:#x}; iBEC ({ibec_src.name}) rd=md0 -> {r_ibec.bootargs_cave_off:#x}")

# Patch DeviceTree (amfi-allows-trust-cache-load=1; keep standard ramdisk mount semantics)
dt_changes = patch_devicetree_for_macos(
    paths["dtree"],
    out / "devicetree.raw",
    system_spec=None,
    single_volume=False,
    restore_ramdisk=True,
)
print(f"  DT: {len(dt_changes)} properties updated")

raw_tc, n_cd = merge_trustcaches(
    [rd_work / rd_tc_base],
    extra_binaries=[repo / "out/shims/ipad_ramdiskd", rd_work / "restored_external.patched"],
    out_path=out / "trustcache.raw",
)
print(f"  Ramdisk TrustCache v2: {n_cd} cdhashes ({len(raw_tc)} bytes, incl. ipad_ramdiskd + patched restored_external)")

fk = apply_all_kernel_patches(
    paths["kernel"],
    out / "kernelcache.raw",
    restore_ramdisk=True,
)
print(f"  KernelCache ({paths['kernel'].name}): {len(fk.patches)} patches applied, corecrypto FIPS={fk.verify_corecrypto_fips()}")
(out / "BOOTARGS.txt").write_text(bootargs + "\n")
(out / "BOARD.txt").write_text(f"{spec.board}\n{paths['gfx_fw']}\n{paths['sio_fw']}\n\n\n\n\n")
PY

echo "[5/5] Wrapping ramdisk IM4P/IMG4 payloads..."
"$IPSW" img4 im4p create --type ibec "$OUT/iBEC.patched.raw" -o "$OUT/iBEC.im4p"
"$IPSW" img4 im4p create --type rdtr "$OUT/devicetree.raw" -o "$OUT/devicetree.im4p"
"$IPSW" img4 im4p create --type rtsc "$OUT/trustcache.raw" -o "$OUT/trustcache.im4p"
"$IPSW" img4 im4p create --type rdsk "$OUT/ramdisk.raw.dmg" -o "$OUT/ramdisk.im4p"
"$IPSW" img4 im4p create --type rkrn --compress lzfse_iboot "$OUT/kernelcache.raw" -o "$OUT/kernelcache.im4p"

IM4M="$FILLER_IM4M"
if [ -s "$IM4M" ]; then
    for pair in iBEC:iBEC devicetree:devicetree trustcache:trustcache ramdisk:ramdisk kernelcache:kernelcache; do
        stem="${pair%%:*}"
        "$IPSW" img4 create --im4p "$OUT/${stem}.im4p" --im4m "$IM4M" --output "$OUT/${stem}.img4"
    done
    KC_SZ="$(stat -f%z "$OUT/kernelcache.img4")"
    KC_PAD="$RD_TMP/kernelcache.pad.raw"
    KC_TRIES=0
    while [ $((KC_SZ % 64)) -eq 0 ]; do
        KC_TRIES=$((KC_TRIES + 1))
        if [ "$KC_TRIES" -gt 8 ]; then
            echo "Error: ramdisk kernelcache.img4 remained 64-byte aligned after $KC_TRIES pad attempts" >&2
            exit 1
        fi
        [ -f "$KC_PAD" ] || cp "$OUT/kernelcache.raw" "$KC_PAD"
        # The pad must not compress away; a single zero byte can vanish in LZFSE.
        printf 'q7Z.kW2' >> "$KC_PAD"
        "$IPSW" img4 im4p create --type rkrn --compress lzfse_iboot "$KC_PAD" -o "$OUT/kernelcache.im4p"
        "$IPSW" img4 create --im4p "$OUT/kernelcache.im4p" --im4m "$IM4M" --output "$OUT/kernelcache.img4"
        KC_SZ="$(stat -f%z "$OUT/kernelcache.img4")"
    done
else
    echo "  [!] No IM4M yet at $IM4M — IM4P payloads ready (will wrap to IMG4 automatically once an ApImg4Ticket is fetched)."
fi
echo "Ramdisk bootset ready in $OUT"
ls -lh "$OUT"
