#!/usr/bin/env bash
# Build, install, pre-authorize (scoped to macvdmtool dfu only), and launch iPadDFU.app menu bar extra.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
SRC="$REPO/tools/iPadDFUMenu"
MACVDMTOOL="$REPO/out/tools/macvdmtool"
APP_OUT="$REPO/out/tools/iPadDFU.app"
APP_INSTALL="/Applications/iPadDFU.app"

if [ ! -x "$MACVDMTOOL" ]; then
    echo "Error: $MACVDMTOOL not found. Build macvdmtool first via ./run.sh setup" >&2
    exit 1
fi

rm -rf "$APP_OUT"
mkdir -p "$APP_OUT/Contents/MacOS" "$APP_OUT/Contents/Helpers"

echo "[iPadDFUMenu] Compiling native Swift menu bar extra..."
swiftc -O -framework AppKit -framework Foundation \
    "$SRC/main.swift" -o "$APP_OUT/Contents/MacOS/iPadDFU"

cp "$MACVDMTOOL" "$APP_OUT/Contents/Helpers/macvdmtool"
chmod 755 "$APP_OUT/Contents/Helpers/macvdmtool"

cat > "$APP_OUT/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.macosonipad.ipaddfu</string>
    <key>CFBundleName</key>
    <string>iPadDFU</string>
    <key>CFBundleExecutable</key>
    <string>iPadDFU</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
</dict>
</plist>
PLIST

codesign -f -s - --timestamp=none "$APP_OUT/Contents/Helpers/macvdmtool" >/dev/null
codesign -f -s - --timestamp=none "$APP_OUT" >/dev/null

if [ "${1:-}" = "--install" ]; then
    pkill -x iPadDFU 2>/dev/null || true
    rm -rf "$APP_INSTALL"
    cp -a "$APP_OUT" "$APP_INSTALL"
    HELPER_INSTALLED="$APP_INSTALL/Contents/Helpers/macvdmtool"
    RULE="$(id -un) ALL=(root) NOPASSWD: $HELPER_INSTALLED dfu"
    if [ -n "${SUDO_PASS:-}" ]; then
        printf '%s\n' "$SUDO_PASS" | sudo -S sh -c "chown root:wheel '$HELPER_INSTALLED' && chmod 755 '$HELPER_INSTALLED' && printf '%s\n' '$RULE' > /etc/sudoers.d/macosonipad-macvdmtool && chmod 0440 /etc/sudoers.d/macosonipad-macvdmtool && visudo -cf /etc/sudoers.d/macosonipad-macvdmtool"
    else
        sudo sh -c "chown root:wheel '$HELPER_INSTALLED' && chmod 755 '$HELPER_INSTALLED' && printf '%s\n' '$RULE' > /etc/sudoers.d/macosonipad-macvdmtool && chmod 0440 /etc/sudoers.d/macosonipad-macvdmtool && visudo -cf /etc/sudoers.d/macosonipad-macvdmtool"
    fi
    # Add Login Item so it stays in the menu bar across Mac reboots (optional, non-fatal)
    osascript -e 'tell application "System Events" to make login item at end with properties {path:"/Applications/iPadDFU.app", hidden:false}' >/dev/null 2>&1 || true
    open "$APP_INSTALL"
    echo "[iPadDFUMenu] Installed, pre-authorized, and launched $APP_INSTALL"
fi
