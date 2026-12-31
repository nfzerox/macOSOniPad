#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_SRC="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUTDIR="${1:-$REPO_SRC/out/shims}"
# actool works in a background process with its own current directory, so relative paths go astray
mkdir -p "$OUTDIR"
OUTDIR="$(cd "$OUTDIR" && pwd)"
APP="$OUTDIR/Cellular Data.app"
APPEX="$APP/Contents/PlugIns/CellularControlWidget.appex"
BUILD="$OUTDIR/cellular_control_build"
TARGET="arm64-apple-macosx26.0"

SDK="$(xcrun --show-sdk-path --sdk macosx)"
TOOLCHAIN="$(dirname "$(dirname "$(dirname "$(xcrun -f swiftc)")")")"
AIMP="$(xcrun -f appintentsmetadataprocessor)"
VIS_SRC="$REPO_SRC/rotation_control/ControlVisibilityFix.m"
TEAMID_PY="$REPO_SRC/rotation_control/patch_teamid.py"
L10N_PY="$SCRIPT_DIR/gen_l10n.py"

# make only checks that the bundle exists, so do not leave half of one behind
trap 'rc=$?; [ "$rc" -eq 0 ] || rm -rf "$APP"; exit "$rc"' EXIT

rm -rf "$APP" "$OUTDIR/CellularControl.app" "$BUILD"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" \
         "$APPEX/Contents/MacOS" "$APPEX/Contents/Resources" \
         "$BUILD"

cp "$SCRIPT_DIR/Info.plist" "$APP/Contents/Info.plist"
cp "$SCRIPT_DIR/WidgetInfo.plist" "$APPEX/Contents/Info.plist"

echo "[CellularControl] Compiling AppIcon.icon..."
python3 "$REPO_SRC/tools/icon_compat.py" "$SCRIPT_DIR/AppIcon.icon" "$BUILD/AppIcon.icon"
xcrun actool "$BUILD/AppIcon.icon" \
  --compile "$APP/Contents/Resources" \
  --output-format human-readable-text --warnings --errors \
  --output-partial-info-plist "$BUILD/.icon_partial.plist" \
  --app-icon AppIcon --include-all-app-icons \
  --enable-on-demand-resources NO \
  --development-region en \
  --target-device mac \
  --minimum-deployment-target 26.0 \
  --platform macosx
cp "$APP/Contents/Resources/Assets.car" "$APPEX/Contents/Resources/Assets.car"
[ -f "$APP/Contents/Resources/AppIcon.icns" ] && cp "$APP/Contents/Resources/AppIcon.icns" "$APPEX/Contents/Resources/AppIcon.icns" || true

echo "[CellularControl] Generating 41-language macOS localizations..."
python3 "$L10N_PY" cellular "$APP/Contents/Resources" "$APPEX/Contents/Resources"

echo "[CellularControl] Building main menu bar & settings app..."
xcrun swiftc \
  -O -parse-as-library \
  -target "$TARGET" \
  -sdk "$SDK" \
  -framework SwiftUI -framework AppKit -framework QuartzCore -framework WidgetKit -framework Combine \
  "$SCRIPT_DIR/CellularIPC.swift" \
  "$SCRIPT_DIR/CellularSignalView.swift" \
  "$SCRIPT_DIR/ControlCenterSeed.swift" \
  "$SCRIPT_DIR/CellularControlApp.swift" \
  -o "$APP/Contents/MacOS/CellularControl"

echo "[CellularControl] Building Control Center WidgetKit extension..."
printf '["AppIntent","SetValueIntent","AppEntity","AppEnum","AppShortcutsProvider","WidgetConfigurationIntent","ControlConfigurationIntent","ControlWidget"]\n' > "$BUILD/protocols.txt"

xcrun swiftc \
  -O -c -parse-as-library \
  -module-name CellularControlWidget \
  -target "$TARGET" \
  -sdk "$SDK" \
  -application-extension \
  -Xfrontend -const-gather-protocols-file -Xfrontend "$BUILD/protocols.txt" \
  -Xfrontend -emit-const-values-path -Xfrontend "$BUILD/WidgetExtension.swiftconstvalues" \
  -o "$BUILD/WidgetExtension.o" \
  "$SCRIPT_DIR/WidgetExtension.swift"

EXTRA_OBJS=()
if [ -f "$VIS_SRC" ]; then
  clang -Os -fobjc-arc -target "$TARGET" -isysroot "$SDK" -c \
    -o "$BUILD/ControlVisibilityFix.o" "$VIS_SRC"
  EXTRA_OBJS+=("$BUILD/ControlVisibilityFix.o")
fi

xcrun swiftc \
  -O \
  -target "$TARGET" \
  -sdk "$SDK" \
  -application-extension \
  -framework AppKit -framework Foundation -framework SwiftUI -framework WidgetKit -framework AppIntents \
  -Xlinker -e -Xlinker _NSExtensionMain \
  -o "$APPEX/Contents/MacOS/CellularControlWidget" \
  "$BUILD/WidgetExtension.o" "${EXTRA_OBJS[@]}"

printf '%s\n' "$SCRIPT_DIR/WidgetExtension.swift" > "$BUILD/sources.txt"
printf '%s\n' "$BUILD/WidgetExtension.swiftconstvalues" > "$BUILD/constvals.txt"

echo "[CellularControl] Generating AppIntents metadata..."
"$AIMP" \
  --output "$APPEX/Contents/Resources" \
  --toolchain-dir "$TOOLCHAIN" \
  --module-name CellularControlWidget \
  --sdk-root "$SDK" \
  --xcode-version 2700 \
  --platform-family macOS \
  --deployment-target 26.0 \
  --target-triple "$TARGET" \
  --source-file-list "$BUILD/sources.txt" \
  --swift-const-vals-list "$BUILD/constvals.txt" \
  --force

echo "[CellularControl] Finalizing app bundle..."
codesign -f -s - --timestamp=none --entitlements "$SCRIPT_DIR/Widget.entitlements" "$APPEX"
if [ -f "$TEAMID_PY" ]; then
  python3 "$TEAMID_PY" "$APPEX/Contents/MacOS/CellularControlWidget" MACOSONIPD
fi
codesign -f -s - --timestamp=none "$APP"
if [ -f "$TEAMID_PY" ]; then
  python3 "$TEAMID_PY" "$APP/Contents/MacOS/CellularControl" MACOSONIPD
fi

echo "[CellularControl] Built $APP"
