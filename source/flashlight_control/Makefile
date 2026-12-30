SDK       := $(shell xcrun --show-sdk-path)
TOOLCHAIN := $(shell dirname $(shell dirname $(shell dirname $(shell xcrun -f swiftc))))
AIMP      := $(shell xcrun -f appintentsmetadataprocessor)
OUTDIR    := ../out/flashlight_control
APP       := $(OUTDIR)/Flashlight.app
APPEX     := $(APP)/Contents/PlugIns/FlashlightControl.appex
BUILD     := $(OUTDIR)/build
TARGET    := arm64-apple-macosx26.0
STAMP     := $(BUILD)/.built
ICON_SRC  := AppIcon.icon/icon.json AppIcon.icon/Assets/flashlight.svg
VIS_SRC   := ../rotation_control/ControlVisibilityFix.m
TEAMID_PY := ../rotation_control/patch_teamid.py

.PHONY: all clean

all: $(STAMP)

$(OUTDIR) $(BUILD):
	mkdir -p $@

$(STAMP): FlashlightHost.swift FlashlightControl.swift $(VIS_SRC) $(ICON_SRC) HostInfo.plist ControlInfo.plist Control.entitlements | $(OUTDIR) $(BUILD)
	rm -rf "$(APP)"
	mkdir -p "$(APP)/Contents/MacOS" "$(APP)/Contents/Resources" "$(APPEX)/Contents/MacOS" "$(APPEX)/Contents/Resources"
	cp HostInfo.plist "$(APP)/Contents/Info.plist"
	cp ControlInfo.plist "$(APPEX)/Contents/Info.plist"
	xcrun actool "$(CURDIR)/AppIcon.icon" \
		--compile "$(CURDIR)/$(APP)/Contents/Resources" \
		--output-format human-readable-text --warnings --errors \
		--output-partial-info-plist "$(CURDIR)/$(BUILD)/.icon_partial.plist" \
		--app-icon AppIcon --include-all-app-icons \
		--enable-on-demand-resources NO \
		--development-region en \
		--target-device mac \
		--minimum-deployment-target 26.0 \
		--platform macosx
	cp "$(APP)/Contents/Resources/Assets.car" "$(APPEX)/Contents/Resources/Assets.car"
	[ -f "$(APP)/Contents/Resources/AppIcon.icns" ] && cp "$(APP)/Contents/Resources/AppIcon.icns" "$(APPEX)/Contents/Resources/AppIcon.icns" || true
	swiftc -O -parse-as-library -target $(TARGET) -sdk "$(SDK)" \
		-framework AppKit -framework WidgetKit \
		-o "$(APP)/Contents/MacOS/Flashlight" FlashlightHost.swift
	printf '["AppIntent","SetValueIntent","AppEntity","AppEnum","AppShortcutsProvider","WidgetConfigurationIntent","ControlConfigurationIntent","ControlWidget"]\n' > "$(BUILD)/protocols.txt"
	swiftc -O -c -parse-as-library -module-name FlashlightControl -target $(TARGET) -sdk "$(SDK)" \
		-application-extension \
		-Xfrontend -const-gather-protocols-file -Xfrontend "$(BUILD)/protocols.txt" \
		-Xfrontend -emit-const-values-path -Xfrontend "$(BUILD)/FlashlightControl.swiftconstvalues" \
		-o "$(BUILD)/FlashlightControl.o" FlashlightControl.swift
	clang -Os -fobjc-arc -target $(TARGET) -isysroot "$(SDK)" -c \
		-o "$(BUILD)/ControlVisibilityFix.o" "$(VIS_SRC)"
	swiftc -O -target $(TARGET) -sdk "$(SDK)" \
		-application-extension \
		-framework AppKit -framework Foundation -framework SwiftUI -framework WidgetKit -framework AppIntents \
		-Xlinker -e -Xlinker _NSExtensionMain \
		-o "$(APPEX)/Contents/MacOS/FlashlightControl" "$(BUILD)/FlashlightControl.o" "$(BUILD)/ControlVisibilityFix.o"
	printf '%s\n' "$(CURDIR)/FlashlightControl.swift" > "$(BUILD)/sources.txt"
	printf '%s\n' "$(CURDIR)/$(BUILD)/FlashlightControl.swiftconstvalues" > "$(BUILD)/constvals.txt"
	"$(AIMP)" \
		--output "$(APPEX)/Contents/Resources" \
		--toolchain-dir "$(TOOLCHAIN)" \
		--module-name FlashlightControl \
		--sdk-root "$(SDK)" \
		--xcode-version 2700 \
		--platform-family macOS \
		--deployment-target 26.0 \
		--target-triple $(TARGET) \
		--source-file-list "$(BUILD)/sources.txt" \
		--swift-const-vals-list "$(BUILD)/constvals.txt" \
		--force
	xattr -cr "$(APPEX)" 2>/dev/null || true; codesign -f -s - --timestamp=none --entitlements Control.entitlements "$(APPEX)"
	python3 "$(TEAMID_PY)" "$(APPEX)/Contents/MacOS/FlashlightControl" MACOSONIPD
	xattr -cr "$(APP)" 2>/dev/null || true; codesign -f -s - --timestamp=none "$(APP)"
	python3 "$(TEAMID_PY)" "$(APP)/Contents/MacOS/Flashlight" MACOSONIPD
	touch "$(STAMP)"

clean:
	rm -rf "$(OUTDIR)"
