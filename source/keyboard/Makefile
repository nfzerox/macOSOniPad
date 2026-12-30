# Build native virtual Keyboard.app (Mac Catalyst, com.mac.touchkeyboard) -> ../out/keyboard/Keyboard.app
SDK := $(shell xcrun --show-sdk-path --sdk macosx)
SCRATCH_DIR ?= $(shell bash -c 'REPO=..; [ -f ../config.env ] && source ../config.env >/dev/null 2>&1; echo "$${SCRATCH_DIR:-../scratch}"')
APP := ../out/keyboard/Keyboard.app
BIN := $(APP)/Contents/MacOS/Keyboard
RES := $(APP)/Contents/Resources
ICON := $(RES)/Assets.car
ICON_SRC := AppIcon.icon/icon.json AppIcon.icon/Assets/keyboard.svg
PARTIAL_PLIST := ../out/keyboard/.icon_partial.plist

SRCS := TKInjector.m TKInputSources.m TKCandidateEngine.m TKFocusMonitor.m TKFloatingButton.m TKTopBar.m TKKeyboardView.m TKEmojiView.m TKMain.m
HDRS := TKInjector.h TKInputSources.h TKCandidateEngine.h TKFocusMonitor.h TKFloatingButton.h TKTopBar.h TKKeyboardView.h TKEmojiView.h

CFLAGS := -target arm64-apple-ios18.0-macabi \
          -isysroot "$(SDK)" \
          -iframework "$(SDK)/System/iOSSupport/System/Library/Frameworks" \
          -F "$(SDK)/System/iOSSupport/System/Library/Frameworks" \
          -O2 -Wall -Wextra -Wno-unused-parameter -fobjc-arc

LDFLAGS := -framework UIKit \
           -framework Foundation \
           -framework CoreGraphics \
           -framework ApplicationServices \
           -framework QuartzCore \
           -framework IOKit

ACTOOL := $(shell xcrun -f actool 2>/dev/null)
ALL_DEPS := $(BIN) Keyboard.entitlements
ifneq ($(strip $(ACTOOL)),)
ALL_DEPS += $(ICON)
endif

.PHONY: all clean run

all: $(ALL_DEPS)
	xattr -cr "$(APP)" 2>/dev/null || true; codesign -f -s - --timestamp=none --entitlements Keyboard.entitlements "$(APP)"
	@echo "[OK] Built $(APP)"

$(ICON): $(ICON_SRC)
	mkdir -p "$(RES)"
	xcrun actool "$(CURDIR)/AppIcon.icon" \
		--compile "$(abspath $(RES))" \
		--output-format human-readable-text --warnings --errors \
		--output-partial-info-plist "$(abspath $(PARTIAL_PLIST))" \
		--app-icon AppIcon --include-all-app-icons \
		--enable-on-demand-resources NO \
		--development-region en \
		--target-device mac \
		--minimum-deployment-target 26.0 \
		--platform macosx
	rm -f "$(PARTIAL_PLIST)"

$(BIN): $(SRCS) $(HDRS) Info.plist
	mkdir -p "$(APP)/Contents/MacOS" "$(RES)"
	cp Info.plist "$(APP)/Contents/Info.plist"
	clang $(CFLAGS) $(SRCS) $(LDFLAGS) -o "$(BIN)"

run: all
	/usr/bin/open -W -n "$(APP)" --args --trigger=mouse --show

clean:
	rm -rf "$(APP)" "$(PARTIAL_PLIST)"
