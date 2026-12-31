# Build minimal arm64e macOS helper binaries (ZERO global DYLD_INSERT_LIBRARIES!)
#   - libagxa12_macos_glue.dylib: scoped LC_LOAD_DYLIB inside AGXMetalA12.bundle only
#   - apfs_boot_util:             single-volume APFS bring-up stub
#   - absentd:                    stub for absent hardware daemons (mobileactivationd, cryptexd)
CC       := clang
ARCH     := -arch arm64e
MINVER   := -mmacosx-version-min=15.0
CFLAGS   := $(ARCH) $(MINVER) -O2 -Wall -Wextra
IOS_SDK  := $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
IOS_CC   := xcrun --sdk iphoneos clang
OUTDIR   := ../out/shims
TOOLSDIR := ../out/tools

.PHONY: all clean

SHIMS    := $(OUTDIR)/libagxa12_macos_glue.dylib $(OUTDIR)/agx_metal_proxy $(OUTDIR)/AGXMetalA12_x86_64 $(OUTDIR)/libAppleCVHWA_ipad.dylib $(OUTDIR)/libbt_btsync.dylib $(OUTDIR)/libbtleserver_stub.dylib $(OUTDIR)/libbtleserver_stub_bb.dylib $(OUTDIR)/libbtleserver_stub_sl.dylib $(OUTDIR)/libbtleserver_stub_vv.dylib $(OUTDIR)/AccessoryiAP2Shim $(OUTDIR)/apfs_boot_util $(OUTDIR)/absentd $(OUTDIR)/set_default_audio $(OUTDIR)/mt_probe $(OUTDIR)/smc_dump $(OUTDIR)/hdiutil_shim $(OUTDIR)/ipad_ramdiskd $(OUTDIR)/ipad_buttond $(OUTDIR)/ipad_rotated $(OUTDIR)/hid_prefs_sync $(OUTDIR)/cameracaptured_h10 $(OUTDIR)/awc_enable $(OUTDIR)/pencil_pair $(OUTDIR)/pencil_hid_bridge $(OUTDIR)/kbd_power $(OUTDIR)/trackpad_bridge $(OUTDIR)/kpatch_cli $(OUTDIR)/AURotationShading.component $(OUTDIR)/TouchRotateServiceFilter.plugin $(OUTDIR)/WindowServerTransportAllow.feature $(TOOLSDIR)/da_block_mount

all: $(SHIMS)

# Compiler flags live in this file, so an update of it has to rebuild the helpers.
$(SHIMS) $(OUTDIR)/agx_bc_decode.o: Makefile

$(OUTDIR) $(TOOLSDIR):
	mkdir -p $@

$(OUTDIR)/agx_bc_decode.o: agx_bc_decode.c agx_bc_decode.h | $(OUTDIR)
	$(CC) $(CFLAGS) -c -o $@ agx_bc_decode.c

$(OUTDIR)/libagxa12_macos_glue.dylib: agxa12_macos_glue.m agxa12_libcpp_glue.cpp $(OUTDIR)/agx_bc_decode.o | $(OUTDIR)
	clang++ $(CFLAGS) -dynamiclib -fobjc-arc \
		-install_name @loader_path/../Frameworks/libagxa12_macos_glue.dylib \
		-Wl,-reexport-lc++ \
		-o $@ agxa12_macos_glue.m agxa12_libcpp_glue.cpp $(OUTDIR)/agx_bc_decode.o
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/libAppleCVHWA_ipad.dylib: cvhwa_glue.c | $(OUTDIR)
	$(CC) $(CFLAGS) -dynamiclib \
		-install_name /usr/local/lib/libAppleCVHWA_ipad.dylib \
		-o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/apfs_boot_util: apfs_boot_util.c apfs_boot_util.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements apfs_boot_util.entitlements $@

$(OUTDIR)/absentd: absentd.c | $(OUTDIR)
	$(CC) $(CFLAGS) -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/set_default_audio: set_default_audio.c | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreAudio -framework CoreFoundation -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/mt_probe: mt_probe.m mt_probe.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements mt_probe.entitlements $@

$(OUTDIR)/kbd_power: kbd_power.c kbd_power.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements kbd_power.entitlements $@

$(OUTDIR)/trackpad_bridge: trackpad_bridge.c trackpad_bridge.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements trackpad_bridge.entitlements $@

$(OUTDIR)/kpatch_cli: kpatch_cli.c | $(OUTDIR)
	$(CC) $(CFLAGS) -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/smc_dump: smc_dump.c smc_dump.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements smc_dump.entitlements $@

$(OUTDIR)/ipad_ramdiskd: ipad_ramdiskd.c ipad_ramdiskd.entitlements | $(OUTDIR)
	$(IOS_CC) -arch arm64e -isysroot $(IOS_SDK) -miphoneos-version-min=17.0 -O2 -Wall -Wextra \
		-o $@ $<
	codesign -f -s - --timestamp=none --entitlements ipad_ramdiskd.entitlements $@

$(OUTDIR)/ipad_buttond: ipad_buttond.c ipad_buttond.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements ipad_buttond.entitlements $@

$(OUTDIR)/ipad_rotated: ipad_rotated.c | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework CoreGraphics -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/hid_prefs_sync: hid_prefs_sync.c mt_probe.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework IOKit -lobjc -o $@ $<
	codesign -f -s - --timestamp=none --entitlements mt_probe.entitlements $@

$(OUTDIR)/cameracaptured_h10: cameracaptured_h10.m cameracaptured_h10.info.plist cameracaptured_h10.entitlements | $(OUTDIR)
	clang -arch arm64 $(MINVER) -O2 -Wall -Wextra -fobjc-arc \
		-framework Foundation -framework CoreMedia -framework CoreVideo -framework VideoToolbox \
		-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker cameracaptured_h10.info.plist \
		-o $@ $<
	codesign -f -s - --timestamp=none --identifier com.apple.cameracaptured --entitlements cameracaptured_h10.entitlements $@

$(OUTDIR)/AccessoryiAP2Shim: AccessoryiAP2Shim_stub.m | $(OUTDIR)
	$(CC) $(CFLAGS) -dynamiclib -fobjc-arc -framework Foundation \
		-install_name /System/Library/PrivateFrameworks/AccessoryiAP2Shim.framework/AccessoryiAP2Shim \
		-compatibility_version 1.0.0 -current_version 1.0.0 \
		-o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/awc_enable: awc_enable.c | $(OUTDIR)
	$(CC) $(CFLAGS) -framework IOKit -framework CoreFoundation -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/hdiutil_shim: hdiutil_shim.m | $(OUTDIR)
	$(CC) $(CFLAGS) -fobjc-arc -framework Foundation -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/pencil_pair: pencil_pair.m pencil_pair.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -fobjc-arc -Wno-arc-performSelector-leaks -Wno-unused-parameter \
		-framework Foundation -framework CoreBluetooth -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements pencil_pair.entitlements $@

$(OUTDIR)/pencil_hid_bridge: pencil_hid_bridge.c pencil_hid_bridge.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -framework CoreFoundation -framework CoreGraphics -framework IOKit -o $@ $<
	codesign -f -s - --timestamp=none --entitlements pencil_hid_bridge.entitlements $@

$(OUTDIR)/libbt_btsync.dylib: bt_btsync.c | $(OUTDIR)
	$(CC) $(CFLAGS) -dynamiclib -framework CoreFoundation -framework IOKit \
		-install_name /usr/local/lib/libbt_btsync.dylib -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/libbtleserver_stub.dylib: btleserver_stub.m | $(OUTDIR)
	$(CC) $(CFLAGS) -DSTUB_ME -dynamiclib -fobjc-arc -framework Foundation \
		-install_name /usr/local/lib/libbtleserver_stub.dylib \
		-compatibility_version 1.0.0 -current_version 1.0.0 -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/libbtleserver_stub_bb.dylib: btleserver_stub.m | $(OUTDIR)
	$(CC) $(CFLAGS) -DSTUB_BB -dynamiclib -fobjc-arc -framework Foundation \
		-install_name /usr/local/lib/libbtleserver_stub_bb.dylib \
		-compatibility_version 1.0.0 -current_version 1.0.0 -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/libbtleserver_stub_sl.dylib: btleserver_stub.m | $(OUTDIR)
	$(CC) $(CFLAGS) -DSTUB_SL -dynamiclib -fobjc-arc -framework Foundation \
		-install_name /usr/local/lib/libbtleserver_stub_sl.dylib \
		-compatibility_version 1.0.0 -current_version 1.0.0 -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/libbtleserver_stub_vv.dylib: btleserver_stub.m | $(OUTDIR)
	$(CC) $(CFLAGS) -DSTUB_VV -dynamiclib -fobjc-arc -framework Foundation \
		-install_name /usr/local/lib/libbtleserver_stub_vv.dylib \
		-compatibility_version 1.0.0 -current_version 1.0.0 -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/agx_metal_proxy: agx_metal_proxy_daemon.m agx_metal_proxy_proto.h | $(OUTDIR)
	$(CC) $(CFLAGS) -fobjc-arc -framework Foundation -framework Metal -framework IOSurface -o $@ agx_metal_proxy_daemon.m
	codesign -f -s - --timestamp=none $@

# A dylib like the arm64e slice: codesign rejects a universal binary that mixes MH_DYLIB and MH_BUNDLE.
$(OUTDIR)/AGXMetalA12_x86_64: agx_metal_x86_plugin.m agx_metal_proxy_proto.h metal_private.tbd | $(OUTDIR)
	$(CC) -arch x86_64 $(MINVER) -O2 -Wall -Wextra -dynamiclib -fobjc-arc \
		-install_name /System/Library/Extensions/AGXMetalA12.bundle/Contents/MacOS/AGXMetalA12 \
		agx_metal_x86_plugin.m metal_private.tbd \
		-framework Foundation -framework Metal -framework IOSurface -framework IOKit -framework CoreFoundation \
		-o $@
	codesign -f -s - -i com.apple.AGXMetalA12 --timestamp=none $@

$(OUTDIR)/AURotationShading.component: au_rotation_shading.c au_rotation_shading.plist | $(OUTDIR)
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	cp au_rotation_shading.plist $@/Contents/Info.plist
	$(CC) -arch arm64 -arch arm64e $(MINVER) -O2 -Wall -Wextra -bundle \
		-framework AudioToolbox -framework CoreFoundation \
		-o $@/Contents/MacOS/AURotationShading au_rotation_shading.c
	codesign -f -s - --timestamp=none -i com.apple.audio.units.AURotationShading $@

$(OUTDIR)/TouchRotateServiceFilter.plugin: touch_rotate_filter.m touch_rotate_filter.plist | $(OUTDIR)
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	cp touch_rotate_filter.plist $@/Contents/Info.plist
	$(CC) -arch arm64 -arch arm64e $(MINVER) -O2 -Wall -Wextra -fobjc-arc -bundle \
		-framework Foundation \
		-o $@/Contents/MacOS/TouchRotateServiceFilter touch_rotate_filter.m
	codesign -f -s - --timestamp=none -i com.apple.hid.TouchRotateServiceFilter $@

$(OUTDIR)/WindowServerTransportAllow.feature: acc_ws_allow.m acc_ws_allow.plist | $(OUTDIR)
	rm -rf $@
	mkdir -p $@/Contents/MacOS
	cp acc_ws_allow.plist $@/Contents/Info.plist
	$(CC) $(CFLAGS) -fobjc-arc -bundle \
		-framework Foundation \
		-o $@/Contents/MacOS/WindowServerTransportAllow acc_ws_allow.m
	codesign -f -s - --timestamp=none -i com.macosonipad.accessories.features.wsallow $@

$(TOOLSDIR)/da_block_mount: ../tools/da_block_mount.c | $(TOOLSDIR)
	$(CC) -O2 -Wall -Wextra -framework DiskArbitration -framework CoreFoundation \
		-o $@ $<
	codesign -f -s - --timestamp=none $@

# Not part of `all`: J418 built-in LTE cellular stack (basebandd, gestalt shim, Control Center app).
$(OUTDIR)/j418_gestalt_shim.dylib: j418_gestalt_shim.c | $(OUTDIR)
	$(CC) $(CFLAGS) -dynamiclib -framework CoreFoundation -Wl,-undefined,dynamic_lookup -o $@ $<
	codesign -f -s - --timestamp=none $@

$(OUTDIR)/basebandd: j418_basebandd.c j418_sc.m j418_sc.h j418_basebandd.entitlements | $(OUTDIR)
	$(CC) $(CFLAGS) -c j418_basebandd.c -o $(OUTDIR)/j418_basebandd.o
	$(CC) $(CFLAGS) -fobjc-arc -c j418_sc.m -o $(OUTDIR)/j418_sc.o
	$(CC) $(ARCH) $(MINVER) -O2 \
		-framework CoreFoundation -framework Foundation -framework IOKit -framework SystemConfiguration \
		-o $@ $(OUTDIR)/j418_basebandd.o $(OUTDIR)/j418_sc.o
	@tmp=$$(mktemp) && plutil -convert xml1 -o "$$tmp" j418_basebandd.entitlements && \
		codesign -f -s - --timestamp=none --entitlements "$$tmp" $@ && rm -f "$$tmp"

$(OUTDIR)/Cellular\ Data.app: CellularControl/CellularIPC.swift CellularControl/CellularSignalView.swift CellularControl/ControlCenterSeed.swift CellularControl/CellularControlApp.swift CellularControl/WidgetExtension.swift CellularControl/Info.plist CellularControl/WidgetInfo.plist CellularControl/Widget.entitlements CellularControl/AppIcon.icon/icon.json CellularControl/AppIcon.icon/Assets/cellular.svg CellularControl/build.sh CellularControl/gen_l10n.py ../tools/icon_compat.py | $(OUTDIR)
	bash CellularControl/build.sh $(OUTDIR)

.PHONY: j418-cellular
j418-cellular: $(OUTDIR)/j418_gestalt_shim.dylib $(OUTDIR)/basebandd $(OUTDIR)/Cellular\ Data.app

clean:
	rm -rf $(OUTDIR) $(TOOLSDIR)/da_block_mount
