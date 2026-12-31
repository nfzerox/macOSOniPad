# macOS on iPad

![Screenshot of macOS on iPad](source/resources/screenshots/macOS_on_iPad.png)

For the first time ever, run macOS Golden Gate 27 natively (bare metal) on iPad Pro (A12Z, A12X). Requires [Waveshare RP2350-USB-A](https://www.amazon.com/waveshare-Development-Raspberry-Dual-Architecture-Microcontroller/dp/B0DXF4WPRV/), [short USB-C to USB-A data cable](https://www.amazon.com/dp/B0CP29QP99), [fast USB-C to USB-C data cable](https://www.amazon.com/ZeroneTeck-Data-Cable-20Gbps-Video/dp/B0C9MGJM78), and Mac with Apple silicon for tethered boot. [Join our Discord server for discussions](https://discord.gg/sSZjc9rWem).

To get started, run:
```
git clone https://github.com/nfzerox/macOSOniPad.git
cd macOSOniPad
git pull
./start.sh
```

If you run into issues or need help with setup, point [Codex](https://chatgpt.com/codex), [Antigravity](https://antigravity.google), or [Claude Code](https://claude.com/product/claude-code) at this page and ask it to diagnose live and fix the issue. Because many issues can be specific to your setup, this is usually the fastest way to troubleshoot. If you find a fix, please [open a pull request](https://github.com/nfzerox/macOSOniPad/pulls). If you don't have access to a frontier coding agent, [create a new issue on Github](https://github.com/nfzerox/macOSOniPad/issues).

[See macOS on iPad in action with this video from luuu不叫噜噜噜](https://www.bilibili.com/video/BV1kVSLzpEn4/). Also seen on: [WinCentral](https://thewincentral.com/2020-ipad-pro-can-now-run-macos-27-natively-with-touch-apple-pencil-and-magic-keyboard-support/), [IT Home](https://www.ithome.com/1/047/996.htm), [KOCPC](https://en.kocpc.com.tw/archives/29935), [すまほん!!](https://smhn.info/202612-macos-on-ipad-pro-2020-a12z-bare-metal), [OneDigital](https://onedigital.mx/2026/12/29/macosenipad-macos-golden-gate-nativo-ipad-pro/), [iThinkDifferent](https://www.ithinkdiff.com/macos-golden-gate-on-ipad-pro-native-boot/), [italiamac](https://www.italiamac.it/mac/2026/12/macos-golden-gate-ipad-pro/). macOS on iPad is a community project and not affiliated with Apple. Contributions are welcome!

## Frequently Asked Questions

### Which iPad model does this support?

As of right now, this project supports running macOS Golden Gate 27.3.1 on iPad Pro (A12Z, A12X). With a frontier coding agent and some patience, this project can be ported to any other iPad with A12 and A13 chip. If you've successfully ported macOS to another iPad, please [open a pull request](https://github.com/nfzerox/macOSOniPad/pulls). Contributions are welcome!

### How well do apps and peripherals work?

As of right now, iPad Pro (A12Z, A12X) boots to a responsive macOS desktop with the following working:
- Apps: all built-in apps and macOS features work, and third party apps broadly work (including browsers, pro apps and IDEs)
- Display and power: Hardware accelerated Metal and OpenGL, Liquid Glass, 120 Hz ProMotion, auto rotation with Rotation Lock in Control Center, brightness, battery status, sleep, and wake
- Input: multi-touch (matches MacBook Pro with PROLED XDR Display), on screen virtual keyboard, Apple Pencil (2nd generation and USB-C), Magic Keyboard with trackpad, Logitech Combo Touch, and hardware buttons
- Media: quad speakers with orientation-aware stereo, microphone, front and rear cameras, flashlight, as well as hardware H.264 and HEVC video encode and decode
- Connectivity and storage: Wi-Fi, built-in LTE cellular data (on A12Z cellular models with Network pane, Control Center toggle, and menu bar signal indicator), Bluetooth, AirDrop, AirPlay, SMB file sharing (not in cellular builds), USB-C peripherals, external drives, and external displays up to 5K

### Can I use another RP2350 board instead of Waveshare RP2350-USB-A?

Yes. [Learn more here](source/docs/rp2350.md).

## Technical Overview

Rather than shimming macOS userland on top of iPadOS, we port macOS XNU to A12Z and A12X by systematically diffing macOS XNU from Apple silicon (M1) KDK against iPadOS XNU, then apply that kernel-level diff directly to the A12Z kernelcache. In-kernel code caves implement split-APFS [firmlink traversal](source/kernel_caves/firmlink_cave.c), [unified inode lookup](source/kernel_caves/firmlink_vget_cave.c), and [CONFIG_VOLFS](source/kernel_caves/volfs_cave.c), while [BSD/Mach caves](source/kernel_caves/macos_compat_cave.c) provide [desktop XNU parity](source/kernel_caves/xnu_parity_cave.c), [SysV shm](source/kernel_caves/sysv_shm_cave.c) and [msg](source/kernel_caves/sysv_msg_cave.c), MAP_JIT, and mach_vm_remap. [Kernel patches](source/patcher/kernel_patches.py) preserve corecrypto FIPS HMACs. A [KDK kext relocator](source/patcher/kextport.py) with [symbol resolver](source/patcher/symmap.py) and [fileset rewriter](source/patcher/macho_fileset.py) links native macOS KDK drivers including Sandbox, filesystems, USB, audio, Bluetooth, and AppleDiskImages into reclaimed kernelcache space with PAC and C++ vtable fixups.

EL0 SIGILL traps in [the compatibility kernel cave](source/kernel_caves/macos_compat_cave.c), [SIMD/crypto](source/kernel_caves/arm64_emu_ext_cave.c), and [FP16 FMA](source/kernel_caves/arm64_emu_fhm_cave.c) caves emulate ARMv8.4+ features on ARMv8.3 A12Z and A12X. [Rosetta support](source/kernel_caves/rosetta_cave.c) adds 47-bit user VA and oahd shims. A [dyld shared cache patcher](source/tools/patch_dsc.py) aligns UserClient selectors, SkyLight, CoreBrightness, and ASTC thumbnails for AGXMetalA12 backed by a scoped [Metal glue library](source/shims/agxa12_macos_glue.m), alongside AppleAVD, AVE2, [MacAudio configs](source/tools/patch_media_configs.py), and [H10 ISP cameras](source/shims/cameracaptured_h10.m).

[Retagged components](source/tools/retag_macos_macho.py), a patched [Wi-Fi dext](source/tools/patch_wlan_dext.py), small daemons and shims for [touch](source/shims/mt_probe.m), [Apple Pencil](source/shims/pencil_pair.m), [HID bridge](source/shims/pencil_hid_bridge.c), [keyboard power](source/shims/kbd_power.c), [trackpads](source/shims/trackpad_bridge.c), [buttons](source/shims/ipad_buttond.c), and [multi-touch Keyboard](source/keyboard) pair with a non-destructive [staging script](source/scripts/stage-rootfs.sh), [account builder](source/tools/stage_account.py), and [ramdisk installer](source/shims/ipad_ramdiskd.c).

## Credits

macOS on iPad is inspired by [UniXNU](https://github.com/UniXNU/UniXNU) and [refract](https://github.com/CelestialSayuki/refract), builds upon [a12z-linux](https://github.com/Pauli1Go/a12z-linux) and [usbliter8-t8027](https://github.com/burnegg/usbliter8-t8027), and accelerated by recent advances in agentic coding.
