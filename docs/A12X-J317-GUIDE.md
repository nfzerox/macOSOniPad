# 2018 iPad Pro (A12X / `J317`–`J321x`) macOS 27.3.1 Bring-up Guide

Empirically verified end-to-end on **2018 iPad Pro 11" Wi-Fi (`j317` / `iPad8,1`, A12X `T8027`, 4 GB RAM, 256 GB NVMe, `BDID 0x0C`)** running **macOS 27.3.1 (`26C91`)** in split-volume dual-boot alongside stock iPadOS 26.7.5 (`23H250`), staged from an Intel x86_64 macOS host using a Waveshare RP2350-USB-A (`usbliter8`).

---

## Hardware Status Matrix (`j317` / `iPad8,1`)

| Subsystem | Status | Notes |
|---|---|---|
| Split-volume dual-boot (`Macintosh HD`, `Data`, `Preboot`, `VM`) | Working | Stock iPadOS (`disk1s1`–`disk1s7`) untouched |
| 7-core A12X GPU (`AGXAcceleratorG11G_A0` / `AGXMetalA12`) | Working | Full Metal 2 acceleration, 2388×1668 @ 120 Hz |
| Backlight & Display (`AppleARMBacklight` / `IOMFB`) | Working | Requires `com.apple.clocksyncd` disabled in `disabled.plist` |
| Touchscreen (`AppleMultitouchDevice` / `Multitouch.img4`) | Working | **Requires `EPRO=1`** (do **not** send `CUSTOM_DEMOTE`) |
| Auto-rotation (`AppleSPU` / AOP accelerometer & gyro) | Working | Requires A12X `aop_fw` (`aopfw-ipad8aop.RELEASE.im4p`) |
| Wi-Fi (`BCM4377` / `pci14e4,4488` / `monstroa`) | Working | Requires `23H250` `C-4377__s-B1/B2/B3` + `monstroa-PlatformConfig.plist` |
| Bluetooth (`BCM4377B2` / `MonstroA`, FW `21.1.238.6955`) | Working | Requires `23H250` `BCM4377B2_*` firmware + `libbt_btsync` chipset ID mapping (`1 -> 0x13` `BCM_4377`) |
| Apple Pencil (2nd Gen) | Paired / Synced | Magnetic OOB pairing, auth, battery telemetry, and `BD_VSC_OP_BT_SYNC` (`AppleMultitouchTimestampSync`) active |
| Rear & Front Cameras (`H10ISP` / `CMCapture`) | Working | Requires A12X `isp_fw` + `23H250` `CMCapture/J317` & `isp/afpp/j317/ispane.afpp` |
| Built-in Microphone (`Hawking` / `Digital Mic`) | Working | Registered via `AppleEmbeddedAudioDevice` |
| Battery Telemetry (`AppleSmartBattery` + PMU Temp) | Working | Percentage, voltage, live wattage, and SoC PMU temperature via `IOHIDEventSystem` (`0xFF00:5`) |
| Display Sleep / Wake & Smart Folio Cover (`ipad_buttond`) | Working | Auto-switches to display-only sleep on A12X (avoids `SMC:ace` hang), queries IOKit `AppleARMBacklight`/`AppleCLCD` power state directly, and supports Smart Folio magnetic cover close/open |
| NVMe `fsboot` (`iBSS-stick` + `Preboot`) | Working | Verified 5s boot from Mac via `iBSS-stick` + `bootx` (use IM4P type `trst` for `StaticTrustCache.img4`). Standalone Waveshare RP2350-USB-A requires removing board resistor `R13` (or using a board without `R13` such as Pico 2) |
| NVMe Encrypted Swap (`/System/Volumes/VM/swapfile`) | Enabled | Patched via `patch_vm_enable_swap` |
| Internal Quad Speakers (`MAX98728`) | Not working | `24C101` (A12Z) kernelcache only ships `AppleCS35L91Amp`, not `MAX98728`; use Bluetooth/USB-C audio (or TrustCache-signed `arm64e` `BlackHole 2ch` HAL for headless web video playback) |
| USB-C Charging in macOS (`HPM,11` / `SMC:ace`) | Limited / Upstream | Upstream `usbliter8-t8027` `ROM Restart` ACE double-init (`ACE_ALLCALL_GET_IRQ_STATE`, see `nfzerox/macOSOniPad#29`); unplugged cold reboot into stock iPadOS resets ACE |

---

## Key A12X (`J317`–`J321x`) Differences & Fixes

### 1. Coprocessor Firmware (`source/patcher/boards.py`)
All 8 A12X boards (`j317`, `j317x`, `j318`, `j318x`, `j320`, `j320x`, `j321`, `j321x`) share the same four `23H250` coprocessor firmware paths (verified bit-for-bit against `BuildManifest.plist` and personalized `apticket.im4m` SHA-384 digests):
- `AOP`: `Firmware/AOP/aopfw-ipad8aop.RELEASE.im4p`
- `ISP`: `Firmware/isp_bni/adc-petra-j3x.im4p`
- `AVE`: `Firmware/ave/AppleAVE2FW_H11G.im4p`
- `ANE`: `Firmware/ane/h11_ane_fw_pontus.im4p`

### 2. RestoreRamDisk USB Enumeration (`source/scripts/build-ramdisk.sh`)
On 2018 A12X (`HPM,11`), `SMC:ace` fails USB-C PD negotiation after `usbliter8` re-entry, causing `RestoreRamDisk` (`05ac:12ac`) to miss USB enumeration unless USB 2.0 High-Speed device mode is forced:
```text
force-usb-device=1 force-usb2-device=1 force-usb-highspeed=1 hpmI2CRetries=1
```
With these boot-args, `05ac:12ac` connects reliably in 8–14 seconds at ~39 MiB/s.

### 3. `WindowServer` Black Screen Deadlock (`source/scripts/stage-rootfs.sh`)
Sampling `WindowServer` on `j317` showed a synchronous XPC deadlock inside `-[TSXDaemonServiceClient getSyncEntityManagerProxy]` waiting indefinitely on `com.apple.timesync.expositor` (`clocksyncd`). Adding `<key>com.apple.clocksyncd</key><true/>` to `/private/var/db/com.apple.xpc.launchd/disabled.plist` resolves the black screen immediately.

### 4. Touchscreen Requires `EPRO=1` (Do Not Demote)
Hardware `AppleHIDTransportBootloaderHBPP` validates `/usr/standalone/firmware/FUD/Multitouch.img4` against `EPRO=true`. Booting with `CUSTOM_DEMOTE` (`EPRO=0`) silently prevents `AppleMultitouchDevice` from starting. Use the standard non-demoting iBSS upload sequence (`request 8`, `request 4`).

### 5. `BCM4377` Wi-Fi, `BCM4377B2` Bluetooth, and `J317`–`J321` Camera Firmware
Because the A12Z `24C101` IPSW only contains `BCM4378` (`mulana`/`mushua`) Wi-Fi/Bluetooth firmware and `J417`–`J421` camera configs, staging an A12X rootfs requires the legacy `23H250` (`iPad8,1`–`iPad8,8`) firmware files:
- Set `LEGACY_IPAD_MNT=/path/to/mounted_23H250_rootfs` when running `scripts/stage-rootfs.sh`, **or**
- Copy them directly on-device from the read-only mounted stock iPadOS System volume (`/Volumes/System`) after first boot:
  - Wi-Fi: `C-4377__s-B1`, `C-4377__s-B2` (mirrored to `C-4377__s-B3` for `revision-id=3`), and `PlatformConfig/iOS/{monstroa,monstrob,pinocchioa,pinocchiob}-PlatformConfig.plist` into both `/System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext/` and `/usr/share/firmware/wifi/`.
  - Bluetooth: `/Volumes/System/usr/share/firmware/bluetooth/BCM4377B2_*` -> `/usr/share/firmware/bluetooth/`.
  - Camera: `/Volumes/System/System/Library/PrivateFrameworks/CMCapture.framework/J317` (+ `J317AP` symlink + `CMIOCaptureSession.plist`) and `/Volumes/System/System/Library/Isp/afpp/j317/ispane.afpp`.

### 6. Sleep/Wake & Smart Folio Cover Stability (`source/shims/ipad_buttond.c`)
Full `pmset sleepnow` deep sleep conflicts with the 200 ms `SMC:ace` IRQ storm on 2018 A12X, causing slow or black-screen wakes. `ipad_buttond` auto-detects `J317`/`J318`/`J320`/`J321` (overridable via `IPAD_BUTTOND_DISPLAY_SLEEP_ONLY=0|1`) and switches to display-only sleep (`SLSDisplayManagerRequestDisplaysIdle`), querying `AppleARMBacklight`/`AppleCLCD` `IOPowerManagement.CurrentPowerState` via IOKit so both the top power button and Smart Folio magnetic cover (`0xFF09:0x02`) reliably sleep and wake the display from a root LaunchDaemon. Also set:
```bash
sudo pmset -a sleep 0 standby 0 autopoweroff 0 displaysleep 15
```

### 7. Recommended 4 GB RAM Tuning (macOS 27 on 4 GB A12X)
On 4 GB models (`j317`, `j318`, `j320`, `j321`), disabling Spotlight indexing and reducing Liquid Glass transparency/motion substantially improves UI responsiveness:
```bash
sudo mdutil -a -i off
defaults write com.apple.universalaccess reduceTransparency -bool true
defaults write com.apple.universalaccess reduceMotion -bool true
```
Keep `com.apple.biometrickitd` **enabled** (disabling it causes `coreauthd` + `launchd` CPU spin).
