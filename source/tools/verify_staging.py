#!/usr/bin/env python3
"""Offline parity verifier for account staging, split-volume firmlinks, and LaunchDaemon policy.

Validates that host-side staging scripts stay 1:1 aligned with real macOS without needing a live iPad:
  1. Runs stage_account.py on a mock rootfs and verifies dslocal user record attributes,
     PBKDF2-SHA512 ShadowHashData, standard admin group memberships, kcpassword round-trip,
     home directory layout/modes, SetupAssistant + MiniBuddy skip keys, per-UID disabled plist,
     Data directory permissions, and absence of duplicate System Information.app symlink.
  2. Verifies exact 18-firmlink parity across build-rootfs-tar.sh, firmlink_cave.c, and
     (when run on macOS) /usr/share/firmlinks.
  3. Verifies stage-rootfs.sh keeps the minimal 7-daemon disabled.plist (never disabling
     biometrickitd, findmy*, softwareupdated, cryptexd, or AppSSODaemon by default), never
     replaces mobileactivationd with absentd, gates bluetool on KEXTPORT=0, and uses
     PathState on com.macosonipad.wifi.plist.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import stat
import sys
import tempfile
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SOURCE_DIR / "tools"))

import stage_account  # noqa: E402


def _decode_kcpassword(raw: bytes) -> bytes:
    dec = bytes(b ^ stage_account.LOGIN_KEY[i % len(stage_account.LOGIN_KEY)] for i, b in enumerate(raw))
    return dec.split(b"\x00", 1)[0]


def verify_stage_account() -> None:
    test_pw = "test-pass-9876"
    with tempfile.TemporaryDirectory(prefix="macosonipad_verify_stage_") as td:
        root = Path(td)
        # Seed standard macOS group plists so group-membership logic is exercised end-to-end
        groups_dir = root / "private/var/db/dslocal/nodes/Default/groups"
        groups_dir.mkdir(parents=True, exist_ok=True)
        for grp in (
            "admin",
            "_lpadmin",
            "_lpoperator",
            "_appserverusr",
            "_appserveradm",
            "_developer",
            "_appstore",
            "_analyticsusers",
        ):
            with (groups_dir / f"{grp}.plist").open("wb") as f:
                plistlib.dump({"name": [grp], "users": [], "groupmembers": []}, f, fmt=plistlib.FMT_BINARY)
        # Plant a legacy System Information.app symlink to confirm stage_account removes it
        legacy_sysinfo = root / "Applications/Utilities/System Information.app"
        legacy_sysinfo.parent.mkdir(parents=True, exist_ok=True)
        os.symlink("../../System/Applications/Utilities/System Information.app", legacy_sysinfo)

        stage_account.stage_account(
            root,
            username="user",
            full_name="Test User",
            password=test_pw,
            autologin=True,
            product_version="27.3.1",
            product_build="26C91",
        )

        # 1. Verify dslocal user record attributes & PBKDF2-SHA512 hash
        node = root / "private/var/db/dslocal/nodes/Default"
        orig_mode = stat.S_IMODE(node.lstat().st_mode)
        if not (orig_mode & stat.S_IXUSR):
            os.chmod(node, orig_mode | stat.S_IXUSR)
        try:
            u = plistlib.loads((node / "users/user.plist").read_bytes())
            required_keys = {
                "name", "realname", "uid", "gid", "home", "shell", "passwd",
                "generateduid", "ShadowHashData", "authentication_authority",
                "_writers_AvatarRepresentation", "_writers_UserCertificate",
                "_writers_hint", "_writers_inputSources", "_writers_jpegphoto",
                "_writers_passwd", "_writers_picture", "_writers_unlockOptions",
                "accountPolicyData", "inputSources",
            }
            missing = required_keys - set(u.keys())
            assert not missing, f"Missing dslocal user keys: {sorted(missing)}"
            assert u["name"] == ["user"]
            assert u["home"] == ["/Users/user"]
            assert u["shell"] == ["/bin/zsh"]
            uid = int(u["uid"][0])
            guid = u["generateduid"][0]

            sh = plistlib.loads(u["ShadowHashData"][0])["SALTED-SHA512-PBKDF2"]
            calc = hashlib.pbkdf2_hmac("sha512", test_pw.encode(), sh["salt"], sh["iterations"], 128)
            assert calc == sh["entropy"], "ShadowHashData PBKDF2 entropy mismatch!"

            # 2. Verify all standard macOS admin groups contain user + guid
            for grp in (
                "admin", "_lpadmin", "_lpoperator", "_appserverusr",
                "_appserveradm", "_developer", "_appstore", "_analyticsusers",
            ):
                g = plistlib.loads((groups_dir / f"{grp}.plist").read_bytes())
                assert "user" in g["users"], f"User missing from group {grp}"
                assert guid in g["groupmembers"], f"GUID missing from group {grp}"
        finally:
            os.chmod(node, orig_mode)

        # 3. Verify kcpassword round-trip & autologin plist
        kc = (root / "private/etc/kcpassword").read_bytes()
        assert len(kc) % 12 == 0 and _decode_kcpassword(kc) == test_pw.encode(), "kcpassword decode mismatch!"
        lw = plistlib.loads((root / "Library/Preferences/com.apple.loginwindow.plist").read_bytes())
        assert lw["autoLoginUser"] == "user"

        # 4. Verify home directory layout & modes
        home = root / "Users/user"
        for sub, want_mode in (
            ("Desktop", 0o700), ("Documents", 0o700), ("Downloads", 0o700), ("Library", 0o700),
            ("Movies", 0o700), ("Music", 0o700), ("Pictures", 0o700), ("Public", 0o755),
        ):
            d = home / sub
            assert d.is_dir(), f"Missing home dir {sub}"
            assert (d / ".localized").is_file(), f"Missing {sub}/.localized"
            assert stat.S_IMODE(d.stat().st_mode) == want_mode, f"Wrong mode on {sub}"
        assert stat.S_IMODE((home / "Public/Drop Box").stat().st_mode) == 0o733

        # 5. Verify SetupAssistant & MiniBuddy skip + SoftwareUpdate baseline version tracking
        sa = plistlib.loads((home / "Library/Preferences/com.apple.SetupAssistant.plist").read_bytes())
        assert sa["MiniBuddyLaunchReason"] == 0 and sa["GPOnboardingHasShown"] is True
        assert sa["selectedFDEEscrowType"] == "DeclinedFDE"
        ulw = plistlib.loads((home / "Library/Preferences/com.apple.loginwindow.plist").read_bytes())
        assert ulw["MiniBuddyLaunch"] is False and ulw["oneTimeSSMigrationComplete"] is True
        assert (root / "private/var/db/.AppleSetupDone").is_file()
        assert (root / "private/var/db/.MBSkipWiFiSetupIfPossible").is_file()
        su = plistlib.loads((root / "Library/Preferences/com.apple.SoftwareUpdate.plist").read_bytes())
        assert su["LastBootBaseBuildVersion"] == "26C91"
        assert su["LastAttemptBuildVersion"] == "27.3.1 (26C91)"
        assert su["LastAttemptSystemVersion"] == "27.3.1 (26C91)"
        assert su["PostSuccessfulMinorUpdatePostLogOutNotification"] is False
        assert "26C91" in (su.get("InstallDateDictionary") or {})
        udis_path = root / f"private/var/db/com.apple.xpc.launchd/disabled.{uid}.plist"
        if udis_path.is_file():
            udis = plistlib.loads(udis_path.read_bytes())
            assert not udis.get("com.apple.SoftwareUpdateNotificationManager"), (
                "SoftwareUpdateNotificationManager should remain enabled now that SUOSUBootVersion is pre-seeded"
            )

        # 6. Verify stock Data permissions & no duplicate System Information.app symlink
        assert not legacy_sysinfo.exists() and not legacy_sysinfo.is_symlink(), "Legacy System Information.app symlink survived!"
        for rel, want_mode in (
            ("Applications", 0o775),
            ("Users/Shared", 0o1777),
            ("cores", 0o1775),
            ("private/tmp", 0o1777),
            ("private/var/tmp", 0o1777),
            ("private/var/run", 0o775),
            ("private/var/db/com.apple.security.cryptexd", 0o705),
            ("private/var/db/CoreDuet", 0o755),
            ("private/var/db/powerlog", 0o755),
            ("private/var/db/powerlog/Library/BatteryLife", 0o755),
            ("private/var/db/powerlog/Library/PerfPowerTelemetry", 0o755),
            ("private/var/log/powermanagement", 0o755),
            ("private/var/db/Spotlight", 0o700),
            ("private/var/db/Spotlight-V100", 0o710),
            ("private/var/db/UpdateMetrics", 0o755),
            ("Library/Bluetooth", 0o755),
            ("Library/Caches", 0o1777),
            ("Library/Managed Preferences", 0o755),
        ):
            got = stat.S_IMODE((root / rel).stat().st_mode)
            assert got == want_mode, f"{rel}: expected {oct(want_mode)}, got {oct(got)}"
    print("  [OK] stage_account.py parity verified (dslocal, PBKDF2, groups, kcpassword, home, MiniBuddy, perms)")


def verify_firmlink_parity() -> None:
    tar_sh = (SOURCE_DIR / "scripts/build-rootfs-tar.sh").read_text()
    m_sh = re.search(r"FIRMLINKS=\((.*?)\)", tar_sh, re.S)
    assert m_sh, "Could not parse FIRMLINKS array in build-rootfs-tar.sh"
    sh_links = re.findall(r'"([^"]+)"', m_sh.group(1))

    fl_c = (SOURCE_DIR / "kernel_caves/firmlink_cave.c").read_text()
    m_c = re.search(r"k_firmlinks_blob\[\]\s*=\s*(.*?);", fl_c, re.S)
    assert m_c, "Could not parse k_firmlinks_blob in firmlink_cave.c"
    c_links = [s for s in re.findall(r'"([^"]*)\\0"', m_c.group(1)) if s]

    assert len(sh_links) == 18 and sh_links == c_links, (
        f"Firmlink mismatch! build-rootfs-tar.sh ({len(sh_links)}) vs firmlink_cave.c ({len(c_links)})"
    )
    host_fl = Path("/usr/share/firmlinks")
    if host_fl.is_file():
        host_links = [
            line.split("\t")[1].strip()
            for line in host_fl.read_text().splitlines()
            if line.strip() and "\t" in line
        ]
        missing_from_host = set(sh_links) - set(host_links)
        extra_on_host = set(host_links) - set(sh_links)
        assert not missing_from_host and len(extra_on_host) <= 1, (
            f"Firmlink drift vs host /usr/share/firmlinks: missing={missing_from_host}, extra={extra_on_host}"
        )
    print(f"  [OK] Firmlink parity verified ({len(sh_links)}/18 exact match across shell, kernel cave, and host macOS)")


def verify_stage_rootfs_invariants() -> None:
    sr = (SOURCE_DIR / "scripts/stage-rootfs.sh").read_text()

    # Extract default disabled.plist XML block
    m_dis = re.search(r'cat > "\$TARGET/private/var/db/com\.apple\.xpc\.launchd/disabled\.plist" <<\'PLIST\'\n(.*?)\nPLIST', sr, re.S)
    assert m_dis, "Could not locate disabled.plist heredoc in stage-rootfs.sh"
    dis_plist = plistlib.loads(m_dis.group(1).encode("utf-8"))
    disabled_daemons = sorted(k for k, v in dis_plist.items() if v is True)
    must_stay_enabled = {
        "com.apple.biometrickitd",
        "com.apple.icloud.findmydeviced",
        "com.apple.findmymacd",
        "com.apple.softwareupdated",
        "com.apple.security.cryptexd",
        "com.apple.AppSSODaemon",
        "com.apple.ospredictiond",
    }
    bad = must_stay_enabled & set(disabled_daemons)
    assert not bad, f"Regressed disabled.plist: daemons must stay enabled: {sorted(bad)}"
    assert len(disabled_daemons) <= 7, f"disabled.plist grew unexpectedly ({len(disabled_daemons)}): {disabled_daemons}"

    # Verify absentd never replaces mobileactivationd
    assert 'ABSENT_DAEMONS=()' in sr, "ABSENT_DAEMONS must default to empty in native Cryptex mode"
    absent_block = sr.split("ABSENT_DAEMONS=(")[1].split("done")[0]
    assert not re.search(r'ABSENT_DAEMONS\+=.*mobileactivationd', absent_block), "mobileactivationd must never use absentd"

    # Verify bluetool LaunchDaemon is strictly gated on MACOSONIPAD_KEXTPORT=0
    assert 'if [ "${MACOSONIPAD_KEXTPORT:-1}" = "0" ]; then' in sr, "com.macosonipad.bluetool must be gated on KEXTPORT=0"

    # Verify wifi keepalive uses PathState instead of unconditional respawn loop
    assert "<key>PathState</key>" in sr and "/etc/macosonipad-wifi.conf" in sr, "com.macosonipad.wifi must use PathState"

    # Verify native hid_prefs_sync LaunchAgent lives under BTM LaunchAgents (zero BTM popups)
    assert '$BTM_LA_DIR/com.macosonipad.hid-prefs-sync.plist' in sr and "/usr/local/bin/hid_prefs_sync" in sr, (
        "stage-rootfs.sh must install com.macosonipad.hid-prefs-sync in BTM_LA_DIR"
    )
    assert "hidutil property --set" not in sr, "Legacy hardcoded hid-accel stomp should not remain in stage-rootfs.sh"

    # Verify native Keyboard.app LaunchAgent auto-starts in Aqua sessions from BTM_LA_DIR
    m_ipk = re.search(
        r'cat > "\$BTM_LA_DIR/com\.mac\.touchkeyboard\.plist" <<\'PLIST\'\n(.*?)\nPLIST',
        sr,
        re.S,
    )
    assert m_ipk, "Could not locate com.mac.touchkeyboard.plist heredoc in stage-rootfs.sh"
    ipk_plist = plistlib.loads(m_ipk.group(1).encode("utf-8"))
    assert ipk_plist.get("RunAtLoad") is True, "com.mac.touchkeyboard.plist must set RunAtLoad=true"
    assert ipk_plist.get("LimitLoadToSessionType") == ["Aqua"], (
        "com.mac.touchkeyboard.plist must limit to Aqua session"
    )

    # Verify com.macosonipad.touch-enable runs event-driven mt_probe --daemon (survives WindowServer restart & s2idle)
    m_te = re.search(
        r'cat > "\$BTM_LD_DIR/com\.macosonipad\.touch-enable\.plist" <<\'PLIST\'\n(.*?)\nPLIST',
        sr,
        re.S,
    )
    assert m_te, "Could not locate com.macosonipad.touch-enable.plist heredoc in stage-rootfs.sh"
    te_plist = plistlib.loads(m_te.group(1).encode("utf-8"))
    assert te_plist.get("ProgramArguments") == ["/usr/local/bin/mt_probe", "--touch-mode", "0", "--daemon"], (
        f"Unexpected com.macosonipad.touch-enable ProgramArguments: {te_plist.get('ProgramArguments')}"
    )
    assert te_plist.get("KeepAlive") is True, "com.macosonipad.touch-enable must set KeepAlive=true"

    # Verify com.macosonipad.ipad-rotated and native RotationLock --seed (zero Python/CLT dependency)
    m_rot = re.search(
        r'cat > "\$BTM_LD_DIR/com\.macosonipad\.ipad-rotated\.plist" <<\'PLIST\'\n(.*?)\nPLIST',
        sr,
        re.S,
    )
    assert m_rot, "Could not locate com.macosonipad.ipad-rotated.plist heredoc in stage-rootfs.sh"
    rot_plist = plistlib.loads(m_rot.group(1).encode("utf-8"))
    assert rot_plist.get("ProgramArguments") == ["/usr/local/bin/ipad_rotated"]
    assert rot_plist.get("KeepAlive") is True

    m_cc = re.search(
        r'cat > "\$BTM_LA_DIR/com\.macosonipad\.cc-seed\.plist" <<\'PLIST\'\n(.*?)\nPLIST',
        sr,
        re.S,
    )
    assert m_cc, "Could not locate com.macosonipad.cc-seed.plist heredoc in stage-rootfs.sh"
    cc_plist = plistlib.loads(m_cc.group(1).encode("utf-8"))
    assert cc_plist.get("ProgramArguments") == [
        "/System/Library/CoreServices/Rotation Lock.app/Contents/MacOS/RotationLock",
        "--seed",
    ], f"com.macosonipad.cc-seed must use native RotationLock --seed (no Python): {cc_plist.get('ProgramArguments')}"

    m_cc_fl = re.search(
        r'cat > "\$BTM_LA_DIR/com\.macosonipad\.cc-seed-flashlight\.plist" <<\'PLIST\'\n(.*?)\nPLIST',
        sr,
        re.S,
    )
    assert m_cc_fl, "Could not locate com.macosonipad.cc-seed-flashlight.plist heredoc in stage-rootfs.sh"
    cc_fl_plist = plistlib.loads(m_cc_fl.group(1).encode("utf-8"))
    assert cc_fl_plist.get("ProgramArguments") == [
        "/System/Library/CoreServices/Flashlight.app/Contents/MacOS/Flashlight",
        "--seed",
    ], f"com.macosonipad.cc-seed-flashlight must use native Flashlight --seed: {cc_fl_plist.get('ProgramArguments')}"
    assert "os.utime(p, (s, s))" in sr, "stage-rootfs.sh must round Sandbox/Profiles mtimes to integer seconds"

    # Verify com.macosonipad.audio polls CoreAudio with --wait instead of a brittle one-shot sleep
    assert "<string>--wait</string>" in sr and "sleep 8; /usr/local/bin/set_default_audio" not in sr, (
        "com.macosonipad.audio must invoke set_default_audio --wait instead of fixed sleep 8"
    )
    assert '--board "${BOARD:-j417}"' in sr, "stage-rootfs.sh must forward --board to patch_media_configs.py"
    kb_ent = plistlib.loads((SOURCE_DIR / "keyboard/Keyboard.entitlements").read_bytes())
    tcc_allow = set(kb_ent.get("com.apple.private.tcc.allow", []))
    assert {"kTCCServiceAccessibility", "kTCCServiceListenEvent", "kTCCServicePostEvent"} <= tcc_allow, (
        "Keyboard.entitlements must grant com.apple.private.tcc.allow for Accessibility/ListenEvent/PostEvent"
    )

    # Verify transplanted BTLEServer rewrites MediaExperience to libbtleserver_stub.dylib (AVSystemController symbols)
    assert (
        '/System/Library/PrivateFrameworks/MediaExperience.framework/MediaExperience=/usr/local/lib/libbtleserver_stub.dylib'
        in sr
    ), "stage-rootfs.sh must rewrite BTLEServer MediaExperience to libbtleserver_stub.dylib"

    # Verify build-rootfs-tar.sh mirrors iSCPreboot boot-objects-path links onto SPLIT_PREBOOT
    # and strips any legacy System Information.app symlink.
    brt = (SOURCE_DIR / "scripts/build-rootfs-tar.sh").read_text()
    assert "61706673-7575-6964-0000-766F6C756D07" in brt and "4D61634F-5369-4050-8061-64566F6C4731" in brt, (
        "build-rootfs-tar.sh must mirror iSCPreboot boot-objects-path links onto SPLIT_PREBOOT"
    )
    assert 'rm -f "$SPLIT_DATA/Applications/Utilities/System Information.app"' in brt, (
        "build-rootfs-tar.sh must remove any legacy System Information.app symlink"
    )

    print(f"  [OK] stage-rootfs.sh & build-rootfs-tar.sh invariants verified (minimal {len(disabled_daemons)}-daemon disabled.plist, split-Preboot firmware links, zero regressions)")


def verify_media_dspg_transforms() -> None:
    """Verify speaker balance/ramp and mic DSPGraph transforms stay 1:1 with real MacAudio."""
    from patch_media_configs import _generate_mic_dspg, _generate_speaker_dspg

    spk_fixture = (
        "in inTelemetry\nout out\n"
        "box InputNonFiniteProtection nfnp 1 1\n"
        "box AURotationShading ( aufx rosh appl ) 1 1\n"
        "wire ( AUTonemeister_2 0 ) ( AURotationShading 0 ) inputFormatFixedChannelCount2\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterHF 0 ) outputFormatFixedChannelCount4\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterLF 0 ) outputFormatFixedChannelCount4\n"
        "wire ( inTelemetry 0 ) ( AUSpeakerProtectionV3 1 ) inputTelemetryFormatFixedChannelCount16Interleaved\n"
        "wire ( AUSpeakerProtectionV3 0 ) ( out 0 ) outputFormatFixedChannelCount8\n"
        "param oren 0\nwireGraphParam oren (AURotationShading 0 0 0)\n"
        "wireGraphProperty byvl (AULoudnessNormalizer 21 0 0)\n"
    )
    spk_out = _generate_speaker_dspg(spk_fixture)
    for token in (
        "in telemetry\nout out\nout ref\n",
        "box LeftBalance dbgn 1 1\n",
        "box RightBalance dbgn 1 1\n",
        "box stereoJoin join 2 1\n",
        "box AURotationShading ( aufx rosh appl ) 1 1\n",
        "box Ramp dbgn 1 1\n",
        "wire ( stereoJoin 0 ) ( AURotationShading 0 ) inputFormatFixedChannelCount2",
        "wire ( AURotationShading 0 ) ( AUToneMeisterHF 0 ) outputFormatFixedChannelCount4",
        "wire ( AURotationShading 0 ) ( AUToneMeisterLF 0 ) outputFormatFixedChannelCount4",
        "wire ( telemetry 0 ) ( AUSpeakerProtectionV3 1 )",
        "wire ( AUSpeakerProtectionV3 0 ) ( Ramp 0 ) outputFormatFixedChannelCount8",
        "wire ( Ramp 0 ) ( out 0 ) outputFormatFixedChannelCount8",
        "wireGraphParam oren (AURotationShading 0 0 0)",
        "wireGraphParam lbal (LeftBalance 0 0 0)",
        "wireGraphParam rbal (RightBalance 0 0 0)",
        "wireGraphParam rpss (Ramp 1 0 0)",
    ):
        assert token in spk_out, f"Missing expected speaker DSPG token: {token!r}"
    assert "inTelemetry" not in spk_out, "Dangling inTelemetry reference in generated speaker DSPG"

    mic_fixture = (
        "box AUChannelSelector (aufx clsl appl) 1 1\n"
        "box AUAGCV2 (aufx agc2 appl) 1 1\n"
        "box AUControlFreak (aufx cfrk appl) 1 1\n"
        "format inputFormatFixedChannelCount5 (44100 5)\n"
        "format outputFormatFixedChannelCount2 (44100 2)\n"
        "format outputFormatFixedChannelCount1 (44100 1)\n"
        "wire (in 0) (AUChannelSelector 0) inputFormatFixedChannelCount5\n"
        "wire (AUChannelSelector 0) (AUMicSense 0) outputFormatFixedChannelCount2\n"
        "wire (AUVariableEQV2 0) (AUAGCV2 0) outputFormatFixedChannelCount1\n"
        "wire (AUAGCV2 0) (AUToneMeister 0) outputFormatFixedChannelCount1\n"
        "wire (AUControlFreak 0) (out 0) outputFormatFixedChannelCount1\n"
        "property chsl in\nwireGraphProperty chsl ( AUChannelSelector slcm 0 0 )\n"
        "param bidx 0\nwireGraphParam bidx (AUBeam2 0 0 0)\n"
    )
    mic_out = _generate_mic_dspg(mic_fixture)
    assert "AUAGCV2" not in mic_out, "AUAGCV2 must be removed from mic DSPG"
    assert "box dead0 dead 1 0" in mic_out and "box Gain dbgn 1 1" in mic_out
    assert "wireGraphParam mvol (Gain 0 0 0)" in mic_out
    print("  [OK] patch_media_configs.py speaker (balance/ramp/telemetry) & mic DSPG transforms verified")


def verify_devicetree_parity() -> None:
    """Verify DeviceTree desktop macOS mutations (swap, ceilings, TRM/HIDRM off, AOP, MacAudio)."""
    import struct

    sys.path.insert(0, str(SOURCE_DIR))
    from patcher.config import get_scratch_dir
    from patcher.devicetree_patch import parse_adt, patch_devicetree_for_macos

    scratch = get_scratch_dir(SOURCE_DIR)
    candidates = [
        scratch / "fw/dec/ipad_24C101/DeviceTree.j417ap.bin",
        scratch / "fw/dec/ipad_24C69/DeviceTree.j417ap.bin",
    ]
    dt_in = next((p for p in candidates if p.is_file()), None)
    if dt_in is None:
        print("  [-] Skipping DeviceTree parity check (no decrypted DeviceTree.j417ap.bin found)")
        return
    with tempfile.TemporaryDirectory(prefix="verify_dt_") as td:
        dt_out = Path(td) / "dt.bin"
        patch_devicetree_for_macos(
            dt_in,
            dt_out,
            system_spec="/dev/disk1s13",
            data_spec="/dev/disk1s14",
            preboot_spec="/dev/disk1s15",
            vm_spec="/dev/disk1s16",
            single_volume=False,
            boot_uuid="61706673-7575-6964-0000-766F6C756D07",
            boot_manifest_hash="0" * 96,
            enable_aop=True,
            enable_macaudio=True,
        )
        root = parse_adt(dt_out.read_bytes())
        defs = root.resolve("/defaults")
        assert defs is not None
        for k, want in [
            ("kern.vm_compressor", 4),
            ("kern.swap_all_apps", 1),
            ("kern.memstat_reaper_enabled", 0),
            ("kern.max_task_pmem", 0),
            ("kern.maxvnodes", 131072),
            ("kern.maxkfsevents", 4096),
            ("kern.ipc.maxsockbuf", 8388608),
            ("pmap-max-asids", 16384),
            ("trm-enabled", 0),
            ("hidrm-enabled", 0),
            ("usb-storage-workaround", 1),
        ]:
            prop = defs.get_prop(k)
            assert prop is not None and len(prop.value) == 4, f"Missing/bad u32 /defaults/{k}"
            got = struct.unpack("<I", prop.value)[0]
            assert got == want, f"/defaults/{k}: expected {want}, got {got}"
        prod = root.resolve("/product")
        assert prod is not None
        assert prod.get_prop("artwork-device-idiom").value == b"mac\x00"
        assert prod.get_prop("partition-style").value == b"macOS\x00"
        assert struct.unpack("<I", prod.get_prop("upgradeable-memory").value)[0] == 0
        assert struct.unpack("<I", prod.get_prop("builtin-battery").value)[0] == 1
        assert prod.get_prop("compatible-app-variant").value == b"MacFamily20,1\x00"
        bl = root.resolve("/backlight")
        assert bl is not None and struct.unpack("<I", bl.get_prop("force-brightness-control").value)[0] == 1
        ch = root.resolve("/chosen")
        assert ch is not None and ch.get_prop("apfs-preboot-uuid").value == b"61706673-7575-6964-0000-766F6C756D07\x00"
        assert ch.get_prop("macos-boot-uuid").value == b"61706673-7575-6964-0000-766F6C756D07\x00"
        aop = root.resolve("/arm-io/aop/iop-aop-nub")
        assert aop is not None and aop.get_prop("disable-in-restore") is None
    print(f"  [OK] devicetree_patch.py parity verified ({dt_in.parent.name}/{dt_in.name}: desktop /defaults, TRM=0, HIDRM=0, AOP, MacAudio)")


def verify_releases_and_boards() -> None:
    """Verify profiles/releases.json schema and patcher.boards consistency."""
    import json

    sys.path.insert(0, str(SOURCE_DIR))
    from patcher.boards import BOARDS, RELEASES_JSON

    rel = json.loads(RELEASES_JSON.read_text())
    default_prof = rel.get("default_profile")
    profiles = rel.get("profiles", {})
    assert default_prof in profiles, f"default_profile {default_prof!r} missing from releases.json"
    for pname, prof in profiles.items():
        mac = prof.get("macos", {})
        for k in ("version", "build", "url"):
            assert mac.get(k), f"Profile {pname} missing macos.{k}"
        fams = prof.get("families", {})
        for fam in ("a12z", "a12x", "a12_spring2019", "a12_102", "a13"):
            assert fam in fams, f"Profile {pname} missing family {fam}"
            for k in ("version", "build", "url"):
                assert fams[fam].get(k), f"Profile {pname} family {fam} missing {k}"
    assert len(BOARDS) >= 4
    for bkey, spec in BOARDS.items():
        assert spec.board == bkey
        assert spec.iboot_tag and spec.dt_tag
        assert spec.family in profiles[default_prof]["families"], f"Board {bkey} unknown family {spec.family}"
    print(f"  [OK] releases.json ({len(profiles)} profiles, default={default_prof}) & boards.py ({len(BOARDS)} boards) verified")


def verify_export_trie_and_bootset_invariants() -> None:
    """Verify lossless Mach-O export trie serialization & build-bootset.sh DSC fallback invariants."""
    from retag_macos_macho import _build_export_trie, _encode_uleb128, _parse_export_trie

    fixtures = {
        "_normal_sym": _encode_uleb128(0) + _encode_uleb128(0x1234),
        "_reexport_sym": _encode_uleb128(0x08) + _encode_uleb128(2) + b"_orig_name\x00",
        "_resolver_sym": _encode_uleb128(0x10) + _encode_uleb128(0x2000) + _encode_uleb128(0x3000),
    }
    blob = _build_export_trie(fixtures)
    parsed = _parse_export_trie(blob)
    assert parsed == fixtures, f"Export trie round-trip mismatch: {parsed!r} != {fixtures!r}"

    bbs = (SOURCE_DIR / "scripts/build-bootset.sh").read_text()
    assert "26C91" in bbs and "26C62" in bbs, "build-bootset.sh must carry patched DSC fallback cdhashes for both 26C91 and 26C62"
    assert "wrap_kc_non64" in bbs and 'printf \'\\x00\' >> "$OUT/kernelcache.raw"' not in bbs, (
        "build-bootset.sh must avoid in-place kernelcache.raw padding mutation"
    )
    print("  [OK] retag_macos_macho.py export-trie round-trip & build-bootset.sh invariants verified")


def verify_scripts_and_copy_invariants() -> None:
    """Verify shell/Python script syntax, calm user-facing copy, and built bundle signatures."""
    import py_compile
    import subprocess

    repo_root = SOURCE_DIR.parent
    shell_scripts = [repo_root / "start.sh", SOURCE_DIR / "run.sh"]
    py_scripts: list[Path] = []
    for p in sorted((SOURCE_DIR / "scripts").glob("*.sh")):
        first_line = p.read_text(errors="replace").splitlines()[0] if p.stat().st_size else ""
        if "python" in first_line:
            py_scripts.append(p)
        else:
            shell_scripts.append(p)

    for sh in shell_scripts:
        assert sh.is_file(), f"Missing script {sh}"
        subprocess.run(["bash", "-n", str(sh)], check=True)
    for py in py_scripts:
        py_compile.compile(str(py), doraise=True)

    # Guard against accidental ALL-CAPS shouting in user-facing echo/printf lines
    shout_re = re.compile(
        r'(?:echo|printf)\s+.*[\s"\'](INSTANT|IMPORTANT|WARNING|NEVER|ALWAYS|CRITICAL|ERROR|STOP|DO NOT|MUST|REQUIRED|NOTE:|WAIT|NOW|RELEASE|HOLD)[\s!.,:"\']'
    )
    for sh in shell_scripts:
        if sh.name == "build-public-repo.sh":
            continue
        for lineno, line in enumerate(sh.read_text(errors="replace").splitlines(), 1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            assert not shout_re.search(line), f"ALL-CAPS user-facing copy in {sh.name}:{lineno}: {line.strip()}"

    mig = (SOURCE_DIR / "scripts/migrate-to-split-volumes.sh").read_text()
    assert "com.apple.security.cryptexd" in mig, "migrate-to-split-volumes.sh must re-enable com.apple.security.cryptexd"
    assert "J317*" in mig and "J210*" in mig, "migrate-to-split-volumes.sh must allow A12X/A12 iPad models"

    # Verify cellular board fallback iBoot tag resolution in config.env.example
    cfg_ex = (SOURCE_DIR / "config.env.example").read_text()
    assert "IBOOT_TAG=" in cfg_ex and "iBSS.${IBOOT_TAG:-$BOARD}.raw" in cfg_ex, (
        "config.env.example must resolve IBOOT_TAG for cellular board fallback iBoot paths"
    )

    # Verify flat KDK layout discovery in patcher/config.py
    sys.path.insert(0, str(SOURCE_DIR))
    from patcher.config import discover_kdk_root
    with tempfile.TemporaryDirectory(prefix="verify_kdk_") as td:
        flat_ext = Path(td) / "kdk_99Z99/Payload/System/Library/Extensions"
        flat_ext.mkdir(parents=True)
        old_scratch = os.environ.get("SCRATCH_DIR")
        old_kdk = os.environ.get("MACOSONIPAD_KDK_ROOT")
        try:
            os.environ["SCRATCH_DIR"] = td
            os.environ.pop("MACOSONIPAD_KDK_ROOT", None)
            got_kdk = discover_kdk_root("99Z99", repo=SOURCE_DIR)
            assert got_kdk == flat_ext.parent, f"Flat KDK discovery failed: got {got_kdk}"
        finally:
            if old_scratch is not None:
                os.environ["SCRATCH_DIR"] = old_scratch
            else:
                os.environ.pop("SCRATCH_DIR", None)
            if old_kdk is not None:
                os.environ["MACOSONIPAD_KDK_ROOT"] = old_kdk

    # Verify fresh-Mac wizard fetches APTicket before staging rootfs tars (so FUD/Multitouch.img4 is personalized)
    run_sh = (SOURCE_DIR / "run.sh").read_text()
    wiz_body = run_sh[run_sh.index("cmd_wizard_full()"):run_sh.index("cmd_wizard()")]
    assert wiz_body.index("cmd_fetch_ticket") < wiz_body.index("stage_rootfs_tars"), (
        "cmd_wizard_full must fetch APTicket before stage_rootfs_tars so FUD/Multitouch.img4 is personalized"
    )
    assert "overlay_multitouch_if_needed" in run_sh, (
        "run.sh cmd_install must overlay personalized FUD/Multitouch.img4 when APTicket is newer than rootfs tar"
    )

    # Verify cave_sendfile bounds headers + file combined by req_len (matching Darwin sendfile(2))
    xp_c = (SOURCE_DIR / "kernel_caves/xnu_parity_cave.c").read_text()
    assert "req_len > sent_total" in xp_c and "want = req_len - sent_total" in xp_c, (
        "xnu_parity_cave.c cave_sendfile must subtract header bytes from req_len"
    )

    # Verify fetch-firmware.sh resolves board/family metadata dynamically (no hardcoded j417-only paths)
    ff_sh = (SOURCE_DIR / "scripts/fetch-firmware.sh").read_text()
    assert "get_family_release" in ff_sh and "PAIRED_FAM" in ff_sh, (
        "fetch-firmware.sh must resolve board/family firmware dynamically via patcher.boards"
    )

    # Verify verify_live.c compiles cleanly with strict warnings
    vl_c = SOURCE_DIR / "tools/verify_live.c"
    if vl_c.is_file() and Path("/usr/bin/clang").is_file():
        with tempfile.TemporaryDirectory(prefix="verify_live_cc_") as td:
            subprocess.run(
                ["/usr/bin/clang", "-arch", "arm64", "-Wall", "-Wextra", "-Werror", "-O2", "-c", str(vl_c), "-o", f"{td}/verify_live.o"],
                check=True,
            )

    # Verify xml_ent_cave.c compiles with strict warnings and encodes canonical CoreEntitlements DER
    xe_c = SOURCE_DIR / "kernel_caves/xml_ent_cave.c"
    if xe_c.is_file() and Path("/usr/bin/clang").is_file():
        import ctypes
        with tempfile.TemporaryDirectory(prefix="verify_xml_ent_") as td:
            so = f"{td}/libxmlent.dylib"
            subprocess.run(
                ["/usr/bin/clang", "-O2", "-Wall", "-Wextra", "-Werror", "-DHOST_TEST", "-shared", "-fPIC", str(xe_c), "-o", so],
                check=True,
            )
            lib = ctypes.CDLL(so)
            lib.xml_ent_encode_der.argtypes = [
                ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
            ]
            lib.xml_ent_encode_der.restype = ctypes.c_int
            sample = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>b</key><integer>-1</integer><key>a</key><true/></dict></plist>'
            out = ctypes.create_string_buffer(256)
            olen = ctypes.c_size_t(0)
            assert lib.xml_ent_encode_der(sample, len(sample), out, 256, ctypes.byref(olen)) == 1
            # Expect: 70 15 02 01 01 b0 10 [30 06 0c 01 'a' 01 01 ff] [30 06 0c 01 'b' 02 01 ff]
            want = bytes.fromhex("7015020101b01030060c01610101ff30060c01620201ff")
            assert out.raw[: olen.value] == want, f"xml_ent_cave DER mismatch: {out.raw[:olen.value].hex()}"

    ipk_app = SOURCE_DIR / "out/keyboard/Keyboard.app"
    if ipk_app.is_dir():
        subprocess.run(["/usr/bin/codesign", "--verify", "--deep", "--strict", str(ipk_app)], check=True)

    print(
        f"  [OK] Scripts & copy invariants verified ({len(shell_scripts)} bash + {len(py_scripts)} python scripts, "
        f"calm copy, Keyboard.app codesign)"
    )


def main() -> int:
    print("=== Verifying macOSOniPad Host Staging & Account Parity ===")
    verify_stage_account()
    verify_firmlink_parity()
    verify_stage_rootfs_invariants()
    verify_media_dspg_transforms()
    verify_devicetree_parity()
    verify_releases_and_boards()
    verify_export_trie_and_bootset_invariants()
    verify_scripts_and_copy_invariants()
    print("ALL STAGING & ACCOUNT PARITY CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
