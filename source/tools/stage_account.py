#!/usr/bin/env python3
"""Stage a native macOS local admin user, auto-login, SetupAssistant skip, and SSH config.

Operates on a target macOS rootfs directory that has already been populated with
`/System/Library/Templates/Data/` (so `private/var/db/dslocal/nodes/Default` and
`Library/User Template` exist).

Zero third-party dependencies (Python stdlib only).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import plistlib
import secrets
import shutil
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

# Standard Apple /private/etc/kcpassword XOR key (11-byte repeating pattern)
LOGIN_KEY = bytes.fromhex("7d895223d2bcddeaa3b91f")


def _load_plist(path: Path) -> dict:
    with path.open("rb") as f:
        return plistlib.load(f)


def _write_plist(path: Path, data: dict, mode: int, uid: int = 0, gid: int = 0, fmt=plistlib.FMT_BINARY) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        plistlib.dump(data, f, fmt=fmt)
    os.chmod(path, mode)
    if os.geteuid() == 0:
        os.chown(path, uid, gid)


def _chown_tree(root: Path, uid: int, gid: int) -> None:
    if os.geteuid() != 0:
        return
    for dirpath, dirnames, filenames in os.walk(root):
        os.lchown(dirpath, uid, gid)
        for name in filenames:
            os.lchown(os.path.join(dirpath, name), uid, gid)
        for name in dirnames:
            p = os.path.join(dirpath, name)
            if os.path.islink(p):
                os.lchown(p, uid, gid)


def encode_kcpassword(password: bytes) -> bytes:
    plain = password + b"\x00"
    padded_len = ((len(plain) + 11) // 12) * 12
    padded = plain + secrets.token_bytes(padded_len - len(plain))
    return bytes(b ^ LOGIN_KEY[i % len(LOGIN_KEY)] for i, b in enumerate(padded))


def stage_account(
    target: Path,
    username: str = "mac",
    full_name: str = "Mac",
    password: str = "123456",
    autologin: bool = True,
    product_version: str | None = None,
    product_build: str | None = None,
) -> None:
    is_root = os.geteuid() == 0

    # Read SystemVersion.plist if present on target (unless explicitly supplied)
    sysver_path = target / "System/Library/CoreServices/SystemVersion.plist"
    if (product_version is None or product_build is None) and sysver_path.is_file():
        sv = _load_plist(sysver_path)
        product_version = product_version or sv.get("ProductVersion")
        product_build = product_build or sv.get("ProductBuildVersion")
    product_version = product_version or os.environ.get("MAC_VERSION")
    product_build = product_build or os.environ.get("MAC_BUILD")
    if not product_version or not product_build:
        rel_path = Path(__file__).resolve().parent.parent / "releases.json"
        if rel_path.is_file():
            import json
            rel = json.loads(rel_path.read_text())
            prof = rel.get("profiles", {}).get(rel.get("default_profile", ""), {})
            mac = prof.get("macos", {})
            product_version = product_version or mac.get("version", "")
            product_build = product_build or mac.get("build", "")

    # Ensure critical early-boot writable directories exist with stock macOS modes & ownership
    for rel, mode, uid, gid in [
        ("Applications", 0o775, 0, 80),
        ("Applications/Utilities", 0o755, 0, 0),
        ("Users/Shared", 0o1777, 0, 0),
        ("cores", 0o1775, 0, 80),
        ("private/var/run", 0o775, 0, 1),
        ("private/var/boot", 0o755, 0, 1),
        ("private/var/log/com.apple.xpc.launchd", 0o755, 0, 0),
        ("private/var/log/powermanagement", 0o755, 0, 80),
        ("private/var/folders", 0o755, 0, 0),
        ("private/var/vm", 0o755, 0, 0),
        ("private/var/db/com.apple.xpc.launchd", 0o755, 0, 0),
        ("private/var/db/com.apple.security.cryptexd", 0o705, 0, 0),
        ("private/var/db/CoreDuet", 0o755, 0, 0),
        ("private/var/db/powerlog", 0o755, 0, 0),
        ("private/var/db/powerlog/Library", 0o755, 0, 0),
        ("private/var/db/powerlog/Library/BatteryLife", 0o755, 0, 0),
        ("private/var/db/powerlog/Library/PerfPowerTelemetry", 0o755, 0, 0),
        ("private/var/db/Spotlight", 0o700, 0, 0),
        ("private/var/db/Spotlight-V100", 0o710, 0, 308),  # root:_mds_stores
        ("private/var/db/UpdateMetrics", 0o755, 200, 200),  # _softwareupdate:_softwareupdate
        ("private/tmp", 0o1777, 0, 0),
        ("private/var/tmp", 0o1777, 0, 0),
        ("Library/Bluetooth", 0o755, 0, 0),
        ("Library/Caches", 0o1777, 0, 80),
        ("Library/Managed Preferences", 0o755, 0, 0),
        ("Library/Preferences/FeatureFlags/Domain", 0o755, 0, 0),
        ("private/etc/ssh/sshd_config.d", 0o755, 0, 0),
    ]:
        p = target / rel
        p.mkdir(parents=True, exist_ok=True)
        os.chmod(p, mode)
        if is_root:
            os.chown(p, uid, gid)

    # 1. Stage local dslocal user & admin group membership
    node = target / "private/var/db/dslocal/nodes/Default"
    users_dir = node / "users"
    groups_dir = node / "groups"
    node_orig_mode: int | None = None
    if node.exists():
        st = node.lstat()
        node_orig_mode = stat.S_IMODE(st.st_mode)
        if not is_root and not (node_orig_mode & stat.S_IXUSR):
            os.chmod(node, node_orig_mode | stat.S_IXUSR)
    else:
        users_dir.mkdir(parents=True, exist_ok=True)
        groups_dir.mkdir(parents=True, exist_ok=True)
        node_orig_mode = 0o600

    try:
        user_plist_path = users_dir / f"{username}.plist"
        if user_plist_path.is_file():
            existing = _load_plist(user_plist_path)
            uid = int(existing["uid"][0])
            guid = existing["generateduid"][0]
        else:
            used_uids: set[int] = set()
            for up in users_dir.glob("*.plist"):
                try:
                    rec = _load_plist(up)
                    for u in rec.get("uid", ()):
                        used_uids.add(int(u))
                except Exception:
                    pass
            uid = next(c for c in range(501, 65534) if c not in used_uids)
            guid = str(uuid4()).upper()

        pw_bytes = password.encode("utf-8")
        salt = secrets.token_bytes(32)
        iterations = 35000
        entropy = hashlib.pbkdf2_hmac("sha512", pw_bytes, salt, iterations, 128)
        shadow_hash = plistlib.dumps(
            {
                "SALTED-SHA512-PBKDF2": {
                    "salt": salt,
                    "iterations": iterations,
                    "entropy": entropy,
                }
            },
            fmt=plistlib.FMT_BINARY,
        )
        now_ts = float(time.time())
        account_policy_xml = plistlib.dumps(
            {
                "creationTime": now_ts,
                "failedLoginCount": 0,
                "failedLoginTimestamp": 0,
                "passwordLastSetTime": now_ts,
            },
            fmt=plistlib.FMT_XML,
        ).decode("utf-8")
        input_sources_xml = plistlib.dumps(
            [
                {
                    "InputSourceKind": "Keyboard Layout",
                    "KeyboardLayout ID": 0,
                    "KeyboardLayout Name": "U.S.",
                }
            ],
            fmt=plistlib.FMT_XML,
        ).decode("utf-8")
        user_record = {
            "name": [username],
            "realname": [full_name],
            "uid": [str(uid)],
            "gid": ["20"],
            "home": [f"/Users/{username}"],
            "shell": ["/bin/zsh"],
            "passwd": ["********"],
            "generateduid": [guid],
            "ShadowHashData": [shadow_hash],
            # Without SEP there are no Secure Tokens, and trying to add one on a password change
            # crashes opendirectoryd (NULL list of unlock records)
            "authentication_authority": [
                ";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>",
                ";DisabledTags;SecureToken",
            ],
            # Stock macOS SetupAssistant self-writer permissions so the user can edit
            # their own password, avatar, hint, and input sources in System Settings.
            "_writers_AvatarRepresentation": [username],
            "_writers_UserCertificate": [username],
            "_writers_hint": [username],
            "_writers_inputSources": [username],
            "_writers_jpegphoto": [username],
            "_writers_passwd": [username],
            "_writers_picture": [username],
            "_writers_unlockOptions": [username],
            "accountPolicyData": [account_policy_xml],
            "inputSources": [input_sources_xml],
        }
        _write_plist(user_plist_path, user_record, 0o600, 0, 0, fmt=plistlib.FMT_BINARY)

        # Add user to admin group (gid 80) and standard macOS admin-user groups when present
        admin_group_path = groups_dir / "admin.plist"
        if admin_group_path.is_file():
            admin_group = _load_plist(admin_group_path)
        else:
            admin_group = {
                "generateduid": ["ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"],
                "gid": ["80"],
                "groupmembers": ["FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000"],
                "name": ["admin", "BUILTIN\\Administrators"],
                "passwd": ["*"],
                "realname": ["Administrators"],
                "smb_sid": ["S-1-5-32-544"],
                "users": ["root"],
            }
        if username not in admin_group.setdefault("users", []):
            admin_group["users"].append(username)
        if guid not in admin_group.setdefault("groupmembers", []):
            admin_group["groupmembers"].append(guid)
        _write_plist(admin_group_path, admin_group, 0o600, 0, 0, fmt=plistlib.FMT_BINARY)

        for extra_grp in (
            "_lpadmin",
            "_lpoperator",
            "_appserverusr",
            "_appserveradm",
            "_developer",
            "_appstore",
            "_analyticsusers",
        ):
            gp = groups_dir / f"{extra_grp}.plist"
            if gp.is_file():
                gdata = _load_plist(gp)
                if username not in gdata.setdefault("users", []):
                    gdata["users"].append(username)
                if guid not in gdata.setdefault("groupmembers", []):
                    gdata["groupmembers"].append(guid)
                _write_plist(gp, gdata, 0o600, 0, 0, fmt=plistlib.FMT_BINARY)
    finally:
        if node_orig_mode is not None and node.exists():
            os.chmod(node, node_orig_mode)
            if is_root:
                os.chown(node, 0, 0)

    # 2. System-wide & user locale, timezone, computer name, and screensaver defaults
    # (Without .GlobalPreferences.plist, ICU falls back to root locale; without
    # SystemConfiguration/preferences.plist, configd/mDNS/loginwindow lack identity.)
    locale_prefs = {
        "AppleLanguages": ["en-US"],
        "AppleLocale": "en_US",
    }
    sys_global_path = target / "Library/Preferences/.GlobalPreferences.plist"
    sys_global = _load_plist(sys_global_path) if sys_global_path.is_file() else {}
    sys_global.update(locale_prefs)
    sys_global["MultipleSessionEnabled"] = False
    _write_plist(sys_global_path, sys_global, 0o644, 0, 0, fmt=plistlib.FMT_BINARY)

    sc_path = target / "Library/Preferences/SystemConfiguration/preferences.plist"
    sc = _load_plist(sc_path) if sc_path.is_file() else {}
    sc_sys = dict(sc.get("System", {}))
    sc_id = dict(sc_sys.get("System", {}))
    sc_id.setdefault("ComputerName", "iPad")
    sc_id.setdefault("ComputerNameEncoding", 0x08000100)  # kCFStringEncodingUTF8
    sc_net = dict(sc_sys.get("Network", {}))
    sc_hosts = dict(sc_net.get("HostNames", {}))
    sc_hosts.setdefault("LocalHostName", "iPad")
    sc_net["HostNames"] = sc_hosts
    sc_sys["System"] = sc_id
    sc_sys["Network"] = sc_net
    sc["System"] = sc_sys
    _write_plist(sc_path, sc, 0o644, 0, 0, fmt=plistlib.FMT_XML)

    # Set /private/etc/localtime symlink (matching host timezone if available, else America/Los_Angeles)
    tz_target = "/var/db/timezone/zoneinfo/America/Los_Angeles"
    try:
        host_lt = os.readlink("/private/etc/localtime")
        if host_lt.startswith("/var/db/timezone/zoneinfo/"):
            tz_target = host_lt
    except OSError:
        pass
    lt_path = target / "private/etc/localtime"
    if lt_path.exists() or lt_path.is_symlink():
        lt_path.unlink()
    os.symlink(tz_target, lt_path)
    if is_root:
        os.lchown(lt_path, 0, 0)

    # Real macOS keeps System Information.app strictly in /System/Applications/Utilities
    # (Finder merges it into /Applications/Utilities automatically). Remove any legacy alias
    # symlink from earlier staging runs so Finder never displays a duplicate icon.
    util_dir = target / "Applications/Utilities"
    util_dir.mkdir(parents=True, exist_ok=True)
    sysinfo_link = util_dir / "System Information.app"
    if sysinfo_link.is_symlink():
        sysinfo_link.unlink()

    screensaver_prefs = {
        "idleTime": 0,
        "askForPassword": False,
        "askForPasswordDelay": 0,
    }
    _write_plist(
        target / "Library/Preferences/com.apple.screensaver.plist",
        screensaver_prefs,
        0o644,
        0,
        0,
        fmt=plistlib.FMT_BINARY,
    )

    # 3. Seed /Users/<username> from Library/User Template + skip SetupAssistant / MiniBuddy
    home = target / "Users" / username
    home.mkdir(parents=True, exist_ok=True)
    user_tpl = target / "Library/User Template"
    if not user_tpl.is_dir():
        alt_tpl = target / "System/Library/Templates/Data/Library/User Template"
        if alt_tpl.is_dir():
            user_tpl = alt_tpl
    for sub in ("Non_localized", "English.lproj"):
        src = user_tpl / sub
        if src.is_dir():
            subprocess.run(["/usr/bin/ditto", str(src), str(home)], check=True)
    # Guarantee all standard macOS home directories exist (with .localized) even if
    # User Template was absent during an offline migration or partial data-volume staging.
    for std_dir, mode in (
        ("Desktop", 0o700),
        ("Documents", 0o700),
        ("Downloads", 0o700),
        ("Library", 0o700),
        ("Movies", 0o700),
        ("Music", 0o700),
        ("Pictures", 0o700),
        ("Public", 0o755),
    ):
        d = home / std_dir
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, mode)
        loc = d / ".localized"
        if not loc.exists():
            loc.write_bytes(b"")
    dropbox = home / "Public/Drop Box"
    dropbox.mkdir(parents=True, exist_ok=True)
    os.chmod(dropbox, 0o733)
    user_global_path = home / "Library/Preferences/.GlobalPreferences.plist"
    user_global = _load_plist(user_global_path) if user_global_path.is_file() else {}
    user_global.update(locale_prefs)
    user_global.setdefault("com.apple.mouse.scaling", 0.6875)
    user_global.setdefault("com.apple.scrollwheel.scaling", 0.3125)
    _write_plist(user_global_path, user_global, 0o600, uid, 20, fmt=plistlib.FMT_BINARY)
    _write_plist(
        home / "Library/Preferences/com.apple.screensaver.plist",
        screensaver_prefs,
        0o600,
        uid,
        20,
        fmt=plistlib.FMT_BINARY,
    )
    setup_pref = {
        "DidSeeAccessibility": True,
        "DidSeeActivationLock": True,
        "DidSeeAppStore": True,
        "DidSeeAppearanceSetup": True,
        "DidSeeAppleIntelligence": True,
        "DidSeeApplePaySetup": True,
        "DidSeeCloudSetup": True,
        "DidSeeIntelligence": True,
        "DidSeeLockdownMode": True,
        "DidSeePrivacy": True,
        "DidSeeScreenTime": True,
        "DidSeeSiriSetup": True,
        "DidSeeSyncSetup": True,
        "DidSeeSyncSetup2": True,
        "DidSeeTermsOfAddress": True,
        "DidSeeTouchIDSetup": True,
        "DidSeeTrueTonePrivacy": True,
        "DidSeeiCloudLoginForStorageServices": True,
        "GPOnboardingHasShown": True,
        "GestureMovieSeen": "none",
        "InitialAccountOnMac": True,
        "InitialSetupBuildVersion": product_build,
        "InitialSetupProductVersion": product_version,
        "LastPreLoginTasksPerformedBuild": product_build,
        "LastPreLoginTasksPerformedVersion": product_version,
        "LastSeenAgeRangeSelectionProductVersion": product_version,
        "LastSeenBuddyBuildVersion": product_build,
        "LastSeenCloudProductVersion": product_version,
        "LastSeenDiagnosticsProductVersion": product_version,
        "LastSeenGlassTintUpsellProductVersion": product_version,
        "LastSeenIntelligenceProductVersion": product_version,
        "LastSeenSiriProductVersion": product_version,
        "LastSeenSyncProductVersion": product_version,
        "LastSeeniCloudStorageServicesProductVersion": product_version,
        "MiniBuddyLaunchReason": 0,
        "MiniBuddyLaunchedPostMigration": True,
        "MiniBuddyShouldLaunchToResumeSetup": False,
        "PreviousBuildVersion": product_build,
        "PreviousSystemVersion": product_version,
        "RunNonInteractive": True,
        "SkipFirstLoginOptimization": True,
        "selectedFDEEscrowType": "DeclinedFDE",
    }
    _write_plist(
        home / "Library/Preferences/com.apple.SetupAssistant.plist",
        setup_pref,
        0o600,
        uid,
        20,
        fmt=plistlib.FMT_BINARY,
    )
    # Explicitly disable MiniBuddyLaunch on the user's loginwindow prefs; when this key
    # is absent, macOS loginwindow treats the account as new and triggers MiniBuddyLaunchReason=13.
    user_lw_path = home / "Library/Preferences/com.apple.loginwindow.plist"
    user_lw = _load_plist(user_lw_path) if user_lw_path.is_file() else {}
    user_lw["MiniBuddyLaunch"] = False
    user_lw["oneTimeSSMigrationComplete"] = True
    _write_plist(user_lw_path, user_lw, 0o600, uid, 20, fmt=plistlib.FMT_BINARY)

    # Match Setup Assistant's "Set Up Later" choice for Siri so Siri AI / siriactionsd /
    # backgroundshortcutrunner do not burn boot CPU & RAM until the user opts in via Settings.
    asst_path = home / "Library/Preferences/com.apple.assistant.support.plist"
    asst_prefs = _load_plist(asst_path) if asst_path.is_file() else {}
    asst_prefs.setdefault("Assistant Enabled", False)
    _write_plist(asst_path, asst_prefs, 0o600, uid, 20, fmt=plistlib.FMT_BINARY)

    siri_path = home / "Library/Preferences/com.apple.Siri.plist"
    siri_prefs = _load_plist(siri_path) if siri_path.is_file() else {}
    siri_prefs.setdefault("StatusMenuVisible", False)
    siri_prefs.setdefault("UserHasDeclinedEnable", True)
    siri_prefs.setdefault("VoiceTriggerUserEnabled", False)
    _write_plist(siri_path, siri_prefs, 0o600, uid, 20, fmt=plistlib.FMT_BINARY)

    _chown_tree(home, uid, 20)

    # 3. System-wide SetupAssistant markers (skip full Buddy + Mini-Buddy Wi-Fi gate)
    for marker_rel in ("private/var/db/.AppleSetupDone", "private/var/db/.MBSkipWiFiSetupIfPossible"):
        marker = target / marker_rel
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b"")
        os.chmod(marker, 0o600)
        if is_root:
            os.chown(marker, 0, 0)

    # 3b. Pre-seed /Library/Preferences/com.apple.SoftwareUpdate.plist with the installed
    # OS version/build so softwareupdated's SUOSUBootVersion check sees
    # `previous base build == current base build` on first boot (instead of `(null) != build`,
    # which sets PostSuccessfulMinorUpdatePostLogOutNotification = 1 and causes
    # SoftwareUpdateNotificationManager to post "Your Mac has been updated to macOS ...").
    # This fixes the root cause while leaving SoftwareUpdateNotificationManager enabled 1:1.
    su_plist_path = target / "Library/Preferences/com.apple.SoftwareUpdate.plist"
    su_prefs = _load_plist(su_plist_path) if su_plist_path.is_file() else {}
    ver_build = f"{product_version} ({product_build})"
    su_prefs.setdefault("LastBootBaseBuildVersion", product_build)
    su_prefs.setdefault("LastAttemptBuildVersion", ver_build)
    su_prefs.setdefault("LastAttemptSystemVersion", ver_build)
    su_prefs["PostSuccessfulMinorUpdatePostLogOutNotification"] = False
    install_dates = dict(su_prefs.get("InstallDateDictionary") or {})
    install_dates.setdefault(product_build, datetime.now(timezone.utc).replace(tzinfo=None))
    su_prefs["InstallDateDictionary"] = install_dates
    _write_plist(su_plist_path, su_prefs, 0o644, 0, 0, fmt=plistlib.FMT_BINARY)

    # Clean up any legacy per-UID override that previously disabled SoftwareUpdateNotificationManager.
    user_disabled_path = target / f"private/var/db/com.apple.xpc.launchd/disabled.{uid}.plist"
    if user_disabled_path.is_file():
        user_disabled = _load_plist(user_disabled_path)
        if user_disabled.pop("com.apple.SoftwareUpdateNotificationManager", None) is not None:
            _write_plist(user_disabled_path, user_disabled, 0o644, 0, 0, fmt=plistlib.FMT_XML)

    # 4. Auto-login via /private/etc/kcpassword + /Library/Preferences/com.apple.loginwindow.plist
    if autologin:
        kc_path = target / "private/etc/kcpassword"
        kc_path.parent.mkdir(parents=True, exist_ok=True)
        kc_path.write_bytes(encode_kcpassword(pw_bytes))
        os.chmod(kc_path, 0o600)
        if is_root:
            os.chown(kc_path, 0, 0)

        lw_path = target / "Library/Preferences/com.apple.loginwindow.plist"
        lw = _load_plist(lw_path) if lw_path.is_file() else {}
        lw["autoLoginUser"] = username
        lw["SkipRestartTALWarning"] = True
        lw["TALLogoutSavesState"] = False
        _write_plist(lw_path, lw, 0o644, 0, 0, fmt=plistlib.FMT_BINARY)

    # 5. Day-1 SSH drop-in (respects stock sshd_config's `Include /etc/ssh/sshd_config.d/*`)
    sshd_dropin = target / "private/etc/ssh/sshd_config.d/99-macosonipad.conf"
    sshd_dropin.write_text(
        "# macOS on iPad Day-1 bring-up SSH access\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "KbdInteractiveAuthentication yes\n"
    )
    os.chmod(sshd_dropin, 0o644)
    if is_root:
        os.chown(sshd_dropin, 0, 0)

    print(
        f"  [OK] Staged macOS account '{username}' (uid={uid}, guid={guid}, autologin={autologin}, "
        f"SetupAssistant skipped for {product_version} {product_build})"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("target", type=Path, help="Target macOS rootfs directory")
    ap.add_argument("--username", default="mac")
    ap.add_argument("--full-name", default="Mac")
    ap.add_argument("--password", default="123456")
    ap.add_argument("--no-autologin", action="store_true")
    ap.add_argument("--product-version", default=None)
    ap.add_argument("--product-build", default=None)
    args = ap.parse_args()
    stage_account(
        args.target,
        username=args.username,
        full_name=args.full_name,
        password=args.password,
        autologin=not args.no_autologin,
        product_version=args.product_version,
        product_build=args.product_build,
    )


if __name__ == "__main__":
    main()
