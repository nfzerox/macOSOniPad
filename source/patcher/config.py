"""Shared configuration resolver for macOSOniPad Python tools.

Resolution order:
  - SCRATCH_DIR: env var -> <repo>/config.env -> <repo>/scratch
  - Release builds (RELEASE_PROFILE / IPAD_BUILD / MAC_BUILD):
      env var -> <repo>/config.env -> profiles/releases.json default_profile
  - KDK root: explicit MACOSONIPAD_KDK_ROOT (if matching target build) ->
      $SCRATCH_DIR/kdk_<MAC_BUILD>/KDK.pkg/Payload/System/Library ->
      /Library/Developer/KDKs/KDK_*<MAC_BUILD>*.kdk/System/Library ->
      same-major train fallback (e.g. kdk_26C*)
  - Symmap path: explicit MACOSONIPAD_SYMMAP (if matching kernel build) ->
      $SCRATCH_DIR/symmap_<IPAD_BUILD>_<kernel_tag>.json
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path


def _read_config_env_var(var_name: str, repo: Path | None = None) -> str | None:
    root = repo or Path(__file__).resolve().parent.parent
    cfg = root / "config.env"
    if not cfg.is_file():
        return None
    for line in cfg.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(rf'^(?:export\s+)?{re.escape(var_name)}="\$\{{{re.escape(var_name)}:-([^}}]+)\}}"$', line)
        if not m:
            m = re.match(rf'^(?:export\s+)?{re.escape(var_name)}=["\']?([^"\'\s#]+)["\']?$', line)
        if m:
            val = m.group(1).replace("${REPO:-$PWD}", str(root)).replace("$REPO", str(root))
            return val
    return None


def get_scratch_dir(repo: Path | None = None) -> Path:
    env_val = os.environ.get("SCRATCH_DIR", "").strip()
    if env_val:
        return Path(env_val)
    root = repo or Path(__file__).resolve().parent.parent
    cfg_val = _read_config_env_var("SCRATCH_DIR", root)
    if cfg_val:
        return Path(cfg_val)
    return root / "scratch"


def get_release_builds(
    profile_name: str | None = None, repo: Path | None = None
) -> tuple[str, str, str]:
    """Return (release_profile, primary_ipad_build, mac_build)."""
    root = repo or Path(__file__).resolve().parent.parent
    rel_json = root / "profiles" / "releases.json"
    data = json.loads(rel_json.read_text())
    pname = (
        profile_name
        or os.environ.get("RELEASE_PROFILE", "").strip()
        or _read_config_env_var("RELEASE_PROFILE", root)
        or data["default_profile"]
    )
    prof = data["profiles"].get(pname) or data["profiles"][data["default_profile"]]
    ib = os.environ.get("IPAD_BUILD", "").strip() or prof["families"]["a12z"]["build"]
    mb = os.environ.get("MAC_BUILD", "").strip() or prof["macos"]["build"]
    return pname, ib, mb


def discover_kdk_root(mac_build: str | None = None, repo: Path | None = None) -> Path:
    """Find the System/Library root of the macOS KDK matching mac_build (with same-train fallback)."""
    scratch = get_scratch_dir(repo)
    _, _, default_mb = get_release_builds(repo=repo)
    mb = (mac_build or default_mb).strip()

    # 1. Exact scratch KDK for this build (nested KDK.pkg/Payload or flat Payload)
    exact_scratch = scratch / f"kdk_{mb}/KDK.pkg/Payload/System/Library"
    exact_flat = scratch / f"kdk_{mb}/Payload/System/Library"
    exact_resolved = exact_scratch if (exact_scratch / "Extensions").is_dir() else (
        exact_flat if (exact_flat / "Extensions").is_dir() else None
    )
    # 2. Explicit env var (prefer exact scratch if env points to a different build!)
    env = os.environ.get("MACOSONIPAD_KDK_ROOT", "").strip()
    if env:
        ep = Path(env)
        if (ep / "Extensions").is_dir():
            if not mb or mb in str(ep) or exact_resolved is None:
                return ep

    if exact_resolved is not None:
        return exact_resolved

    # 3. System /Library/Developer/KDKs exact match
    sys_kdks = Path("/Library/Developer/KDKs")
    if sys_kdks.is_dir():
        for cand in sorted(sys_kdks.glob(f"KDK_*{mb}*.kdk/System/Library"), reverse=True):
            if (cand / "Extensions").is_dir():
                return cand

    # 4. Same-major train fallback (e.g. 26C* when a brand-new point release KDK isn't out yet)
    m = re.match(r"^(\d+[A-Za-z])", mb)
    if m:
        train = m.group(1)
        for pattern in (
            f"kdk_{train}*/KDK.pkg/Payload/System/Library",
            f"kdk_{train}*/Payload/System/Library",
        ):
            for cand in sorted(scratch.glob(pattern), reverse=True):
                if (cand / "Extensions").is_dir():
                    return cand
        if sys_kdks.is_dir():
            for cand in sorted(sys_kdks.glob(f"KDK_*{train}*.kdk/System/Library"), reverse=True):
                if (cand / "Extensions").is_dir():
                    return cand

    return exact_scratch


def resolve_symmap_path(
    kernel_path: Path | str | None = None,
    ipad_build: str | None = None,
    repo: Path | None = None,
) -> Path:
    """Resolve the symmap JSON path for a given iPad kernelcache/build."""
    scratch = get_scratch_dir(repo)
    _, default_ib, _ = get_release_builds(repo=repo)

    inferred_ib = None
    kernel_tag = "ipad8b"
    if kernel_path is not None:
        ks = str(kernel_path)
        m_ib = re.search(r"ipad_([0-9A-Za-z]+)", ks)
        if not m_ib:
            m_ib = re.search(r"(?:a12x|a12|a13)_([0-9A-Za-z]+)", ks)
        if m_ib:
            inferred_ib = m_ib.group(1)
        m_tag = re.search(r"kernelcache\.release\.([^./]+)", Path(ks).name)
        if m_tag:
            kernel_tag = m_tag.group(1)

    ib = (ipad_build or inferred_ib or default_ib).strip()
    expected = scratch / f"symmap_{ib}_{kernel_tag}.json"

    env = os.environ.get("MACOSONIPAD_SYMMAP", "").strip()
    if env:
        ep = Path(env)
        if inferred_ib is None or inferred_ib in ep.name:
            return ep

    return expected
