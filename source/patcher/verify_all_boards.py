"""Verify usbliter8-capable arm64e iPad boards (A12Z + A12X + A12 + A13).

Checks each board's iBSS, iBEC, split-volume DeviceTree (incl. PROLED XDR
DirectTouch phandle, AOP, and MacAudio), coprocessor IM4P paths (GFX + SIO +
optional AOP/ISP/AVE/ANE), and every distinct kernelcache (+ corecrypto FIPS).
"""

from __future__ import annotations

import argparse
import shutil
import tempfile
from pathlib import Path

from .boards import BOARDS, resolve_paths
from .config import get_scratch_dir
from .devicetree_patch import patch_devicetree_for_macos
from .iboot_patch import patch_iboot
from .kernel_patches import apply_all_kernel_patches

SCRATCH = get_scratch_dir()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--soc", default="", help="Filter to a specific SoC (e.g. a12z, a12x)")
    ap.add_argument("--skip-missing", action="store_true", help="Skip boards whose firmware is not extracted")
    args = ap.parse_args()
    want_soc = args.soc.strip().lower()

    tmp = Path(tempfile.mkdtemp(prefix="macosonipad_verify20_"))
    passed = 0
    failed: list[tuple[str, str]] = []
    try:
        verified_kcs: dict[Path, int] = {}
        failed_kcs: dict[Path, str] = {}
        for key, spec in BOARDS.items():
            if want_soc and spec.soc.lower() != want_soc:
                continue
            p = resolve_paths(spec, SCRATCH)
            missing = [req for req in ("ibss", "ibec", "dtree", "kernel", "gfx_fw", "sio_fw") if not p[req].is_file()]
            if missing:
                if args.skip_missing:
                    continue
                raise FileNotFoundError(f"{key}: missing {missing}")

            r_ibss = patch_iboot(p["ibss"], tmp / f"{key}.ibss")
            r_ibec = patch_iboot(
                p["ibec"],
                tmp / f"{key}.ibec",
                bootargs="-v serial=3 debug=0x14e cs_enforcement_disable=1 rd=disk1s8",
            )
            dt_ch = patch_devicetree_for_macos(
                p["dtree"],
                tmp / f"{key}.dt",
                system_spec="/dev/disk1s8",
                data_spec="/dev/disk1s9",
                preboot_spec="/dev/disk1s10",
                vm_spec="/dev/disk1s11",
                single_volume=False,
                enable_aop=True,
                enable_macaudio=True,
                boot_uuid="11111111-2222-3333-4444-555555555555",
            )
            assert any("PROLED XDR DirectTouch" in c for c in dt_ch), f"{key}: missing DirectTouch patch"

            kc_p = p["kernel"]
            if kc_p in failed_kcs:
                failed.append((key, failed_kcs[kc_p]))
                continue
            if kc_p not in verified_kcs:
                try:
                    fk = apply_all_kernel_patches(kc_p, tmp / f"kc_{len(verified_kcs)}.raw", single_volume=False)
                    assert fk.verify_corecrypto_fips(), f"{key}: corecrypto FIPS failed"
                    verified_kcs[kc_p] = len(fk.patches)
                except Exception as exc:
                    msg = f"{type(exc).__name__}: {exc}"
                    failed_kcs[kc_p] = msg
                    failed.append((key, msg))
                    print(f"  [FAIL] {key:6s} {spec.soc:4s} {spec.product:8s} | {msg}")
                    continue

            passed += 1
            print(
                f"  [OK] {key:6s} {spec.soc:4s} {spec.product:8s} ({spec.connector:9s}, {spec.ram_gb}GB) | "
                f"iBSS={r_ibss.img4_cb_off:#x} iBEC={r_ibec.bootargs_site_off:#x} "
                f"DT={len(dt_ch)} KC={verified_kcs[kc_p]} FIPS=True"
            )
        print(
            f"\nVerified {passed}/{passed + len(failed)} board(s) & {len(verified_kcs)} distinct kernelcache(s)."
        )
        return 1 if failed else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
