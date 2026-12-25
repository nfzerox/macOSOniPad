"""Binary Apple DeviceTree (ADT) parser, patcher, and lossless serializer.

Modifies an iPadOS DeviceTree (j417ap / j420ap) in-place for macOS boot:
  - /product/artwork-device-idiom = "mac"
  - /chosen/amfi-allows-trust-cache-load = 1
  - /chosen/amfi-only-platform-code = 0
  - /chosen/asmb/lp-sip0 = 0, /chosen/asmb/lp-sip1 = 1 (CSR_ALLOW_UNAUTHENTICATED_ROOT)
  - Optional /filesystems/fstab overrides (single-volume root / custom vol.fs_spec)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

ADT_PROP_NAME_LEN = 32
ADT_PROP_TEMPLATE_BIT = 0x80000000


@dataclass
class AdtProp:
    name: str
    value: bytes
    is_template: bool = False


@dataclass
class AdtNode:
    props: list[AdtProp] = field(default_factory=list)
    children: list["AdtNode"] = field(default_factory=list)

    @property
    def name(self) -> str:
        for p in self.props:
            if p.name == "name":
                return p.value.rstrip(b"\x00").decode("ascii", errors="replace")
        return ""

    def get_prop(self, name: str) -> AdtProp | None:
        for p in self.props:
            if p.name == name:
                return p
        return None

    def set_prop(self, name: str, value: bytes, is_template: bool = False) -> None:
        for p in self.props:
            if p.name == name:
                p.value = value
                p.is_template = is_template
                return
        self.props.append(AdtProp(name=name, value=value, is_template=is_template))

    def get_child(self, name: str) -> "AdtNode | None":
        for c in self.children:
            if c.name == name:
                return c
        return None

    def ensure_child(self, name: str) -> "AdtNode":
        c = self.get_child(name)
        if c is not None:
            return c
        c = AdtNode(props=[AdtProp("name", name.encode("ascii") + b"\x00")])
        self.children.append(c)
        return c

    def resolve(self, path: str) -> "AdtNode | None":
        cur: AdtNode | None = self
        for part in path.strip("/").split("/"):
            if not part:
                continue
            if cur is None:
                return None
            cur = cur.get_child(part)
        return cur


def _parse_node(buf: bytes, off: int) -> tuple[AdtNode, int]:
    nprops, nchildren = struct.unpack_from("<II", buf, off)
    off += 8
    props: list[AdtProp] = []
    for _ in range(nprops):
        raw_name = buf[off : off + ADT_PROP_NAME_LEN]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii")
        raw_len = struct.unpack_from("<I", buf, off + ADT_PROP_NAME_LEN)[0]
        off += ADT_PROP_NAME_LEN + 4
        is_tmpl = bool(raw_len & ADT_PROP_TEMPLATE_BIT)
        plen = raw_len & ~ADT_PROP_TEMPLATE_BIT
        val = buf[off : off + plen]
        off += (plen + 3) & ~3
        props.append(AdtProp(name=name, value=val, is_template=is_tmpl))

    children: list[AdtNode] = []
    for _ in range(nchildren):
        child, off = _parse_node(buf, off)
        children.append(child)
    return AdtNode(props=props, children=children), off


def parse_adt(data: bytes) -> AdtNode:
    root, end = _parse_node(data, 0)
    if end != len(data):
        raise ValueError(f"ADT trailing bytes: parsed {end}, total {len(data)}")
    return root


def serialize_adt(node: AdtNode) -> bytes:
    out = bytearray()

    def emit(n: AdtNode) -> None:
        out.extend(struct.pack("<II", len(n.props), len(n.children)))
        for p in n.props:
            nb = p.name.encode("ascii")
            if len(nb) >= ADT_PROP_NAME_LEN:
                raise ValueError(f"ADT property name too long: {p.name}")
            out.extend(nb + b"\x00" * (ADT_PROP_NAME_LEN - len(nb)))
            raw_len = len(p.value) | (ADT_PROP_TEMPLATE_BIT if p.is_template else 0)
            out.extend(struct.pack("<I", raw_len))
            out.extend(p.value)
            pad = (-len(p.value)) & 3
            if pad:
                out.extend(b"\x00" * pad)
        for c in n.children:
            emit(c)

    emit(node)
    return bytes(out)


def patch_devicetree_for_macos(
    in_path: str | Path,
    out_path: str | Path,
    system_spec: str | None = None,
    data_spec: str | None = None,
    single_volume: bool = True,
    restore_ramdisk: bool = False,
    boot_uuid: str | None = None,
    boot_manifest_hash: str | None = None,
    preboot_spec: str | None = None,
    vm_spec: str | None = None,
    enable_aop: bool = False,
    enable_macaudio: bool = False,
    rw_system: bool = True,
) -> list[str]:
    """Apply macOS DeviceTree mutations onto an iPadOS ADT."""
    raw = Path(in_path).read_bytes()
    root = parse_adt(raw)
    # Sanity check: lossless roundtrip before mutation
    if serialize_adt(root) != raw:
        raise AssertionError("ADT lossless roundtrip check failed!")

    changes: list[str] = []

    product = root.resolve("/product")
    if product is None:
        raise LookupError("/product node missing in DeviceTree")
    product.set_prop("artwork-device-idiom", b"mac\x00")
    product.set_prop("partition-style", b"macOS\x00")
    product.set_prop("has-round-cornered-mac-display", struct.pack("<I", 1))
    product.set_prop("upgradeable-memory", struct.pack("<I", 0))
    # IOKit.framework IOPowerSources reads /product/builtin-battery (1 on MacBooks, omitted on iPadOS)
    # and MobileGestalt / App Store reads /product/compatible-app-variant ("MacFamily20,1" on Apple Silicon Macs).
    product.set_prop("builtin-battery", struct.pack("<I", 1))
    product.set_prop("compatible-app-variant", b"MacFamily20,1\x00")
    changes.append(
        '/product/artwork-device-idiom = "mac", partition-style = "macOS", '
        'has-round-cornered-mac-display = 1, upgradeable-memory = 0, '
        'builtin-battery = 1, compatible-app-variant = "MacFamily20,1"'
    )

    # Enable full encrypted compressed swap, disable aggressive iOS Jetsam reaper, and raise
    # desktop vnode/fsevents/socket-buffer ceilings in /defaults (stock iPadOS DT sets
    # kern.vm_compressor = 32 which otherwise overrides vm_compressor_mode=4 via TUNABLE_DT;
    # desktop macOS workloads also saturate 65,536 vnodes and 1,024 fsevents rapidly).
    defaults = root.resolve("/defaults")
    if defaults is not None:
        defaults.set_prop("kern.vm_compressor", struct.pack("<I", 4))
        defaults.set_prop("kern.swap_all_apps", struct.pack("<I", 1))
        defaults.set_prop("kern.memstat_reaper_enabled", struct.pack("<I", 0))
        defaults.set_prop("kern.max_task_pmem", struct.pack("<I", 0))
        defaults.set_prop("kern.maxvnodes", struct.pack("<I", 131072))
        defaults.set_prop("kern.maxkfsevents", struct.pack("<I", 4096))
        defaults.set_prop("kern.ipc.maxsockbuf", struct.pack("<I", 8388608))
        # Match real Apple Silicon macOS (j293ap) 16-bit ASID pool (default iPadOS 0x800 = 2048
        # clamps XNU max_tasks/pmap limits and increases TLB ASID churn under desktop process counts).
        defaults.set_prop("pmap-max-asids", struct.pack("<I", 16384))
        # Match real macOS /defaults: disable iOS USB/Accessory Transport Restricted Mode
        # (IOAccessoryManager reads /defaults/trm-enabled and locks out USB-C / Smart Connector /
        # Inductive port features without iOS SpringBoard TRM unlocks) and iOS HID Resource Manager,
        # and enable macOS USB mass-storage recovery workaround (read by IOUSBMassStorageDriver).
        defaults.set_prop("trm-enabled", struct.pack("<I", 0))
        defaults.set_prop("hidrm-enabled", struct.pack("<I", 0))
        defaults.set_prop("usb-storage-workaround", struct.pack("<I", 1))
        changes.append(
            "/defaults: kern.vm_compressor = 4, kern.swap_all_apps = 1, "
            "kern.memstat_reaper_enabled = 0, kern.max_task_pmem = 0, "
            "kern.maxvnodes = 131072, kern.maxkfsevents = 4096, kern.ipc.maxsockbuf = 8388608, "
            "pmap-max-asids = 16384, trm-enabled = 0, hidrm-enabled = 0, usb-storage-workaround = 1"
        )

    # Populate macOS SoC / CPU topology / DRAM identity so About This Mac,
    # machdep.cpu.brand_string, and System Information report real hardware values.
    root_compat = (root.get_prop("compatible").value if root.get_prop("compatible") else b"").lower()
    prod_model = (root.get_prop("model").value if root.get_prop("model") else b"").rstrip(b"\x00").decode("ascii", "replace")
    soc_info: tuple[str, int, int, str] | None = None
    if b"t8027" in root_compat or prod_model.startswith("iPad8,"):
        is_a12z = prod_model in ("iPad8,9", "iPad8,10", "iPad8,11", "iPad8,12")
        soc_info = ("Apple A12Z Bionic" if is_a12z else "Apple A12X Bionic", 4, 4, "LPDDR4X")
    elif b"t8020" in root_compat or prod_model.startswith("iPad11,"):
        soc_info = ("Apple A12 Bionic", 2, 4, "LPDDR4X")
    elif b"t8030" in root_compat or prod_model.startswith("iPad12,"):
        soc_info = ("Apple A13 Bionic", 2, 4, "LPDDR4X")
    if soc_info is not None:
        soc_name, p_cores, e_cores, dram_type = soc_info
        if product.get_prop("product-soc-name") is None:
            product.set_prop("product-soc-name", soc_name.encode("ascii") + b"\x00")
        cpus = root.resolve("/cpus")
        if cpus is not None:
            if cpus.get_prop("p-core-count") is None:
                cpus.set_prop("p-core-count", struct.pack("<I", p_cores))
            if cpus.get_prop("e-core-count") is None:
                cpus.set_prop("e-core-count", struct.pack("<I", e_cores))
        chosen_soc = root.resolve("/chosen")
        if chosen_soc is not None and chosen_soc.get_prop("dram-type") is None:
            chosen_soc.set_prop("dram-type", dram_type.encode("ascii") + b"\x00")
        changes.append(f'SoC identity: "{soc_name}" ({p_cores}P/{e_cores}E, {dram_type})')

    # Unlock macOS BrightnessControl (BCAppleBacklightBrtControl -setNits:error:) slider on /backlight.
    # Use `force-brightness-control` (never `dfr-brightness-control`, which triggers DFR entitlement checks).
    backlight = root.resolve("/backlight")
    if backlight is not None:
        backlight.set_prop("force-brightness-control", struct.pack("<I", 1))
        changes.append("/backlight/force-brightness-control = 1 (macOS brightness slider)")

    # PROLED XDR MacBook Pro (Mac17,11 k114cap / Mac17,12 k116sap) native touchscreen pairing:
    # macOS HSTouchHIDService.plugin searches up the IOService plane from AppleMultitouchDevice
    # for `service-display` (<AAPL,phandle> of /arm-io/disp0), reads `IOMFBUUID` from disp0, and
    # exposes `displayUUID` so SkyLight's WSHIDDisplayEventListener activates BKHIDDirectTouchEventProcessor.
    disp0 = root.resolve("/arm-io/disp0")
    disp0_ph = disp0.get_prop("AAPL,phandle") if disp0 is not None else None
    if disp0_ph is not None:
        mt_nodes: list[tuple[str, AdtNode]] = []

        def _find_mt(node: AdtNode, path: str = "") -> None:
            cur = f"{path}/{node.name}" if path else node.name
            if node.name == "multi-touch":
                mt_nodes.append((cur, node))
            for child in node.children:
                _find_mt(child, cur)

        arm_io = root.resolve("/arm-io")
        if arm_io is not None:
            _find_mt(arm_io, "")
        for mt_path, mt_node in mt_nodes:
            mt_node.set_prop("service-display", disp0_ph.value)
            mt_node.set_prop("hid-early-boot-options", struct.pack("<I", 1))
            ph_val = struct.unpack("<I", disp0_ph.value)[0]
            changes.append(
                f"{mt_path}: service-display = {ph_val:#x} (disp0 phandle -> PROLED XDR DirectTouch)"
            )

    chosen = root.resolve("/chosen")
    if chosen is None:
        raise LookupError("/chosen node missing in DeviceTree")
    chosen.set_prop("amfi-allows-trust-cache-load", struct.pack("<I", 1))
    chosen.set_prop("amfi-only-platform-code", struct.pack("<I", 0))
    chosen.set_prop("allow-whitelist-disable", struct.pack("<I", 1))
    changes.append("/chosen/amfi-allows-trust-cache-load = 1, amfi-only-platform-code = 0")

    if boot_uuid and not restore_ramdisk:
        # Expose System Volume UUID under /chosen/macos-boot-uuid (read by kernel patch
        # `bsd.kern_bootuuid`) AND /chosen/apfs-preboot-uuid (read natively by XNU's
        # _IOGetApfsPrebootUUID -> kern.apfsprebootuuid & kern.targetsystemvolgroupuuid)
        # WITHOUT setting /chosen/boot-uuid, which would override rd=disk1s8 and hang
        # bsd_init waiting for boot-uuid-media.
        uuid_upper = boot_uuid.upper()
        chosen.set_prop("macos-boot-uuid", uuid_upper.encode("ascii") + b"\x00")
        chosen.set_prop("apfs-preboot-uuid", uuid_upper.encode("ascii") + b"\x00")
        changes.append(f"/chosen/macos-boot-uuid = /chosen/apfs-preboot-uuid = {uuid_upper}")
    if boot_uuid and boot_manifest_hash:
        bop = f"/{boot_uuid}/boot/{boot_manifest_hash.upper()}"
        chosen.set_prop("boot-objects-path", bop.encode("ascii") + b"\x00")
        changes.append(f"/chosen/boot-objects-path = {bop}")

    asmb = chosen.ensure_child("asmb")
    asmb.set_prop("lp-sip0", struct.pack("<Q", 0x7EF))  # SIP disabled (bit 0x10 cleared)
    asmb.set_prop("lp-sip1", struct.pack("<Q", 1))      # CSR_ALLOW_UNAUTHENTICATED_ROOT (0x800) -> 0xfef total
    asmb.set_prop("lp-sip2", struct.pack("<I", 1))      # uint32: boot-arg filtering disabled (matches custom boot-args)
    asmb.set_prop("lp-sip3", struct.pack("<I", 1))      # uint32: CTRR/KTRR enforcement disabled (Permissive Security)
    asmb.set_prop("lp-smb1", struct.pack("<I", 1))      # uint32: Permissive Security (AppleImage4 & csrutil expect 4B!)
    changes.append("/chosen/asmb/lp-sip0=0x7ef, lp-sip1..3=1, lp-smb1=1 (Permissive, SIP disabled)")

    if enable_aop:
        aop_nub = root.resolve("/arm-io/aop/iop-aop-nub")
        if aop_nub is not None:
            before = len(aop_nub.props)
            aop_nub.props = [p for p in aop_nub.props if p.name != "disable-in-restore"]
            if len(aop_nub.props) != before:
                changes.append("/arm-io/aop/iop-aop-nub: removed disable-in-restore (opt-in AOP)")

    if enable_macaudio:
        # Mark raw IOAudio2 audio-data endpoints private so HALS_IOA2Manager skips them and
        # MacAudio.driver wraps Speaker / Digital Mic via GenericDSPDatabase.plist (volume + DSP).
        def _mark_audio_private(node) -> int:
            cnt = 0
            for p in node.props:
                if p.name == "device_type" and p.value == b"audio-data\x00":
                    node.set_prop("private", struct.pack("<I", 1))
                    cnt += 1
                    break
            for ch in node.children:
                cnt += _mark_audio_private(ch)
            return cnt

        arm_io = root.resolve("/arm-io")
        if arm_io is not None:
            n_priv = _mark_audio_private(arm_io)
            changes.append(f"/arm-io/**/audio-data: marked {n_priv} node(s) private=1 (opt-in MacAudio DSP)")

    fstab = root.resolve("/filesystems/fstab")
    if fstab is not None:
        if restore_ramdisk:
            # rd=md0 installer: no macOS volume exists yet, so there is no system_spec/data_spec
            # to point at. Keep the stock RestoreRamDisk fstab untouched.
            pass
        elif single_volume:
            # In single-volume layout, strip iPadOS secondary fstab entries that would try to mount
            # native iPadOS Data/xART/Preboot/Hardware volumes onto our macOS root!
            kept = []
            for entry in fstab.children:
                if entry.name == "system-vol":
                    entry.set_prop("vol.fs_type", b"rw\x00")
                    entry.set_prop("vol.fs_mntopts", b"\x00")  # allow suid!
                    if system_spec:
                        entry.set_prop("vol.fs_spec", system_spec.encode("ascii") + b"\x00")
                    kept.append(entry)
            fstab.children = kept
            changes.append(
                f"/filesystems/fstab pruned to single rw system-vol (suid allowed, spec={system_spec})"
            )
            # Prune /arm-io/sep/iop-sep-nub/xART and disable sepfw-load-at-boot so macOS
            # launchd's `data-protection` boot task (`init_data_protection` / `seputil`) exits 0
            # cleanly instead of panicking over missing Mac-only `/System/Volumes/xarts/<UUID>.gl`
            # or `/System/Volumes/iSCPreboot/SFR/current/sep-firmware.img4`.
            sep_nub = root.resolve("/arm-io/sep/iop-sep-nub")
            if sep_nub is not None:
                before = len(sep_nub.children)
                sep_nub.children = [c for c in sep_nub.children if c.name != "xART"]
                if len(sep_nub.children) != before:
                    changes.append(
                        "/arm-io/sep/iop-sep-nub/xART pruned (skip macOS gigalocker init)"
                    )
            chosen.set_prop("sepfw-load-at-boot", struct.pack("<I", 0))
            chosen.set_prop("protected-data-access", struct.pack("<I", 0))
            changes.append(
                "/chosen/sepfw-load-at-boot = 0, protected-data-access = 0 (skip Mac iSCPreboot SEP reload)"
            )
        else:
            if not system_spec or not data_spec:
                raise ValueError(
                    "Split-volume layout requires explicit system_spec and data_spec "
                    "to prevent mounting stock iPadOS System/Data volumes by role"
                )
            # Keep only explicitly targeted macOS volumes (never mount stock iPadOS
            # xART, Update, Hardware, or Preboot unless an explicit preboot_spec is given).
            kept = []
            for entry in fstab.children:
                if entry.name == "system-vol":
                    fs_type = "rw" if rw_system else "ro"
                    entry.set_prop("vol.fs_spec", system_spec.encode("ascii") + b"\x00")
                    entry.set_prop("vol.fs_file", b"/\x00")
                    entry.set_prop("vol.fs_type", fs_type.encode("ascii") + b"\x00")
                    entry.set_prop("vol.fs_mntopts", b"\x00")
                    kept.append(entry)
                    changes.append(f"/filesystems/fstab/system-vol -> / ({fs_type}, spec={system_spec})")
                elif entry.name == "data-vol":
                    entry.set_prop("vol.fs_spec", data_spec.encode("ascii") + b"\x00")
                    entry.set_prop("vol.fs_file", b"/System/Volumes/Data\x00")
                    entry.set_prop("vol.fs_type", b"rw\x00")
                    entry.set_prop("vol.fs_mntopts", b"nodev,nobrowse\x00")
                    kept.append(entry)
                    changes.append(f"/filesystems/fstab/data-vol -> /System/Volumes/Data (rw, spec={data_spec})")
                elif entry.name == "preboot-vol" and preboot_spec:
                    entry.set_prop("vol.fs_spec", preboot_spec.encode("ascii") + b"\x00")
                    entry.set_prop("vol.fs_file", b"/System/Volumes/Preboot\x00")
                    entry.set_prop("vol.fs_type", b"rw\x00")
                    entry.set_prop("vol.fs_mntopts", b"nosuid,nodev,nobrowse\x00")
                    kept.append(entry)
                    changes.append(f"/filesystems/fstab/preboot-vol -> /System/Volumes/Preboot (rw, spec={preboot_spec})")
            fstab.children = kept
            if vm_spec:
                vm_node = fstab.ensure_child("vm-vol")
                vm_node.set_prop("vol.fs_spec", vm_spec.encode("ascii") + b"\x00")
                vm_node.set_prop("vol.fs_file", b"/System/Volumes/VM\x00")
                vm_node.set_prop("vol.fs_type", b"rw\x00")
                vm_node.set_prop("vol.fs_mntopts", b"noexec,noatime,nobrowse\x00")
                vm_node.set_prop("vol.fs_role", struct.pack("<I", 0x8))
                vm_node.set_prop("vol.fs_name", b"VM\x00")
                changes.append(f"/filesystems/fstab/vm-vol -> /System/Volumes/VM (rw, spec={vm_spec})")
            # Still prune xART/SEP auto-boot until iSCPreboot/gigalocker support is implemented
            sep_nub = root.resolve("/arm-io/sep/iop-sep-nub")
            if sep_nub is not None:
                sep_nub.children = [c for c in sep_nub.children if c.name != "xART"]
            chosen.set_prop("sepfw-load-at-boot", struct.pack("<I", 0))
            chosen.set_prop("protected-data-access", struct.pack("<I", 0))

    out_bytes = serialize_adt(root)
    # Re-parse to guarantee structural validity
    parse_adt(out_bytes)
    Path(out_path).write_bytes(out_bytes)
    return changes
