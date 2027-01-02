#!/usr/bin/env python3
"""patch_media_configs.py - Generate and stage the board's audio DSP, camera, and
magnetic connector configs onto a staged macOS rootfs from an iPadOS
System volume (zero Apple binaries stored in repo).

Usage:
    python3 tools/patch_media_configs.py \\
        --target <macos_rootfs> \\
        --ipad-root <ipados_system_mount> \\
        [--board j320 --board-root <files_of_the_board's_own_ipados>] \\
        [--transplanted-dir <scratch_transplanted_dir>]

--ipad-root is the A12Z system volume the rootfs transplants come from. It holds
the tuning of the A12Z boards only, so for every other board --board-root names
the files scripts/fetch-firmware.sh took from the iPadOS release of that board.
"""

from __future__ import annotations

import argparse
import os
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path


def _replace_exact(text: str, old: str, new: str, label: str) -> str:
    if old not in text:
        raise RuntimeError(f"[{label}] expected anchor not found:\n{old!r}")
    return text.replace(old, new, 1)


def _sub_exact(text: str, pattern: str, repl: str, label: str) -> str:
    """Like _replace_exact for an anchor whose box or format name depends on the board."""
    out, n = re.subn(pattern, repl, text, flags=re.M)
    if n != 1:
        raise RuntimeError(f"[{label}] expected one match, found {n}:\n{pattern!r}")
    return out


def _board_dir(board: str) -> str:
    """Name of a board's directory on iPadOS: j417 -> J417, j320x -> J320x (small x)."""
    return board[:1].upper() + board[1:].lower()


def _generate_speaker_dspg(src_text: str) -> str:
    """Adapt an iPadOS quad-speaker DSPGraph for macOS MacAudio.driver.

    A12Z (J417/J420) protects tweeters and woofers in one AUSpeakerProtectionV3
    with 16 telemetry channels. A12X (J317/J320 and siblings) has one box each,
    feeds the 8 telemetry channels to the woofer box only, and joins both at the
    output.
    """
    out = src_text
    out = _replace_exact(out, "in inTelemetry\nout out\n", "in telemetry\nout out\nout ref\n", "speaker:io")
    out = _replace_exact(
        out,
        "box InputNonFiniteProtection nfnp 1 1\n",
        "box InputNonFiniteProtection nfnp 1 1\nbox Gain dbgn 1 1\n",
        "speaker:gain",
    )
    out = _replace_exact(
        out,
        "box AURotationShading ( aufx rosh appl ) 1 1\n",
        "box stereoSplit split 1 2\n"
        "box LeftBalance dbgn 1 1\n"
        "box RightBalance dbgn 1 1\n"
        "box stereoJoin join 2 1\n"
        "box AURotationShading ( aufx rosh appl ) 1 1\n"
        "box Ramp dbgn 1 1\n",
        "speaker:rosh",
    )
    out = _replace_exact(
        out,
        "wire ( AUTonemeister_2 0 ) ( AURotationShading 0 ) inputFormatFixedChannelCount2\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterHF 0 ) outputFormatFixedChannelCount4\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterLF 0 ) outputFormatFixedChannelCount4\n",
        "wire ( AUTonemeister_2 0 ) ( ref 0 ) inputFormatFixedChannelCount2\n"
        "wire ( AUTonemeister_2 0 ) ( Gain 0 ) inputFormatFixedChannelCount2\n"
        "wire ( Gain 0 ) ( stereoSplit 0 ) inputFormatFixedChannelCount2\n"
        "wire ( stereoSplit 0 ) ( LeftBalance 0 ) outputFormatFixedChannelCount1\n"
        "wire ( stereoSplit 1 ) ( RightBalance 0 ) outputFormatFixedChannelCount1\n"
        "wire ( LeftBalance 0 ) ( stereoJoin 0 ) outputFormatFixedChannelCount1\n"
        "wire ( RightBalance 0 ) ( stereoJoin 1 ) outputFormatFixedChannelCount1\n"
        "wire ( stereoJoin 0 ) ( AURotationShading 0 ) inputFormatFixedChannelCount2\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterHF 0 ) outputFormatFixedChannelCount4\n"
        "wire ( AURotationShading 0 ) ( AUToneMeisterLF 0 ) outputFormatFixedChannelCount4\n",
        "speaker:wire_rosh",
    )
    out = _sub_exact(
        out,
        r"^wire \( inTelemetry 0 \) (\( \w+ 1 \) inputTelemetryFormatFixedChannelCount\d+Interleaved)$",
        r"wire ( telemetry 0 ) \1",
        "speaker:telemetry",
    )
    out = _sub_exact(
        out,
        r"^wire (\( \w+ 0 \)) \( out 0 \) outputFormatFixedChannelCount8$",
        r"wire \1 ( Ramp 0 ) outputFormatFixedChannelCount8\n"
        r"wire ( Ramp 0 ) ( out 0 ) outputFormatFixedChannelCount8",
        "speaker:ramp",
    )
    out = _replace_exact(
        out,
        "param oren 0\nwireGraphParam oren (AURotationShading 0 0 0)\n",
        "param oren 3\nwireGraphParam oren (AURotationShading 0 0 0)\n",
        "speaker:oren",
    )
    # Note: intentionally do NOT wire mvsc -> AUVariableEQV2 5 (causes double
    # attenuation alongside mvol -> Gain so 90% sounds far too quiet).
    # The A12X graphs do not end in a newline, so make sure there is one.
    out = (
        out.rstrip("\n") + "\n\n"
        "; MacAudio standard graph-level volume/mute/balance/ramp parameters\n"
        "param mvol 0\n"
        "wireGraphParam mvol (Gain 0 0 0)\n"
        "param mmut 0\n"
        "wireGraphParam mmut (Gain 1 0 0)\n"
        "param mvsc 1\n"
        "param lbal 0\n"
        "wireGraphParam lbal (LeftBalance 0 0 0)\n"
        "param rbal 0\n"
        "wireGraphParam rbal (RightBalance 0 0 0)\n"
        "param rpss 0\n"
        "wireGraphParam rpss (Ramp 1 0 0)\n"
    )
    return out


def _generate_mic_dspg(src_text: str) -> str:
    """Adapt an iPadOS beam-mic DSPGraph for macOS MacAudio.driver (channels [3, 4]).

    The pair [3, 4] of the 5 channels, beam index 1, is what iPadOS selects on
    A12Z and A12X alike (Tunings/<board>/VAD/graph_configurations.plist).
    """
    out = src_text
    out = _replace_exact(
        out,
        "box AUChannelSelector (aufx clsl appl) 1 1\n",
        "box micSplit split 1 5\n"
        "box micJoin join 2 1\n"
        "box dead0 dead 1 0\n"
        "box dead1 dead 1 0\n"
        "box dead2 dead 1 0\n",
        "mic:split",
    )
    out = _replace_exact(
        out,
        "box AUAGCV2 (aufx agc2 appl) 1 1\n",
        "",
        "mic:drop_agc2_box",
    )
    out = _replace_exact(
        out,
        "box AUControlFreak (aufx cfrk appl) 1 1\n",
        "box AUControlFreak (aufx cfrk appl) 1 1\nbox Gain dbgn 1 1\n",
        "mic:gain",
    )
    out = _replace_exact(
        out,
        "format inputFormatFixedChannelCount5 (44100 5)\n"
        "format outputFormatFixedChannelCount2 (44100 2)\n"
        "format outputFormatFixedChannelCount1 (44100 1)\n",
        "format inputFormatFixedChannelCount5 ([fs] 5)\n"
        "format outputFormatFixedChannelCount2 ([fs] 2)\n"
        "format outputFormatFixedChannelCount1 ([fs] 1)\n",
        "mic:formats",
    )
    # Unused split outputs MUST be wired to dead boxes, or DSPGraph throws
    # 'unc!'/'cfg!' and coreaudiod segfaults in ASDDSPStreamHelper::readInput.
    out = _replace_exact(
        out,
        "wire (in 0) (AUChannelSelector 0) inputFormatFixedChannelCount5\n"
        "wire (AUChannelSelector 0) (AUMicSense 0) outputFormatFixedChannelCount2\n",
        "wire (in 0) (micSplit 0) inputFormatFixedChannelCount5\n"
        "wire (micSplit 0) (dead0 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 1) (dead1 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 2) (dead2 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 3) (micJoin 0) outputFormatFixedChannelCount1\n"
        "wire (micSplit 4) (micJoin 1) outputFormatFixedChannelCount1\n"
        "wire (micJoin 0) (AUMicSense 0) outputFormatFixedChannelCount2\n",
        "mic:wires",
    )
    out = _sub_exact(
        out,
        r"^wire \(AUVariableEQV2 0\) \(AUAGCV2 0\) outputFormatFixedChannelCount1\n"
        r"wire \(AUAGCV2 0\) (\(\w+ 0\) outputFormatFixedChannelCount1)$",
        r"wire (AUVariableEQV2 0) \1",
        "mic:drop_agc2_wire",
    )
    out = _replace_exact(
        out,
        "wire (AUControlFreak 0) (out 0) outputFormatFixedChannelCount1\n",
        "wire (AUControlFreak 0) (Gain 0) outputFormatFixedChannelCount1\n"
        "wire (Gain 0) (out 0) outputFormatFixedChannelCount1\n",
        "mic:out",
    )
    out = _replace_exact(
        out,
        "property chsl in\nwireGraphProperty chsl ( AUChannelSelector slcm 0 0 )\n",
        "",
        "mic:chsl",
    )
    out = _replace_exact(
        out,
        "param bidx 0\nwireGraphParam bidx (AUBeam2 0 0 0)\n",
        "param bidx 1\n"
        "wireGraphParam bidx (AUBeam2 0 0 0)\n\n"
        "; MacAudio standard mic volume/mute parameters\n"
        "param mvol 0\n"
        "wireGraphParam mvol (Gain 0 0 0)\n"
        "param mmut 0\n"
        "wireGraphParam mmut (Gain 1 0 0)\n"
        "param gmco 0\n",
        "mic:params",
    )
    return out


def _patch_macaudio_no_tail_echo(target: Path, transplanted_dir: Path | None) -> None:
    """Disable MacAudio's 500ms DelayedStopIO on Built-in Speaker/Headphone.

    On iPadOS, AppleARMIISAudio (Speaker) uses a 15,840-frame (330 ms @ 48 kHz)
    DMA ring buffer while MacAudio's performStopIO only writes 50 ms of zeros
    (writeZerosToMixMilliseconds: 50) and then postpones StopIO for ~512 ms
    (setDelayedStopIO: YES). The hardware DMA therefore wraps the 330 ms ring
    buffer and echoes/repeats the tail of short sound effects before stopping.
    Switching setDelayedStopIO: 1 -> 0 stops the amp cleanly within ~34 ms
    (strictly inside the 50 ms zeroed window), eliminating tail echoes.
    """
    ma_path = target / "System/Library/Audio/Plug-Ins/HAL/MacAudio.driver/Contents/MacOS/MacAudio"
    if not ma_path.is_file():
        return
    # Remove any legacy .orig inside the bundle (codesign --strict rejects stray Mach-Os).
    legacy_orig = ma_path.with_suffix(".orig")
    if legacy_orig.exists():
        shutil.copy(legacy_orig, ma_path)
        legacy_orig.unlink()
    data = bytearray(ma_path.read_bytes())

    slices: list[tuple[int, int]] = []
    if struct.unpack_from(">I", data, 0)[0] == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", data, 4)[0]
        for i in range(nfat):
            ct, _cs, foff, fsz, _ = struct.unpack_from(">IIIII", data, 8 + i * 20)
            if ct == 0x0100000C:  # CPU_TYPE_ARM64
                slices.append((foff, fsz))
    else:
        slices.append((0, len(data)))

    patched = 0
    for s_off, s_sz in slices:
        sb = data[s_off : s_off + s_sz]
        if struct.unpack_from("<I", sb, 0)[0] != 0xFEEDFACF:
            continue
        ncmds = struct.unpack_from("<I", sb, 16)[0]
        pos = 32
        sects: dict[str, tuple[int, int, int]] = {}
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from("<II", sb, pos)
            if cmd == 0x19:  # LC_SEGMENT_64
                nsects = struct.unpack_from("<I", sb, pos + 64)[0]
                sp = pos + 72
                for _ in range(nsects):
                    sname = sb[sp : sp + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                    addr, size, foff = struct.unpack_from("<QQI", sb, sp + 32)
                    sects[sname] = (addr, size, foff)
                    sp += 80
            pos += csz
        if not all(k in sects for k in ("__objc_methname", "__objc_selrefs", "__objc_stubs", "__text")):
            continue
        mn_va, mn_sz, mn_off = sects["__objc_methname"]
        sr_va, sr_sz, sr_off = sects["__objc_selrefs"]
        os_va, os_sz, os_off = sects["__objc_stubs"]
        t_va, t_sz, t_off = sects["__text"]

        idx = sb[mn_off : mn_off + mn_sz].find(b"setDelayedStopIO:\x00")
        if idx < 0:
            continue
        sel_va = mn_va + idx
        sr_hit = None
        for o in range(0, sr_sz, 8):
            if (struct.unpack_from("<Q", sb, sr_off + o)[0] & 0xFFFFFFFF) == sel_va:
                sr_hit = sr_va + o
                break
        if sr_hit is None:
            continue
        delay_stub = None
        for o in range(0, os_sz, 32):
            pc = os_va + o
            w0, w1 = struct.unpack_from("<II", sb, os_off + o)
            if (w0 & 0x9F000000) == 0x90000000 and (w1 & 0xFFC00000) == 0xF9400000:
                imm = (((w0 >> 5) & 0x7FFFF) << 2) | ((w0 >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                page = (pc & ~0xFFF) + (imm << 12)
                lo = ((w1 >> 10) & 0xFFF) * 8
                if page + lo == sr_hit:
                    delay_stub = pc
                    break
        if delay_stub is None:
            continue
        for o in range(4, t_sz, 4):
            w = struct.unpack_from("<I", sb, t_off + o)[0]
            if (w & 0xFC000000) == 0x94000000:
                imm26 = w & 0x03FFFFFF
                if imm26 & (1 << 25):
                    imm26 -= 1 << 26
                if t_va + o + imm26 * 4 == delay_stub:
                    prev = struct.unpack_from("<I", sb, t_off + o - 4)[0]
                    if prev == 0x52800022:  # mov w2, #1
                        struct.pack_into("<I", data, s_off + t_off + o - 4, 0x52800002)  # mov w2, #0
                        patched += 1

    if patched == 0:
        if transplanted_dir is not None and ma_path.is_file():
            transplanted_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy(ma_path, transplanted_dir / "MacAudio")
        print("[audio] OK: MacAudio setDelayedStopIO: already patched (0 sites remaining)")
        return

    drv_dir = ma_path.parent.parent.parent  # MacAudio.driver
    with tempfile.TemporaryDirectory() as td:
        ent = Path(td) / "ent.plist"
        res = subprocess.run(["codesign", "-d", "--entitlements", ":-", str(ma_path)], capture_output=True)
        ma_path.write_bytes(data)
        os.chmod(ma_path, 0o755)
        cs_cmd = ["codesign", "-f", "-s", "-", "--timestamp=none", "-i", "com.apple.audio.MacAudio"]
        xml_idx = res.stdout.find(b"<?xml")
        if res.returncode == 0 and xml_idx >= 0:
            ent.write_bytes(res.stdout[xml_idx:])
            cs_cmd += ["--entitlements", str(ent)]
        cs_cmd.append(str(drv_dir))
        # CodeResources is hard linked with thousands of other bundles in macOS (kept
        # by rsync -H), and codesign writes it in place. Give this bundle its own file.
        (drv_dir / "Contents/_CodeSignature/CodeResources").unlink(missing_ok=True)
        subprocess.run(cs_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if transplanted_dir is not None:
            transplanted_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy(ma_path, transplanted_dir / "MacAudio")
    print(f"[audio] OK: patched MacAudio setDelayedStopIO: 1 -> 0 ({patched} sites, eliminates tail echo)")


def stage_audio(
    target: Path,
    ipad_root: Path,
    transplanted_dir: Path | None = None,
    board: str = "j417",
) -> None:
    """Stage the speaker/mic tuning found under `ipad_root`, the board's own iPadOS files."""
    # Resolve exact board tuning first, then Wi-Fi sibling (e.g. J421 -> J420 for 12.9", J418 -> J417 for 11")
    sibling_map = {
        "J418": "J417", "J421": "J420",
        "J318": "J317", "J318x": "J317x", "J321": "J320", "J321x": "J320x",
        "J211": "J210", "J218": "J217", "J172a": "J171a", "J182": "J181",
    }
    raw_up = _board_dir(board)
    bd_up = raw_up
    for cand in (raw_up, sibling_map.get(raw_up, ""), "J417"):
        if cand and (ipad_root / f"Library/Audio/Tunings/{cand}/VAD").is_dir():
            bd_up = cand
            break
    ipad_vad = ipad_root / f"Library/Audio/Tunings/{bd_up}/VAD"
    dst_bd = target / f"System/Library/Audio/Tunings/{bd_up}"
    dst_vad = dst_bd / "VAD"
    if not ipad_vad.is_dir():
        print(f"[audio] WARN: {ipad_vad} not found, skipping {bd_up} DSP tuning stage")
        return

    spk_matches = sorted(ipad_vad.glob("*_speaker_general.dspg"))
    mic_matches = sorted(ipad_vad.glob("*_beam_mic_general.dspg"))
    if not spk_matches or not mic_matches:
        print(f"[audio] WARN: missing speaker/mic general .dspg in {ipad_vad}, skipping")
        return
    spk_pfx = spk_matches[0].name.removesuffix("_speaker_general.dspg")
    mic_pfx = mic_matches[0].name.removesuffix("_beam_mic_general.dspg")

    dst_bd.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["rsync", "-aH", str(ipad_root / f"Library/Audio/Tunings/{bd_up}") + "/", str(dst_bd) + "/"],
        check=True,
    )

    ir_dir = ipad_root / f"System/Library/Audio/Tunings/IRs/{bd_up}"
    if ir_dir.is_dir():
        for ir_src in sorted(ir_dir.glob("*.ir")):
            ir_dst = target / f"System/Library/Audio/Tunings/IRs/{bd_up}/{ir_src.name}"
            ir_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ir_src, ir_dst)

    spk_src = spk_matches[0].read_text(encoding="utf-8")
    try:
        spk_mac = _generate_speaker_dspg(spk_src)
    except Exception as _e:
        if bd_up.upper() not in ("J217", "J218"):
            raise
        print(f"[audio] WARN: {bd_up} speaker DSPG anchor mismatch ({_e}); staging original speaker DSPG unmodified")
        spk_mac = spk_src
    (dst_vad / f"{spk_pfx}_speaker_general_mac.dspg").write_text(
        spk_mac, encoding="utf-8"
    )

    mic_src = mic_matches[0].read_text(encoding="utf-8")
    try:
        mic_mac = _generate_mic_dspg(mic_src)
    except Exception as _e:
        if bd_up.upper() not in ("J217", "J218"):
            raise
        print(f"[audio] WARN: {bd_up} mic DSPG anchor mismatch ({_e}); staging original mic DSPG unmodified")
        mic_mac = mic_src
    (dst_vad / f"{mic_pfx}_beam_mic_general_mac.dspg").write_text(
        mic_mac, encoding="utf-8"
    )

    gdb_path = target / "System/Library/Audio/Tunings/GenericDSPDatabase.plist"
    if gdb_path.is_file():
        orig = gdb_path.with_suffix(".plist.orig")
        if not orig.exists():
            shutil.copy(gdb_path, orig)
        with orig.open("rb") as f:
            db = plistlib.load(f)

        generic = db.setdefault("Generic", {})
        mics = generic.setdefault("Built-in Microphone", {})
        for name in (
            "48k - Dictation",
            "48k - General",
            "48k - Measurement",
            "48k - Movie",
            "48k - Telephony",
            "48k - Voice",
        ):
            entry = mics.get(name)
            if not entry:
                continue
            hw = entry["Input"][0]["Hardware"]
            hw[0]["Path"] = f"{bd_up}/VAD/{mic_pfx}_beam_mic_general_mac.dspg"
            hw[1:] = [
                {"Path": f"{bd_up}/VAD/{mic_pfx}_beam_mic_general.austrip", "Type": "AUStrip"},
                {"Path": f"{bd_up}/VAD/{mic_pfx}_beam_mic_general.propstrip", "Type": "PropertyStrip"},
            ]

        speakers = generic.setdefault("Built-in Speaker", {})
        speakers["48k - General - 8Ch"] = {
            "DSPDeviceProperties": [
                {"Selector": "cdes", "Value": {"kind": 0}},
                {"Selector": "hwch", "Value": 8},
            ],
            "Output": [
                {
                    "Hardware": [
                        {"Path": f"{bd_up}/VAD/{spk_pfx}_speaker_general_mac.dspg", "Type": "DSPGraph"},
                        {"Path": f"{bd_up}/VAD/{spk_pfx}_speaker_general.austrip", "Type": "AUStrip"},
                        {"Path": f"{bd_up}/VAD/{spk_pfx}_speaker_general.propstrip", "Type": "PropertyStrip"},
                    ]
                }
            ],
            "UnderlyingDeviceProperties": [{"Selector": "nsrt", "Value": 48000}],
        }

        with gdb_path.open("wb") as f:
            plistlib.dump(db, f, fmt=plistlib.FMT_BINARY)
    _patch_macaudio_no_tail_echo(target, transplanted_dir)
    print(f"[audio] OK: staged {bd_up} ({spk_pfx}) speaker/mic DSP graphs + GenericDSPDatabase.plist")


def stage_camera(
    target: Path,
    ipad_root: Path,
    transplanted_dir: Path | None,
    board: str = "j417",
    board_root: Path | None = None,
) -> None:
    res_dir = target / "System/Library/PrivateFrameworks/CMCapture.framework/Versions/A/Resources"
    # 4:3-only formats (1920x1440 default) so apps like Photo Booth do not
    # pick 1920x1080 and crop the 4:3 iPad Pro sensors.
    cmio_plist = {
        "StreamFormats": [
            {
                "width": w,
                "height": h,
                "minFrameRate": 15,
                "maxFrameRate": 30,
                "pixelFormat": 875704438,  # '420v'
                "skipForModelTypes": [],
                "supportedDeviceTypes": [0],
                "supportsCenterStage": False,
                **({"defaultActiveFormat": True} if is_def else {}),
            }
            for w, h, is_def in (
                (640, 480, False),
                (1280, 960, False),
                (1440, 1080, False),
                (1920, 1440, True),
            )
        ],
        "SupportedDeviceTypes": [
            {
                "deviceType": 0,
                "skipForModelTypes": [],
                "SupportedStreamTypes": [{"streamType": 0}],
            }
        ],
    }

    staged_cam_boards: list[str] = []
    cam_board = _board_dir(board)
    cam_candidates = list(dict.fromkeys([cam_board, "J417", "J418", "J420", "J421"]))
    for bd_up in cam_candidates:
        cam_root = board_root if board_root is not None and bd_up == cam_board else ipad_root
        ipad_bd = cam_root / f"System/Library/PrivateFrameworks/CMCapture.framework/{bd_up}"
        if not ipad_bd.is_dir():
            continue
        dst_bd = res_dir / bd_up
        dst_bd.mkdir(parents=True, exist_ok=True)
        for fn in ("AVCaptureSession.plist", "CameraSetup.plist"):
            src = ipad_bd / fn
            if src.is_file():
                shutil.copy(src, dst_bd / fn)
        ap_link = res_dir / f"{bd_up}AP"
        if ap_link.is_symlink() or ap_link.exists():
            ap_link.unlink()
        ap_link.symlink_to(bd_up)
        with (dst_bd / "CMIOCaptureSession.plist").open("wb") as f:
            plistlib.dump(cmio_plist, f, fmt=plistlib.FMT_XML)
        staged_cam_boards.append(bd_up)
        afpp_src = cam_root / f"System/Library/Isp/afpp/{bd_up.lower()}/ispane.afpp"
        if afpp_src.is_file():
            afpp_dst = target / f"System/Library/Isp/afpp/{bd_up.lower()}/ispane.afpp"
            afpp_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(afpp_src, afpp_dst)
    if not staged_cam_boards:
        print(f"[camera] WARN: no CMCapture board plists found under {ipad_root}")

    # Patch com.apple.cmio.registerassistantservice (arm64e slice):
    # -[RegisterAssistantServer _launchdJobForCameraCaptureDShouldBeDisabled]
    # checks FigCapturePlatformIdentifier() > 9 (A12-family returns 5).
    reg_path = (
        target
        / "System/Library/Frameworks/CoreMediaIO.framework/Versions/A/Resources/com.apple.cmio.registerassistantservice"
    )
    if reg_path.is_file():
        legacy_orig = reg_path.with_name(reg_path.name + ".orig")
        if legacy_orig.exists():
            shutil.copy(legacy_orig, reg_path)
            legacy_orig.unlink()
        with tempfile.TemporaryDirectory(prefix="cmio_reg_") as td:
            td_p = Path(td)
            thin = td_p / "reg_arm64e"
            ent = td_p / "ent.plist"
            info = subprocess.check_output(["lipo", "-info", str(reg_path)], text=True)
            if "Non-fat" in info:
                shutil.copy(reg_path, thin)
            else:
                subprocess.run(["lipo", "-thin", "arm64e", str(reg_path), "-output", str(thin)], check=True)
            buf = bytearray(thin.read_bytes())
            # Dynamically locate `cmp w0, #0x9; b.gt <target>` following the
            # "FigCapturePlatformIdentifier" dlsym/blraaz call in the arm64e slice.
            otool_bin = "/usr/bin/otool" if Path("/usr/bin/otool").is_file() else "otool"
            dis = subprocess.check_output([otool_bin, "-tV", str(thin)], text=True).splitlines()
            patch_va: int | None = None
            seen_fig = False
            for idx, line in enumerate(dis):
                if '"FigCapturePlatformIdentifier"' in line:
                    seen_fig = True
                    continue
                if seen_fig and "\tcmp\tw0, #0x9" in line and idx + 1 < len(dis):
                    nxt = dis[idx + 1]
                    if "\tb.gt\t" in nxt or "\tb\t" in nxt:
                        patch_va = int(nxt.split("\t", 1)[0].strip(), 16)
                        break
            if patch_va is None:
                raise RuntimeError(
                    f"[camera] could not locate FigCapturePlatformIdentifier `cmp w0, #9; b.gt` in {reg_path.name}"
                )
            # Map __TEXT VM address to file offset via Mach-O header (__TEXT vmaddr is 0x100000000).
            off = patch_va - 0x100000000
            insn = struct.unpack_from("<I", buf, off)[0]
            if (insn & 0xFF00001F) == 0x5400000C:  # b.gt <imm19>
                imm19 = (insn >> 5) & 0x7FFFF
                if imm19 & (1 << 18):
                    imm19 -= 1 << 19
                new_insn = 0x14000000 | (imm19 & 0x03FFFFFF)  # unconditional b <same target>
                struct.pack_into("<I", buf, off, new_insn)
            elif (insn & 0xFC000000) != 0x14000000:
                raise RuntimeError(
                    f"[camera] unexpected instruction at {hex(off)} in {reg_path.name}: {hex(insn)} "
                    "(expected b.gt or b)"
                )
            thin.write_bytes(buf)
            res = subprocess.run(
                ["codesign", "-d", "--entitlements", ":-", str(reg_path)],
                capture_output=True,
            )
            cs_cmd = ["codesign", "-f", "-s", "-", "--timestamp=none"]
            xml_idx = res.stdout.find(b"<?xml")
            if res.returncode == 0 and xml_idx >= 0:
                ent.write_bytes(res.stdout[xml_idx:])
                cs_cmd += ["--entitlements", str(ent)]
            cs_cmd.append(str(thin))
            subprocess.run(cs_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            shutil.copy(thin, reg_path)
            os.chmod(reg_path, 0o755)
            if transplanted_dir is not None:
                transplanted_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy(thin, transplanted_dir / reg_path.name)
    print(f"[camera] OK: staged CMCapture plists ({','.join(staged_cam_boards) or 'none'}), ispane.afpp, and patched registerassistantservice")


def stage_mconnector(target: Path, ipad_root: Path) -> None:
    mc_dir = ipad_root / "usr/standalone/firmware/mconnector"
    staged_afus: list[str] = []
    if mc_dir.is_dir():
        dst_mc = target / "usr/standalone/firmware/mconnector"
        dst_mc.mkdir(parents=True, exist_ok=True)
        for afu_src in sorted(mc_dir.glob("*.afu")):
            if afu_src.is_file():
                shutil.copy(afu_src, dst_mc / afu_src.name)
                staged_afus.append(afu_src.name)

    ipad_plist = (
        ipad_root
        / "System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/XPCServices/StandaloneHIDAudService.xpc/Info.plist"
    )
    mac_plist = (
        target
        / "System/Library/PrivateFrameworks/MobileAccessoryUpdater.framework/XPCServices/StandaloneHIDAudService.xpc/Contents/Info.plist"
    )
    if ipad_plist.is_file() and mac_plist.is_file():
        legacy_orig = mac_plist.with_suffix(".plist.orig")
        if legacy_orig.exists():
            shutil.copy(legacy_orig, mac_plist)
            legacy_orig.unlink()
        with ipad_plist.open("rb") as f:
            ipl = plistlib.load(f)
        with mac_plist.open("rb") as f:
            mpl = plistlib.load(f)
        dev_cls = "com.apple.mau.plugin.standalonehiddevice.magnetic.connector"
        entry = next(
            (
                d
                for d in ipl.get("MobileAccessoryUpdaterProperties", {}).get("MatchingDevices", [])
                if d.get("DeviceClass") == dev_cls
            ),
            None,
        )
        if entry is not None:
            mdevs = mpl.setdefault("MobileAccessoryUpdaterProperties", {}).setdefault("MatchingDevices", [])
            if not any(d.get("DeviceClass") == dev_cls for d in mdevs):
                mdevs.append(entry)
                with mac_plist.open("wb") as f:
                    plistlib.dump(mpl, f, fmt=plistlib.FMT_BINARY)
    print(f"[mconnector] OK: staged {', '.join(staged_afus) or 'none'} and StandaloneHIDAudService matching entry")


def main() -> None:
    ap = argparse.ArgumentParser(description="Stage board audio/camera/mconnector configs onto macOS rootfs")
    ap.add_argument("--target", required=True, type=Path, help="Staged macOS rootfs mountpoint/directory")
    ap.add_argument("--ipad-root", required=True, type=Path, help="iPadOS System volume mountpoint/directory")
    ap.add_argument(
        "--board-root",
        type=Path,
        default=None,
        help="Files of the board's own iPadOS release (default: --ipad-root, right for the A12Z boards)",
    )
    ap.add_argument("--transplanted-dir", type=Path, default=None, help="Optional dir for TrustCache binaries")
    ap.add_argument("--board", default="j417", help="Target board identifier (e.g. j417, j420, j320)")
    args = ap.parse_args()
    board_root = args.board_root or args.ipad_root

    stage_audio(args.target, board_root, args.transplanted_dir, board=args.board)
    stage_camera(args.target, args.ipad_root, args.transplanted_dir, board=args.board, board_root=board_root)
    stage_mconnector(args.target, args.ipad_root)


if __name__ == "__main__":
    main()
