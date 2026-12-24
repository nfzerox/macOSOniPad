#!/usr/bin/env python3
"""Make the iPadOS AppleBCMWLAN dext emit the macOS LQM event layout.

apple80211_lqm_event_data has 4 extra bytes at +0xa0 on macOS, but both variants are padded to
0x250 bytes, so the macOS IO80211DriverKit accepts the iPadOS event and then reads its "stats
valid" flags (+0x230/+0x231) from the wrong place. WCLNetManager::handleLqmUpdate therefore never
refreshes its beacon/data timestamps and drops every link after 60 s ("missed beacons timeout").

This shifts every access at >= +0xa0 in the three AppleBCMWLANLQM functions that touch these fields
by 4 bytes (matching the macOS build of the driver) and refreshes the page hashes in the
embedded signature. The new cdhash has to go into the static trustcache.
"""
import argparse, hashlib, struct, subprocess, sys

# (symbol, base register, offset of the event inside that register, minimum accesses at >= BASE)
FUNCS = [
    ("__ZN15AppleBCMWLANLQM9updateLQMEP25apple80211_lqm_event_datab", 19, 0, 10),
    ("__ZN15AppleBCMWLANLQM18updatePerCoreNoiseEP25apple80211_lqm_event_data", 20, 0, 2),
    ("__ZN15AppleBCMWLANLQM13updateBSSInfoEv", 31, 8, 1),
]
BASE, SHIFT, SIZE = 0xA0, 4, 0x250
FIRST = 0xA0  # lowest of these accesses in the unpatched driver


def imm12_scale(w):
    """Access size of a load/store (unsigned immediate), or 1 for ADD (immediate, 64 bit)."""
    if w & 0xFFC00000 == 0x91000000:
        return 1
    if w & 0x3B000000 == 0x39000000 and not w & (1 << 26):
        return 1 << (w >> 30)
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input"); ap.add_argument("-o", "--output", required=True)
    a = ap.parse_args()
    d = bytearray(open(a.input, "rb").read())
    if struct.unpack_from("<I", d, 0)[0] != 0xFEEDFACF:
        sys.exit("not a thin 64-bit Mach-O")
    syms = []
    for l in subprocess.run(["nm", "-n", a.input], capture_output=True, text=True, check=True).stdout.splitlines():
        p = l.split()
        if len(p) == 3:
            syms.append((int(p[0], 16), p[2]))
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off, text, cs = 32, None, None
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", d, off)
        if cmd == 0x19 and d[off + 8:off + 24].rstrip(b"\0") == b"__TEXT":
            text = struct.unpack_from("<QQQ", d, off + 24)
        if cmd == 0x1D:
            cs = struct.unpack_from("<II", d, off + 8)
        off += sz
    fo = lambda va: va - text[0] + text[2]
    dirty, first = set(), []
    for func, reg, delta, expected in FUNCS:
        start = [v for v, n in syms if n == func]
        if len(start) != 1:
            sys.exit(f"{func}: {len(start)} symbols")
        end, n, lowest = min(v for v, _ in syms if v > start[0]), 0, SIZE
        for va in range(start[0], end, 4):
            w = struct.unpack_from("<I", d, fo(va))[0]
            sc = imm12_scale(w)
            if sc is None or (w >> 5) & 31 != reg:
                continue
            imm = ((w >> 10) & 0xFFF) * sc
            if not BASE <= imm - delta < SIZE:
                continue
            new = imm + SHIFT
            if new % sc or new - delta >= SIZE:
                sys.exit(f"{va:#x}: cannot shift {imm:#x}")
            struct.pack_into("<I", d, fo(va), w & ~(0xFFF << 10) | (new // sc) << 10)
            print(f"  {va:#x}: +{imm:#x} -> +{new:#x}")
            dirty.add(fo(va)); n += 1
            lowest = min(lowest, imm - delta)
        if n < expected:
            sys.exit(f"{func}: {n} accesses, expected >={expected}: unknown driver build")
        first.append(lowest)
    if min(first) != FIRST:
        sys.exit(f"lowest access at +{min(first):#x}, expected +{FIRST:#x}: already patched?")
    magic, _, cnt = struct.unpack_from(">III", d, cs[0])
    if magic != 0xFADE0CC0:
        sys.exit("no embedded signature")
    done = 0
    for i in range(cnt):
        typ, o = struct.unpack_from(">II", d, cs[0] + 12 + 8 * i)
        cd = cs[0] + o
        if struct.unpack_from(">I", d, cd)[0] != 0xFADE0C02:
            continue
        ln = struct.unpack_from(">I", d, cd + 4)[0]
        hoff, _, _, ncode, limit = struct.unpack_from(">5I", d, cd + 16)
        hsz, htype, _, pgshift = d[cd + 36:cd + 40]
        if (hsz, htype) != (32, 2):
            sys.exit("unexpected code directory hash type")
        pg = 1 << pgshift
        for p in {x // pg for x in dirty}:
            h = cd + hoff + 32 * p
            old = open(a.input, "rb").read()[p * pg:min((p + 1) * pg, limit)]
            if hashlib.sha256(old).digest() != bytes(d[h:h + 32]):
                sys.exit("input signature does not match its pages")
            d[h:h + 32] = hashlib.sha256(d[p * pg:min((p + 1) * pg, limit)]).digest()
        print("  cdhash", hashlib.sha256(d[cd:cd + ln]).hexdigest()[:40]); done += 1
    if not done:
        sys.exit("no code directory")
    open(a.output, "wb").write(d)


if __name__ == "__main__":
    main()
