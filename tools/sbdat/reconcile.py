# -*- coding: utf-8 -*-
"""Reconcile index offsets/sizes with the .dat file size."""
import struct, sys, os

DAT = r"E:\Steam\steamapps\common\Slotbound\Slotbound.dat"
IDX = r"D:\DeepSeek Herness Project\slotbound-modder\dec_001.bin"


def parse(data, start=16):
    entries, pos, n = [], start, len(data)
    while pos < n - 4:
        ok = False
        nlen = struct.unpack_from("<H", data, pos)[0]
        if 3 <= nlen <= 190:
            name = data[pos + 2:pos + 2 + nlen]
            if all(32 <= c < 127 for c in name) and (b"/" in name or b"." in name):
                p2 = pos + 2 + nlen
                if p2 + 48 <= n:
                    off, size = struct.unpack_from("<QQ", data, p2)
                    meta = data[p2 + 16:p2 + 48]
                    if 0 < off < 200 * 1024 * 1024 and 0 < size < 50 * 1024 * 1024:
                        entries.append((name.decode("ascii"), off, size, meta, pos, p2 + 48))
                        pos = p2 + 48
                        ok = True
        if not ok:
            pos += 1
    return entries


def main():
    d = open(DAT, "rb").read()
    idx = open(IDX, "rb").read()
    e = parse(idx)
    print("entries=%d  dat=%d" % (len(e), len(d)))
    print("header[0:56] == trailer[-56:] :", d[:56] == d[-56:])
    print("header hex:", d[:56].hex())
    print("trailer hex:", d[-56:].hex())
    total = sum(x[2] for x in e)
    print("sum(size)=%d  +16*n=%d  =%d" % (total, total + 16 * len(e), total + 16 * len(e)))
    print("index plaintext len=%d" % len(idx))
    print("sum+idx=%d  (dat-140=%d)" % (total + 16 * len(e) + len(idx), len(d) - 140))
    print("sum+idx+16n+140=%d" % (total + 16 * len(e) + len(idx) + 140))
    # parse-gap sanity: how many entries had a resync jump
    prev = None
    jumps = 0
    for name, off, size, meta, pos, nxt in e:
        if prev is not None and pos != prev:
            jumps += 1
        prev = nxt
    print("resync jumps:", jumps)
    # index positions
    print("index starts at .dat 0x38CEA? bytes:", d[0x38CEA:0x38CEA + 8].hex())
    print("0x38CEA-84 = %#x" % (0x38CEA - 84))
    print("bytes at 0x28cc:", d[0x28CC:0x28CC + 16].hex())
    print("bytes at 0x38C96:", d[0x38C96:0x38C96 + 32].hex())
    # where does the last entry end
    last = max(e, key=lambda x: x[1] + x[2])
    print("last end=%#x  dat=%#x  delta=%d" % (last[1] + last[2], len(d), len(d) - (last[1] + last[2])))
    first = min(e, key=lambda x: x[1])
    print("first off=%#x (%d)" % (first[1], first[1]))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
