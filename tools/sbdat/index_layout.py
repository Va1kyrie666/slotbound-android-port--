# -*- coding: utf-8 -*-
"""Determine the exact index entry layout by testing chain consistency."""
import struct, sys

IDX = r"D:\DeepSeek Herness Project\slotbound-modder\dec_001.bin"


def chain(data, extra):
    """Parse with entry = u16 nlen | name | u64 off | u64 size | (32+extra) meta."""
    entries, pos, n = [], 16, len(data)
    while pos + 2 <= n:
        nlen = struct.unpack_from("<H", data, pos)[0]
        if not (3 <= nlen <= 190):
            return None, pos, "bad nlen %d at %#x" % (nlen, pos)
        name = data[pos + 2:pos + 2 + nlen]
        if not all(32 <= c < 127 for c in name):
            return None, pos, "bad name at %#x" % pos
        p2 = pos + 2 + nlen
        if p2 + 16 + 32 + extra > n:
            return None, pos, "truncated"
        off, size = struct.unpack_from("<QQ", data, p2)
        meta = data[p2 + 16:p2 + 16 + 32 + extra]
        entries.append((name.decode(), off, size, meta))
        pos = p2 + 16 + 32 + extra
    return entries, pos, "ok"


def main():
    d = open(IDX, "rb").read()
    for extra in (0, 8, 16, 24, 4, 12):
        e, pos, msg = chain(d, extra)
        if e:
            ok = (pos == len(d))
            print("extra=%2d -> %d entries, end=%#x len=%#x %s" % (extra, len(e), pos, len(d), "EXACT" if ok else "over/under"))
        else:
            print("extra=%2d -> FAIL at %#x: %s (%d entries)" % (extra, pos, msg, 0))
    # detail with best guess
    for extra in (8,):
        e, pos, msg = chain(d, extra)
        print("\nlayout extra=%d: %d entries, first 3:" % (extra, len(e)))
        for name, off, size, meta in e[:3]:
            print("  %-12s off=%#x size=%d meta=%s" % (name, off, size, meta.hex()))
        s = sorted(e, key=lambda x: x[1])
        gaps = {}
        prev = None
        for name, off, size, meta in s:
            if prev is not None:
                g = off - prev
                gaps[g] = gaps.get(g, 0) + 1
            prev = off + size
        print("  gap histogram:", sorted(gaps.items(), key=lambda kv: -kv[1])[:6])
        print("  first off=%#x last end=%#x" % (s[0][1], max(x[1] + x[2] for x in e)))
        print("  sum(size)=%d  +16n=%d" % (sum(x[2] for x in e), sum(x[2] for x in e) + 16 * len(e)))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
