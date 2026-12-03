# -*- coding: utf-8 -*-
"""Parse the decrypted SBDAT index and describe the data-region framing."""
import struct, sys, os, collections

IDX = r"D:\DeepSeek Herness Project\slotbound-modder\dec_001.bin"
DAT = r"E:\Steam\steamapps\common\Slotbound\Slotbound.dat"


def parse(data, start):
    entries, pos, n = [], start, len(data)
    while pos < n - 4:
        ok = False
        nlen = struct.unpack_from("<H", data, pos)[0]
        if 3 <= nlen <= 190:
            name = data[pos + 2:pos + 2 + nlen]
            if all(32 <= c < 127 for c in name) and (b"/" in name or b"." in name):
                p2 = pos + 2 + nlen
                if p2 + 16 + 32 <= n:
                    off, size = struct.unpack_from("<QQ", data, p2)
                    meta = data[p2 + 16:p2 + 16 + 32]
                    if 0 < off < 200 * 1024 * 1024 and 0 < size < 50 * 1024 * 1024:
                        entries.append((name.decode("ascii"), off, size, meta))
                        pos = p2 + 48
                        ok = True
        if not ok:
            pos += 1
    return entries


def main():
    idx = open(IDX, "rb").read()
    for start in (16, 12, 20):
        e = parse(idx, start)
        print("start=%d -> %d entries, first=%s" % (start, len(e), e[0][0] if e else None))
    entries = parse(idx, 16)
    if not entries:
        return
    datsize = os.path.getsize(DAT)
    print("dat size", datsize)
    print("\n-- first 12 entries --")
    for name, off, size, meta in entries[:12]:
        print("  %-40s off=%#010x size=%9d end=%#010x meta=%s" % (name, off, size, off + size, meta.hex()))
    print("\n-- largest 8 --")
    for name, off, size, meta in sorted(entries, key=lambda x: -x[2])[:8]:
        print("  %-40s off=%#010x size=%9d" % (name, off, size))
    # contiguity check
    s = sorted(entries, key=lambda x: x[1])
    gaps = collections.Counter()
    prev_end = None
    for name, off, size, meta in s:
        if prev_end is not None:
            gaps[off - prev_end] += 1
        prev_end = off + size
    print("\n-- gaps between consecutive [off,end] (top 10) --")
    for g, c in gaps.most_common(10):
        print("   gap %+d : %d" % (g, c))
    print("\nfirst off=%#x  last end=%#x  dat=%#x" % (s[0][1], max(e[1] + e[2] for e in entries), datsize))
    # meta structure: are last 4 bytes of meta == size?
    match_size = sum(1 for e in entries if struct.unpack_from("<I", e[3], 28)[0] == e[2])
    print("meta[28:32]==size for %d/%d" % (match_size, len(entries)))
    # count non-lua
    kinds = collections.Counter(n.split(".")[-1] for n, *_ in entries)
    print("extensions:", kinds.most_common(15))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
