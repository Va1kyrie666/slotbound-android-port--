# -*- coding: utf-8 -*-
"""Full SBDAT008 extractor: derive every per-file key from the master key and decrypt all entries."""
import ctypes, ctypes.wintypes as wt, struct, sys, json, os, hmac, hashlib
from Crypto.Cipher import AES

DAT = r"E:\Steam\steamapps\common\Slotbound\Slotbound.dat"
IDX = r"D:\DeepSeek Herness Project\slotbound-android\index_current.json"
OUT = r"D:\DeepSeek Herness Project\slotbound-android\game_love"
K0 = bytes.fromhex(open(r"D:\DeepSeek Herness Project\slotbound-android\master.txt").read().strip())
C17 = b"slotbound:file:v6"
BASE = 0x38D27


def main():
    d = open(DAT, "rb").read()
    entries = json.load(open(IDX))
    print("entries", len(entries))
    ok = bad = 0
    sigs = {}
    total = 0
    for name, off, size, meta_hex in entries:
        meta = bytes.fromhex(meta_hex)
        raw_name = name.encode("utf-8")
        entry = struct.pack("<H", len(raw_name)) + raw_name + struct.pack("<QQ", off, size) + meta
        key = hmac.new(K0, C17 + entry, hashlib.sha256).digest()
        ct = d[BASE + off:BASE + off + size]
        if len(ct) != size:
            bad += 1
            continue
        c = AES.new(key, AES.MODE_GCM, nonce=meta[:12])
        c.update(entry)
        pt = c.decrypt(ct)
        clean = name.lstrip("@")
        path = os.path.join(OUT, clean.replace("/", os.sep))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, "wb").write(pt)
        ok += 1
        total += size
        sig = pt[:4].hex()
        sigs[sig] = sigs.get(sig, 0) + 1
    print("written", ok, "bad", bad, "bytes", total)
    print("signatures:", sorted(sigs.items(), key=lambda kv: -kv[1])[:8])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
