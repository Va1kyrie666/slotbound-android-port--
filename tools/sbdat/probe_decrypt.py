# -*- coding: utf-8 -*-
"""Brute-force the per-file framing of SBDAT008 using CNG AES-256-GCM."""
import ctypes, ctypes.wintypes as wt, struct, sys, os, itertools

DAT = r"E:\Steam\steamapps\common\Slotbound\Slotbound.dat"
IDX = r"D:\DeepSeek Herness Project\slotbound-modder\dec_001.bin"
KEY = bytes.fromhex("b9ad3b55ecff538572e91dbe746599a1084763f5c36e105f700cea19daf06f25")

bcrypt = ctypes.WinDLL("bcrypt")
bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_wchar_p, ctypes.c_wchar_p, wt.ULONG]
bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
bcrypt.BCryptSetProperty.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, wt.ULONG, wt.ULONG]
bcrypt.BCryptSetProperty.restype = ctypes.c_long
bcrypt.BCryptGenerateSymmetricKey.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, wt.ULONG, ctypes.c_void_p, wt.ULONG, wt.ULONG]
bcrypt.BCryptGenerateSymmetricKey.restype = ctypes.c_long
bcrypt.BCryptDecrypt.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.ULONG, ctypes.c_void_p, ctypes.c_void_p, wt.ULONG, ctypes.c_void_p, wt.ULONG, wt.ULONG, ctypes.POINTER(wt.ULONG)]
bcrypt.BCryptDecrypt.restype = ctypes.c_long


def make_key():
    hAlg = ctypes.c_void_p()
    assert bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(hAlg), "AES", None, 0) == 0
    mode = ctypes.create_string_buffer("ChainingModeGCM".encode("utf-16-le") + b"\x00\x00", 32)
    assert bcrypt.BCryptSetProperty(hAlg, "ChainingMode", mode, len(mode.raw), 0) == 0
    hKey = ctypes.c_void_p()
    kb = ctypes.create_string_buffer(KEY, 32)
    st = bcrypt.BCryptGenerateSymmetricKey(hAlg, ctypes.byref(hKey), None, 0, kb, 32, 0)
    assert st == 0, hex(st & 0xFFFFFFFF)
    return hKey


def gcm(hKey, ct, nonce, tag, aad):
    info = ctypes.create_string_buffer(88)
    nc = ctypes.create_string_buffer(nonce, len(nonce))
    tg = ctypes.create_string_buffer(tag, len(tag))
    ad = ctypes.create_string_buffer(aad, len(aad)) if aad else ctypes.create_string_buffer(1)
    struct.pack_into("<II", info, 0, 88, 1)
    struct.pack_into("<Q", info, 8, ctypes.addressof(nc))
    struct.pack_into("<I", info, 16, len(nonce))
    struct.pack_into("<Q", info, 24, ctypes.addressof(ad))
    struct.pack_into("<I", info, 32, len(aad))
    struct.pack_into("<Q", info, 40, ctypes.addressof(tg))
    struct.pack_into("<I", info, 48, len(tag))
    cb = ctypes.create_string_buffer(ct, max(len(ct), 1))
    out = ctypes.create_string_buffer(len(ct) + 32)
    written = wt.ULONG(0)
    st = bcrypt.BCryptDecrypt(hKey, cb, len(ct), ctypes.byref(info), None, 0, out, len(ct) + 32, wt.ULONG(0), ctypes.byref(written))
    return st, out.raw[:written.value]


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
                        entries.append((name.decode("ascii"), off, size, meta, data[pos:p2 + 48]))
                        pos = p2 + 48
                        ok = True
        if not ok:
            pos += 1
    return entries


def main():
    dat = open(DAT, "rb").read()
    idx = open(IDX, "rb").read()
    entries = parse(idx)
    print("entries", len(entries))
    hKey = make_key()
    hdr = dat[:60]
    for name, off, size, meta, ehdr in entries:
        if name not in ("conf.lua", "release.flag", "main.lua"):
            continue
        ct = dat[off:off + size]
        tail = dat[off + size:off + size + 16]
        print("\n== %s size=%d meta=%s tail=%s" % (name, size, meta.hex(), tail.hex()))
        nonces = {"meta[0:12]": meta[0:12], "meta[4:16]": meta[4:16], "meta[8:20]": meta[8:20],
                  "meta[16:28]": meta[16:28], "meta[20:32]": meta[20:32], "tail[0:12]": tail[:12],
                  "tail[4:16]": tail[4:16], "zero": b"\0" * 12}
        tags = {"tail16": tail, "meta[0:16]": meta[:16], "meta[16:32]": meta[16:32], "meta[4:20]": meta[4:20]}
        aads = {"empty": b"", "dat[:60]": hdr, "dat[:56]": dat[:56], "name": name.encode(),
                "entryhdr": ehdr, "hdr+name": hdr + name.encode(), "name+size": name.encode() + struct.pack("<Q", size),
                "off8": struct.pack("<Q", off), "size8": struct.pack("<Q", size)}
        hit = False
        for (nk, nonce), (tk, tag), (ak, aad) in itertools.product(nonces.items(), tags.items(), aads.items()):
            st, pt = gcm(hKey, ct, nonce, tag, aad)
            if st == 0:
                print("  *** HIT nonce=%s tag=%s aad=%s -> %r" % (nk, tk, ak, pt[:80]))
                hit = True
        if not hit:
            print("  no hit among %d combos" % (len(nonces) * len(tags) * len(aads)))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
