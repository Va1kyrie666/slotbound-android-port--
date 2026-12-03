# -*- coding: utf-8 -*-
"""Find K0 among BCryptHashData inputs and test SHA256(K0||c18) / HMAC(K0,c18)."""
import ctypes, ctypes.wintypes as wt, struct, sys, hmac, hashlib
import inject_hooks

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

IDXKEY = bytes.fromhex("b9ad3b55ecff538572e91dbe746599a1084763f5c36e105f700cea19daf06f25")
C17 = b"slotbound:file:v6"
C18 = b"slotbound:index:v6"


def read(h, addr, n):
    if not addr or n <= 0:
        return b""
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
        return b""
    return buf.raw[:got.value]


def main():
    pid = int(sys.argv[1])
    h = k32.OpenProcess(0x0410, False, pid)
    cursor = struct.unpack("<Q", read(h, inject_hooks.DATA, 8))[0]
    data = read(h, inject_hooks.LOG, min(cursor, 0x100000))
    inputs = []
    pairs, lastkey = [], None
    for i in range(0, len(data) - inject_hooks.REC + 1, inject_hooks.REC):
        rec = data[i:i + inject_hooks.REC]
        typ = struct.unpack_from("<Q", rec, 0)[0]
        if typ == 0x4A:
            ptr, cb = struct.unpack_from("<QQ", rec, 8)
            inputs.append((cb, rec[0x20:0x20 + min(cb or 0, 64)]))
        elif typ == 0x47:
            lastkey = rec[0x20:0x40]
        elif typ == 0x44 and lastkey:
            f = struct.unpack_from("<12Q", rec, 8)
            aad = read(h, f[6], f[7])
            if aad:
                pairs.append((lastkey, aad))
    print("hashdata records", len(inputs), "pairs", len(pairs))
    from collections import Counter
    print("cb histogram:", Counter(cb for cb, _ in inputs).most_common(6))
    cand = [d for cb, d in inputs if cb == 32]
    print("32-byte inputs:", len(cand), "unique:", len(set(cand)))
    for c in list(dict.fromkeys(cand))[:5]:
        print("   ", c.hex())
    for c in dict.fromkeys(cand):
        if hashlib.sha256(c + C18).digest() == IDXKEY:
            print("*** SHA256(K||c18) master:", c.hex())
        if hmac.new(c, C18, hashlib.sha256).digest() == IDXKEY:
            print("*** HMAC(K,c18) master:", c.hex())
        if pairs:
            key, aad = pairs[2]
            if hashlib.sha256(c + C17 + aad).digest() == key:
                print("*** SHA256(K||c17||entry) master:", c.hex())
            if hmac.new(c, C17 + aad, hashlib.sha256).digest() == key:
                print("*** HMAC(K,c17||entry) master:", c.hex())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
