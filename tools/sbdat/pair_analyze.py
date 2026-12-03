# -*- coding: utf-8 -*-
"""Pair captured (key, index-entry) samples and test key-derivation hypotheses."""
import ctypes, ctypes.wintypes as wt, struct, sys, hmac, hashlib, itertools
import inject_hooks

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]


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
    recs = []
    for i in range(0, len(data) - inject_hooks.REC + 1, inject_hooks.REC):
        rec = data[i:i + inject_hooks.REC]
        typ = struct.unpack_from("<Q", rec, 0)[0]
        if typ == 0x47:
            recs.append(("G", rec[0x20:0x40]))
        elif typ == 0x44:
            f = struct.unpack_from("<12Q", rec, 8)
            hkey, ct, cblen, pinfo, nonce_p, cbnonce, aad_p, cbaad, tag_p, cbtag, out_p, cbout = f
            recs.append(("D", (cblen, read(h, aad_p, cbaad), read(h, nonce_p, cbnonce or 12),
                               read(h, tag_p, cbtag or 16))))
    pairs = []
    last_key = None
    for kind, v in recs:
        if kind == "G":
            last_key = v
        else:
            cblen, aad, nonce, tag = v
            if last_key and aad:
                pairs.append((last_key, aad, nonce, tag, cblen))
    print("pairs", len(pairs))
    C17 = b"slotbound:file:v6"

    def name_of(aad):
        n = struct.unpack_from("<H", aad, 0)[0]
        return aad[2:2 + n].decode("utf-8", "replace")

    def parts(aad):
        n = struct.unpack_from("<H", aad, 0)[0]
        name = aad[2:2 + n]
        off, size = struct.unpack_from("<QQ", aad, 2 + n)
        meta = aad[2 + n + 16:]
        return name, off, size, meta

    for key, aad, nonce, tag, cblen in pairs[:5]:
        name, off, size, meta = parts(aad)
        print("\n%s off=%d size=%d" % (name, off, size))
        print("  key  ", key.hex())
        print("  meta ", meta.hex())
        print("  nonce", nonce.hex())
        print("  tag  ", tag.hex())

    # hypothesis battery on all pairs
    def check(label, fn):
        ok = 0
        for key, aad, nonce, tag, cblen in pairs:
            try:
                if fn(key, aad, *parts(aad)) == key:
                    ok += 1
            except Exception:
                pass
        if ok:
            print("MATCH %-40s %d/%d" % (label, ok, len(pairs)))

    check("sha256(entry)", lambda k, a, n, o, s, m: hashlib.sha256(a).digest())
    check("sha256(c17+entry)", lambda k, a, n, o, s, m: hashlib.sha256(C17 + a).digest())
    check("sha256(entry+c17)", lambda k, a, n, o, s, m: hashlib.sha256(a + C17).digest())
    check("hmac(entry,c17)", lambda k, a, n, o, s, m: hmac.new(a, C17, hashlib.sha256).digest())
    check("hmac(c17,entry)", lambda k, a, n, o, s, m: hmac.new(C17, a, hashlib.sha256).digest())
    check("hmac(meta,c17)", lambda k, a, n, o, s, m: hmac.new(m, C17, hashlib.sha256).digest())
    check("hmac(c17,meta)", lambda k, a, n, o, s, m: hmac.new(C17, m, hashlib.sha256).digest())
    check("meta", lambda k, a, n, o, s, m: m)
    check("sha256(meta)", lambda k, a, n, o, s, m: hashlib.sha256(m).digest())
    check("hmac(name,c17)", lambda k, a, n, o, s, m: hmac.new(n, C17, hashlib.sha256).digest())
    check("hmac(c17,name)", lambda k, a, n, o, s, m: hmac.new(C17, n, hashlib.sha256).digest())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
