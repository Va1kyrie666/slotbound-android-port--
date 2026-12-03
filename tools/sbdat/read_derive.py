# -*- coding: utf-8 -*-
"""Read captured hash-init (0x4b) records, recover the key pointer, and test derivations."""
import ctypes, ctypes.wintypes as wt, struct, sys, hmac, hashlib, json
import inject_hooks

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

IDXKEY = bytes.fromhex("b9ad3b55ecff538572e91dbe746599a1084763f5c36e105f700cea19daf06f25")
C17 = b"slotbound:file:v6"
C18 = b"slotbound:index:v6"
KEYS = r"D:\DeepSeek Herness Project\slotbound-android\captured_keys.json"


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
        if struct.unpack_from("<Q", rec, 0)[0] == 0x4B:
            ctx, keyp, klen = struct.unpack_from("<QQQ", rec, 8)
            key = read(h, keyp, min(klen or 32, 64))
            recs.append((ctx, keyp, klen, key))
    print("derive records", len(recs))
    seen = {}
    for ctx, keyp, klen, key in recs:
        seen.setdefault(key, []).append((ctx, keyp, klen))
    print("unique keys", len(seen))
    cap = json.load(open(KEYS))
    sample = next(iter(cap.values()))
    key_conf = bytes.fromhex(sample[0])
    aad_conf = bytes.fromhex(sample[4])
    for key, locs in list(seen.items())[:12]:
        tags = []
        if len(key) >= 32:
            k = key[:32]
            if hashlib.sha256(k + C18).digest() == IDXKEY: tags.append("SHA256(K||c18)")
            if hmac.new(k, C18, hashlib.sha256).digest() == IDXKEY: tags.append("HMAC(K,c18)")
            if hmac.new(k, C17 + aad_conf, hashlib.sha256).digest() == key_conf: tags.append("HMAC(K,c17+entry)")
            if hashlib.sha256(k + C17 + aad_conf).digest() == key_conf: tags.append("SHA256(K+c17+entry)")
        print("  len=%d %s  %s  x%d" % (len(key), key.hex()[:64], tags, len(locs)))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
