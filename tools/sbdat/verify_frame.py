# -*- coding: utf-8 -*-
"""Verify the exact per-file GCM framing using captured live parameters."""
import ctypes, ctypes.wintypes as wt, struct, sys
from Crypto.Cipher import AES
import inject_hooks

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
DAT = r"E:\Steam\steamapps\common\Slotbound\Slotbound.dat"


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
    d = open(DAT, "rb").read()
    cursor = struct.unpack("<Q", read(h, inject_hooks.DATA, 8))[0]
    data = read(h, inject_hooks.LOG, min(cursor, 0x100000))
    last = None
    shown = 0
    for i in range(0, len(data) - inject_hooks.REC + 1, inject_hooks.REC):
        rec = data[i:i + inject_hooks.REC]
        t = struct.unpack_from("<Q", rec, 0)[0]
        if t == 0x47:
            last = rec[0x20:0x40]
            continue
        if t != 0x44 or not last:
            continue
        f = struct.unpack_from("<12Q", rec, 8)
        hkey, ct, cblen, pinfo, nonce_p, cbnonce, aad_p, cbaad, tag_p, cbtag, out_p, cbout = f
        nonce = read(h, nonce_p, cbnonce or 12)
        aad = read(h, aad_p, cbaad)
        tag = read(h, tag_p, cbtag or 16)
        if not aad or len(aad) < 20:
            continue
        n = struct.unpack_from("<H", aad, 0)[0]
        name = aad[2:2 + n].decode("utf-8", "replace")
        off, size = struct.unpack_from("<QQ", aad, 2 + n)
        ct_dat = d[off:off + size]
        print("\n%s off=%d size=%d key=%s" % (name, off, size, last.hex()))
        print("  nonce=%s aad_len=%d tag=%s" % (nonce.hex(), len(aad), tag.hex()))
        print("  dat tag =", d[off + size:off + size + 16].hex())
        for label, ctv, tg, ad in (
            ("live ct", ct_dat, tag, aad),
            ("live tag + dat ct", ct_dat, tag, aad),
            ("dat tag", ct_dat, d[off + size:off + size + 16], aad),
            ("no aad", ct_dat, tag, b""),
        ):
            try:
                c = AES.new(last, AES.MODE_GCM, nonce=nonce)
                c.update(ad)
                pt = c.decrypt_and_verify(ctv, tg)
                print("  OK %-16s %r" % (label, pt[:40]))
                break
            except ValueError:
                print("  fail %s" % label)
        shown += 1
        if shown >= 3:
            break


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
