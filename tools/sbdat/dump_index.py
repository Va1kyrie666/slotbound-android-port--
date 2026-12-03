# -*- coding: utf-8 -*-
"""Dump the decrypted SBDAT index from the running game and parse all entries."""
import ctypes, ctypes.wintypes as wt, struct, sys, json

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
OUT = r"D:\DeepSeek Herness Project\slotbound-android\index_current.bin"


def main():
    pid = int(sys.argv[1])
    addr = int(sys.argv[2], 16)
    h = k32.OpenProcess(0x0410, False, pid)
    n = 0x40000
    buf = ctypes.create_string_buffer(n)
    got = ctypes.c_size_t(0)
    k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(addr), buf, n, ctypes.byref(got))
    data = buf.raw[:got.value]
    # trim to the index length recorded in the header (u32 at 8) or find the end
    print("head", data[:16])
    open(OUT, "wb").write(data)
    pos, names = 16, []
    while pos + 2 <= len(data):
        nlen = struct.unpack_from("<H", data, pos)[0]
        if not (1 <= nlen <= 400) or pos + 2 + nlen + 60 > len(data):
            break
        raw = data[pos + 2:pos + 2 + nlen]
        if b"\0" in raw:
            break
        try:
            nm = raw.decode("utf-8")
        except UnicodeDecodeError:
            break
        p2 = pos + 2 + nlen
        off, size = struct.unpack_from("<QQ", data, p2)
        meta = data[p2 + 16:p2 + 16 + 44]
        names.append((nm, off, size, meta.hex()))
        pos = p2 + 16 + 44
    print("entries", len(names), "end", hex(pos))
    json.dump(names, open(r"D:\DeepSeek Herness Project\slotbound-android\index_current.json", "w"))
    print(names[:3])


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
