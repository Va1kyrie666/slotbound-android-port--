# -*- coding: utf-8 -*-
"""Resolve the exe's BCrypt slot table (pid, bcrypt_base_hex, exe_base_hex)."""
import ctypes, struct, sys

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
b = ctypes.WinDLL("bcrypt")
NAMES = ["BCryptOpenAlgorithmProvider", "BCryptCloseAlgorithmProvider", "BCryptGetProperty",
         "BCryptSetProperty", "BCryptCreateHash", "BCryptHashData", "BCryptFinishHash",
         "BCryptDestroyHash", "BCryptGenerateSymmetricKey", "BCryptDecrypt", "BCryptDestroyKey",
         "BCryptImportKeyPair", "BCryptVerifySignature"]


def main():
    pid = int(sys.argv[1])
    tb = int(sys.argv[2], 16)
    exe = int(sys.argv[3], 16)
    lb = b._handle
    offs = {n: ctypes.cast(getattr(b, n), ctypes.c_void_p).value - lb for n in NAMES}
    print("exe %#x bcrypt %#x (local bcrypt %#x)" % (exe, tb, lb))
    h = k32.OpenProcess(0x0410, False, pid)
    if not h:
        print("open failed", ctypes.get_last_error())
        return
    for i in range(16):
        va = exe + 0x22b60 + 8 * i
        buf = ctypes.create_string_buffer(8)
        got = ctypes.c_size_t(0)
        ok = k32.ReadProcessMemory(ctypes.c_void_p(h), ctypes.c_void_p(va), buf, 8, ctypes.byref(got))
        if not ok:
            print("slot %#x read failed" % va)
            break
        v = struct.unpack("<Q", buf.raw)[0]
        nm = [n for n, o in offs.items() if v - tb == o]
        print("slot %#x = %#012x %s" % (va, v, nm))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
