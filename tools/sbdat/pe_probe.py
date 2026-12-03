# -*- coding: utf-8 -*-
"""Find code in Slotbound.exe that references the SBDAT008 string."""
import struct, sys

EXE = r"E:\Steam\steamapps\common\Slotbound\Slotbound.exe"

def pe_info(path):
    d = open(path, "rb").read()
    e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[e_lfanew:e_lfanew + 4] == b"PE\0\0"
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", d, coff + 2)[0]
    optsize = struct.unpack_from("<H", d, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", d, opt)[0]
    imagebase = struct.unpack_from("<Q", d, opt + 24)[0] if magic == 0x20b else struct.unpack_from("<I", d, opt + 28)[0]
    secoff = opt + optsize
    secs = []
    for i in range(nsec):
        o = secoff + i * 40
        name = d[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
        secs.append((name, vaddr, vsize, rawptr, rawsize))
    return d, imagebase, secs


def rva_to_off(secs, rva):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + (rva - vaddr)
    return None


def off_to_rva(secs, off):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if rawptr <= off < rawptr + rawsize:
            return vaddr + (off - rawptr)
    return None


def main():
    d, base, secs = pe_info(EXE)
    print("imagebase %#x" % base)
    for s in secs:
        print("  %-8s va=%#010x vsize=%#9x raw=%#010x rsize=%#9x" % s)
    # locate string
    idx = d.find(b"SBDAT008")
    rva = off_to_rva(secs, idx)
    va = base + rva
    print("\nSBDAT008 file off=%#x rva=%#x va=%#x" % (idx, rva, va))
    # also find nearby strings (utf-16 too)
    win = d[max(0, idx - 400):idx + 400]
    print("context:", [s.decode('ascii','replace') for s in win.split(b'\0') if len(s) > 3])
    return va


if __name__ == "__main__":
    main()
