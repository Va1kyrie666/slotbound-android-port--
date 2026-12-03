# -*- coding: utf-8 -*-
"""Parse the exe export directory."""
import struct, sys

EXE = r"E:\Steam\steamapps\common\Slotbound\Slotbound.exe"


def pe(path):
    d = open(path, "rb").read()
    e = struct.unpack_from("<I", d, 0x3C)[0]
    coff = e + 4
    nsec = struct.unpack_from("<H", d, coff + 2)[0]
    optsize = struct.unpack_from("<H", d, coff + 16)[0]
    opt = coff + 20
    secoff = opt + optsize
    secs = []
    for i in range(nsec):
        o = secoff + i * 40
        name = d[o:o + 8].rstrip(b"\0").decode()
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
        secs.append((name, vaddr, vsize, rawptr, rawsize))
    exp_rva, exp_size = struct.unpack_from("<II", d, opt + 112)
    return d, secs, exp_rva, exp_size


def rva2off(secs, rva):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + (rva - vaddr)
    return None


def main():
    d, secs, exp_rva, exp_size = pe(EXE)
    print("export dir rva=%#x size=%d" % (exp_rva, exp_size))
    off = rva2off(secs, exp_rva)
    fields = struct.unpack_from("<IIHHIIIIIII", d, off)
    print("chars,ts,major,minor,nameRVA,base,funcs,names,addrFuncs,addrNames,addrOrds =", fields[2:])
    nfuncs = fields[6]
    nnames = fields[7]
    afunc = rva2off(secs, fields[8])
    anames = rva2off(secs, fields[9])
    for i in range(nnames):
        name_rva = struct.unpack_from("<I", d, anames + 4 * i)[0]
        nm = d[rva2off(secs, name_rva):].split(b"\0")[0].decode()
        ordv = struct.unpack_from("<H", d, rva2off(secs, fields[10]) + 2 * i)[0]
        func_rva = struct.unpack_from("<I", d, afunc + 4 * ordv)[0]
        print("  %-40s rva=%#x" % (nm, func_rva))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
