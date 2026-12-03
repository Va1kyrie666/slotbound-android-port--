# -*- coding: utf-8 -*-
"""Dump disassembly of Slotbound.exe with IAT symbol resolution."""
import struct, sys
import capstone

EXE = r"E:\Steam\steamapps\common\Slotbound\Slotbound.exe"
BASE = 0x140000000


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
    ddir = opt + 112
    imp_rva, imp_size = struct.unpack_from("<II", d, ddir + 8)
    return d, secs, imp_rva, imp_size


def rva2off(secs, rva):
    for name, vaddr, vsize, rawptr, rawsize in secs:
        if vaddr <= rva < vaddr + max(vsize, rawsize):
            return rawptr + rva - vaddr
    return None


def imports(d, secs, imp_rva):
    m = {}
    if not imp_rva:
        return m
    off = rva2off(secs, imp_rva)
    while True:
        ilt, ts, fc, name_rva, iat = struct.unpack_from("<IIIII", d, off)
        if name_rva == 0:
            break
        dll = d[rva2off(secs, name_rva):].split(b"\0")[0].decode()
        t = rva2off(secs, ilt or iat)
        k = 0
        while True:
            v = struct.unpack_from("<Q", d, t + 8 * k)[0]
            if v == 0:
                break
            if v & (1 << 63):
                fn = "ord_%d" % (v & 0xFFFF)
            else:
                fn = d[rva2off(secs, v & 0x7FFFFFFF) + 2:].split(b"\0")[0].decode()
            m[BASE + iat + 8 * k] = "%s!%s" % (dll, fn)
            k += 1
        off += 20
    return m


def main():
    lo = int(sys.argv[1], 16)
    hi = int(sys.argv[2], 16)
    d, secs, imp_rva, _ = pe(EXE)
    imps = imports(d, secs, imp_rva)
    vaddr, vsize, rawptr, rawsize = secs[0][1], secs[0][2], secs[0][3], secs[0][4]
    code = d[rawptr:rawptr + rawsize]
    start_off = lo - (BASE + vaddr)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for ins in md.disasm(code[start_off:start_off + (hi - lo)], lo):
        note = ""
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                tgt = ins.address + ins.size + op.mem.disp
                if tgt in imps:
                    note = "   ; " + imps[tgt]
                else:
                    # data target in .rdata/.data?
                    for name, va, vs, rp, rs in secs[1:]:
                        if va + BASE <= tgt < va + BASE + max(vs, rs):
                            note = "   ; %s+%#x" % (name, tgt - (va + BASE))
                            break
        out.append("  %#010x  %-9s %-40s%s" % (ins.address, ins.mnemonic, ins.op_str, note))
    print("\n".join(out))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
