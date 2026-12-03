# -*- coding: utf-8 -*-
"""Disassemble Slotbound.exe .text and locate code referencing the SBDAT008 string."""
import struct, sys
import capstone

EXE = r"E:\Steam\steamapps\common\Slotbound\Slotbound.exe"
TARGET_VA = 0x140017658
BASE = 0x140000000


def load():
    d = open(EXE, "rb").read()
    e = struct.unpack_from("<I", d, 0x3C)[0]
    coff = e + 4
    nsec = struct.unpack_from("<H", d, coff + 2)[0]
    optsize = struct.unpack_from("<H", d, coff + 16)[0]
    opt = coff + 20
    secoff = opt + optsize
    secs = {}
    for i in range(nsec):
        o = secoff + i * 40
        name = d[o:o + 8].rstrip(b"\0").decode()
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
        secs[name] = (vaddr, vsize, rawptr, rawsize)
    return d, secs


def main():
    d, secs = load()
    vaddr, vsize, rawptr, rawsize = secs[".text"]
    code = d[rawptr:rawptr + vsize]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    hits = []
    for ins in md.disasm(code, BASE + vaddr):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                tgt = ins.address + ins.size + op.mem.disp
                if tgt == TARGET_VA:
                    hits.append(ins.address)
    print("refs:", [hex(h) for h in hits])
    for h in hits:
        start = h - 0x120
        print("\n===== context before %#x =====" % h)
        for ins in md.disasm(code[start - (BASE + vaddr):h - (BASE + vaddr) + 0x80], start):
            mark = " <<<" if ins.address == h else ""
            print("  %#010x  %-8s %s%s" % (ins.address, ins.mnemonic, ins.op_str, mark))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
