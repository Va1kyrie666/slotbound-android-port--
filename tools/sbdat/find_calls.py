# -*- coding: utf-8 -*-
"""List call sites of given functions in Slotbound.exe .text."""
import struct, sys
import capstone
from dump import pe, imports

EXE = r"E:\Steam\steamapps\common\Slotbound\Slotbound.exe"
BASE = 0x140000000


def main():
    targets = [int(a, 16) for a in sys.argv[1:]]
    d, secs, imp_rva, _ = pe(EXE)
    imps = imports(d, secs, imp_rva)
    vaddr, vsize, rawptr, rawsize = secs[0][1], secs[0][2], secs[0][3], secs[0][4]
    code = d[rawptr:rawptr + rawsize]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    calls = {}
    for ins in md.disasm(code, BASE + vaddr):
        if ins.mnemonic == "call" and ins.operands and ins.operands[0].type == capstone.x86.X86_OP_IMM:
            tgt = ins.operands[0].imm
            calls.setdefault(tgt, []).append(ins.address)
    for t in targets:
        sites = calls.get(t, [])
        print("%#x <- %d call sites: %s" % (t, len(sites), [hex(s) for s in sites]))
    # also count all distinct call targets to help spot functions
    top = sorted(calls.items(), key=lambda kv: -len(kv[1]))[:25]
    print("\ntop call targets:")
    for t, s in top:
        print("  %#010x  %3d" % (t, len(s)))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
