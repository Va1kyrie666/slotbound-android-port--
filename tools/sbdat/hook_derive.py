# -*- coding: utf-8 -*-
"""Hook the exe's hash-init helper (0x6a10) using a stub page allocated near the image."""
import ctypes, ctypes.wintypes as wt, struct, sys
import keystone
import inject_hooks

DATA = inject_hooks.DATA
LOG = inject_hooks.LOG
REC = inject_hooks.REC
HASH_INIT_RVA = 0x6A10
CALL_SITES = (0x3930, 0x40FE)

BODY = r"""
    pushfq
    push rax
    push rbx
    push rcx
    push rdx
    push r8
    push r9
    push r10
    push r11
    movabs r10, {DATA}
    mov rbx, qword ptr [r10]
    lea r11, qword ptr [r10 + rbx + {LOGREL}]
    mov qword ptr [r11], 0x4b
    mov qword ptr [r11 + 8], rcx
    mov qword ptr [r11 + 0x10], rdx
    mov qword ptr [r11 + 0x18], r8
    add rbx, {REC}
    mov qword ptr [r10], rbx
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop rbx
    pop rax
    popfq
    movabs rax, {REAL}
    jmp rax
"""


def install(pid, exe):
    k32 = inject_hooks.k32
    h = k32.OpenProcess(0x0010 | 0x0020 | 0x0008 | 0x0400, False, pid)
    if not h:
        print("OpenProcess failed", ctypes.get_last_error()); return
    page = None
    for delta in (0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000, 0x20000000, -0x01000000, -0x02000000):
        cand = exe + delta
        p = k32.VirtualAllocEx(h, ctypes.c_void_p(cand), 0x10000, 0x3000, 0x40)
        if p:
            page = p
            break
    print("stub page %#x" % (page or 0))
    if not page:
        return
    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
    real = exe + HASH_INIT_RVA
    code, _ = ks.asm(BODY.format(DATA=hex(DATA), LOGREL=hex(LOG - DATA), REC=hex(REC), REAL=hex(real)), page)
    code = bytes(code)
    written = ctypes.c_size_t(0)
    k32.WriteProcessMemory(h, ctypes.c_void_p(page), code, len(code), ctypes.byref(written))
    print("stub bytes", len(code))
    for rva in CALL_SITES:
        call_va = exe + rva
        rel = page - (call_va + 5)
        if not (-2**31 <= rel < 2**31):
            print("  call %#x out of range" % call_va); continue
        ok = k32.WriteProcessMemory(h, ctypes.c_void_p(call_va), b"\xE8" + struct.pack("<i", rel), 5, ctypes.byref(written))
        print("  patched call %#x -> %#x ok=%s" % (call_va, page, ok))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    install(int(sys.argv[1]), int(sys.argv[2], 16))
