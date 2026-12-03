# -*- coding: utf-8 -*-
"""Inject logging stubs over BCryptDecrypt / GenerateSymmetricKey / CreateHash / HashData."""
import ctypes, ctypes.wintypes as wt, struct, sys
import keystone

PAGE = 0x3000000000
DATA = PAGE + 0x1000
LOG = PAGE + 0x2000
REC = 0x80

TEMPLATE = r"""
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
    mov qword ptr [r11], {TAG}
{EXTRA}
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
    movabs rax, {DATA}
    jmp qword ptr [rax + {REAL}]
"""

COPY32 = r"""
    mov rax, qword ptr [rsp + 0x70]
    test rax, rax
    jz nocopy
    mov r8, 32
    lea r9, qword ptr [r11 + 0x20]
copykey:
    mov cl, byte ptr [rax]
    mov byte ptr [r9], cl
    inc rax
    inc r9
    dec r8
    jnz copykey
nocopy:
"""

DECRYPT_EXTRA = r"""
    mov qword ptr [r11 + 8], rcx
    mov qword ptr [r11 + 0x10], rdx
    mov qword ptr [r11 + 0x18], r8
    mov qword ptr [r11 + 0x20], r9
    test r9, r9
    jz nopinfo
    mov rax, qword ptr [r9 + 8]
    mov qword ptr [r11 + 0x28], rax
    mov rax, qword ptr [r9 + 16]
    mov qword ptr [r11 + 0x30], rax
    mov rax, qword ptr [r9 + 24]
    mov qword ptr [r11 + 0x38], rax
    mov rax, qword ptr [r9 + 32]
    mov qword ptr [r11 + 0x40], rax
    mov rax, qword ptr [r9 + 40]
    mov qword ptr [r11 + 0x48], rax
    mov rax, qword ptr [r9 + 48]
    mov qword ptr [r11 + 0x50], rax
nopinfo:
    mov rax, qword ptr [rsp + 0x80]
    mov qword ptr [r11 + 0x58], rax
    mov rax, qword ptr [rsp + 0x88]
    mov qword ptr [r11 + 0x60], rax
"""

GENKEY_EXTRA = r"""
    mov qword ptr [r11 + 8], rdx
    mov rax, qword ptr [rsp + 0x70]
    mov qword ptr [r11 + 0x10], rax
    mov rax, qword ptr [rsp + 0x78]
    mov qword ptr [r11 + 0x18], rax
""" + COPY32

HASH_EXTRA = r"""
    mov rax, qword ptr [rsp + 0x70]
    mov qword ptr [r11 + 8], rax
    mov rax, qword ptr [rsp + 0x78]
    mov qword ptr [r11 + 0x10], rax
""" + COPY32

HASHDATA_EXTRA = r"""
    mov qword ptr [r11 + 8], rdx
    mov qword ptr [r11 + 0x10], r8
    mov rax, rdx
    test rax, rax
    jz nodata
    mov r8, 64
    lea r9, qword ptr [r11 + 0x20]
copydata:
    mov cl, byte ptr [rax]
    mov byte ptr [r9], cl
    inc rax
    inc r9
    dec r8
    jnz copydata
nodata:
"""

# slot, stub offset, real-pointer slot offset, tag, extra
STUBS = [
    (0x22BA8, 0x000, 0x08, "0x44", DECRYPT_EXTRA),   # BCryptDecrypt
    (0x22BA0, 0x800, 0x10, "0x47", GENKEY_EXTRA),    # BCryptGenerateSymmetricKey
    (0x22B80, 0x400, 0x18, "0x48", HASH_EXTRA),      # BCryptCreateHash
    (0x22B88, 0x600, 0x20, "0x4a", HASHDATA_EXTRA),  # BCryptHashData
]

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.VirtualAllocEx.restype = ctypes.c_void_p
k32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]


def build():
    ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
    out = {}
    for slot, off, real, tag, extra in STUBS:
        src = TEMPLATE.format(DATA=hex(DATA), LOGREL=hex(LOG - DATA), TAG=tag, EXTRA=extra,
                              REC=hex(REC), REAL=hex(real))
        code, _ = ks.asm(src, PAGE + off)
        out[off] = bytes(code)
    return out


def install(pid, exe):
    h = k32.OpenProcess(0x0010 | 0x0020 | 0x0008 | 0x0400, False, pid)
    if not h:
        print("OpenProcess failed", ctypes.get_last_error()); return None
    pg = k32.VirtualAllocEx(h, ctypes.c_void_p(PAGE), 0x100000, 0x3000, 0x40)
    if not pg:
        print("alloc failed", ctypes.get_last_error()); return None
    buf = bytearray(0x2000)
    for off, code in build().items():
        buf[off:off + len(code)] = code
    written = ctypes.c_size_t(0)
    k32.WriteProcessMemory(h, ctypes.c_void_p(pg), bytes(buf), len(buf), ctypes.byref(written))
    for slot, off, real, tag, extra in STUBS:
        v = ctypes.create_string_buffer(8)
        got = ctypes.c_size_t(0)
        k32.ReadProcessMemory(h, ctypes.c_void_p(exe + slot), v, 8, ctypes.byref(got))
        val = struct.unpack("<Q", v.raw)[0]
        k32.WriteProcessMemory(h, ctypes.c_void_p(pg + 0x1000 + real), struct.pack("<Q", val), 8, ctypes.byref(written))
    for slot, off, real, tag, extra in STUBS:
        ok = k32.WriteProcessMemory(h, ctypes.c_void_p(exe + slot), struct.pack("<Q", pg + off), 8, ctypes.byref(written))
        print("patch %#x -> %#x ok=%s" % (slot, pg + off, ok))
    k32.WriteProcessMemory(h, ctypes.c_void_p(pg + 0x1000), struct.pack("<Q", 0), 8, ctypes.byref(written))
    print("hooks installed at %#x" % pg)
    return h


def main():
    install(int(sys.argv[1]), int(sys.argv[2], 16))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
