# -*- coding: utf-8 -*-
"""Start the game, install all BCrypt hooks plus the hash-init hook, then report captures."""
import ctypes, ctypes.wintypes as wt, struct, sys, os, time, json
import inject_hooks
import hook_derive
import read_derive

k32 = inject_hooks.k32

GAME = r"D:\DeepSeek Herness Project\sb-run\game"


class STARTUPINFOA(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("lpReserved", wt.LPSTR), ("lpDesktop", wt.LPSTR), ("lpTitle", wt.LPSTR),
                ("dwX", wt.DWORD), ("dwY", wt.DWORD), ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD),
                ("dwFlags", wt.DWORD), ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
                ("hStdError", wt.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]


def module_base(pid, name):
    TH32CS_SNAPMODULE = 0x8
    TH32CS_SNAPMODULE32 = 0x10

    class MODULEENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD), ("th32ProcessID", wt.DWORD),
                    ("GlblcntUsage", wt.DWORD), ("ProccntUsage", wt.DWORD),
                    ("modBaseAddr", ctypes.c_void_p), ("modBaseSize", wt.DWORD),
                    ("hModule", wt.HMODULE), ("szModule", wt.WCHAR * 256), ("szExePath", wt.WCHAR * 260)]

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    me = MODULEENTRY32W()
    me.dwSize = ctypes.sizeof(me)
    out = {}
    ok = k32.Module32FirstW(snap, ctypes.byref(me))
    while ok:
        out[me.szModule.lower()] = me.modBaseAddr
        ok = k32.Module32NextW(snap, ctypes.byref(me))
    k32.CloseHandle(snap)
    return out.get(name.lower())


def main():
    env = dict(os.environ)
    env["APPDATA"] = r"D:\DeepSeek Herness Project\sb-run\appdata"
    env["SteamAppId"] = "4459590"
    si = STARTUPINFOA(); si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    if not k32.CreateProcessW(GAME + r"\Slotbound.exe", None, None, None, False, 0, None, GAME,
                              ctypes.byref(si), ctypes.byref(pi)):
        print("CreateProcess failed", ctypes.get_last_error()); return
    pid = pi.dwProcessId
    exe = None
    for _ in range(300):
        exe = module_base(pid, "Slotbound.exe")
        if exe:
            break
        time.sleep(0.02)
    print("pid", pid, "exe %#x" % (exe or 0))
    h = k32.OpenProcess(0x0410, False, pid)
    deadline = time.time() + 20
    while time.time() < deadline:
        v = read_derive.read(h, exe + 0x22ba8, 8)
        if v and struct.unpack("<Q", v)[0]:
            break
        time.sleep(0.005)
    inject_hooks.install(pid, exe)
    hook_derive.install(pid, exe)
    time.sleep(15)
    sys.argv = ["read_derive.py", str(pid)]
    read_derive.main()


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
