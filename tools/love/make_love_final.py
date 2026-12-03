# -*- coding: utf-8 -*-
"""Build the final game.love for Android: original game + Lua native shim + launcher."""
import os, sys, zipfile

SRC = r"D:\DeepSeek Herness Project\slotbound-android\game_love"
WRAP = r"D:\DeepSeek Herness Project\slotbound-android\wrapper_final.lua"
SHIM = r"D:\DeepSeek Herness Project\slotbound-android\luck_native.lua"
OUT = r"D:\DeepSeek Herness Project\slotbound-android\game_final.love"


def main():
    wrapper = open(WRAP, encoding="utf-8").read()
    shim = open(SHIM, encoding="utf-8").read()
    n = 0
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for root, dirs, files in os.walk(SRC):
            for fn in files:
                p = os.path.join(root, fn)
                rel = os.path.relpath(p, SRC).replace(os.sep, "/")
                if rel == "main.lua":
                    z.writestr("main_real.lua", open(p, "rb").read())
                    z.writestr("main.lua", wrapper)
                elif rel == "luck_native.lua":
                    continue
                else:
                    z.write(p, rel)
                n += 1
        z.writestr("luck_native.lua", shim)
    print("packed", n + 1, "->", OUT, os.path.getsize(OUT))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
