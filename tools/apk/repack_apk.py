# -*- coding: utf-8 -*-
"""Repack the LÖVE Android embed APK with our game.love embedded in assets."""
import os, sys, zipfile

APK = r"D:\DeepSeek Herness Project\slotbound-android\tools\apk\love_embed.apk"
GAME = r"D:\DeepSeek Herness Project\slotbound-android\game_final.love"
OUT = r"D:\DeepSeek Herness Project\slotbound-android\tools\apk\unsigned.apk"


def main():
    drop = (".SF", ".RSA", ".DSA", ".EC")
    n = 0
    with zipfile.ZipFile(APK) as zin, zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zout:
        for item in zin.infolist():
            name = item.filename
            if name.startswith("META-INF/") and name.upper().endswith(drop):
                continue
            data = zin.read(name)
            zi = zipfile.ZipInfo(name, date_time=item.date_time)
            zi.compress_type = item.compress_type
            zi.external_attr = item.external_attr
            zout.writestr(zi, data)
            n += 1
        zi = zipfile.ZipInfo("assets/game.love", date_time=(2026, 1, 1, 0, 0, 0))
        zi.compress_type = zipfile.ZIP_STORED
        zout.writestr(zi, open(GAME, "rb").read())
        n += 1
    print("wrote", OUT, os.path.getsize(OUT), "entries", n)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
