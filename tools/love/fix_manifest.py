# -*- coding: utf-8 -*-
"""Update one entry in the release integrity manifest (hash+size) after editing a game file."""
import hashlib, os, sys

MANIFEST = r"D:\DeepSeek Herness Project\slotbound-android\game_love\src\release_integrity_manifest.bin"
TARGET = sys.argv[1] if len(sys.argv) > 1 else "src/game/luck.lua"


def main():
    data = open(MANIFEST, "rb").read()
    text = data.decode("utf-8", "replace")
    lines = text.split("\n")
    print("header:", lines[0], "count:", lines[1])
    path = os.path.join(r"D:\DeepSeek Herness Project\slotbound-android\game_love", TARGET.replace("/", os.sep))
    blob = open(path, "rb").read()
    digest = hashlib.sha256(blob).hexdigest()
    size = len(blob)
    hit = 0
    for i, ln in enumerate(lines):
        parts = ln.split("\t")
        if len(parts) == 3 and parts[2] == TARGET:
            lines[i] = "%s\t%d\t%s" % (digest, size, TARGET)
            hit += 1
    print("updated entries:", hit, "digest", digest, "size", size)
    out = "\n".join(lines)
    open(MANIFEST, "wb").write(out.encode("utf-8"))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
