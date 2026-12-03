# -*- coding: utf-8 -*-
"""Patch main.lua's embedded integrity hash so the bootstrap check accepts our stub module."""
import hashlib, re, struct, sys, json, os
from Crypto.Cipher import AES

DAT = r"E:\Steam\steamapps\common\Slotbound\Slotbound.dat"
IDX = r"D:\DeepSeek Herness Project\slotbound-android\index_current.json"
MAIN = r"D:\DeepSeek Herness Project\slotbound-android\game_love\main.lua"
STUB = r"D:\DeepSeek Herness Project\slotbound-android\integrity_stub.lua"
K0 = bytes.fromhex(open(r"D:\DeepSeek Herness Project\slotbound-android\master.txt").read().strip())
C17 = b"slotbound:file:v6"
BASE = 0x38D27


def extract_one(name):
    d = open(DAT, "rb").read()
    for nm, off, size, meta_hex in json.load(open(IDX)):
        if nm == name:
            meta = bytes.fromhex(meta_hex)
            raw = nm.encode()
            entry = struct.pack("<H", len(raw)) + raw + struct.pack("<QQ", off, size) + meta
            key = hmac_new(entry)
            c = AES.new(key, AES.MODE_GCM, nonce=meta[:12])
            c.update(entry)
            return c.decrypt(d[BASE + off:BASE + off + size])
    return None


def hmac_new(entry):
    import hmac as H
    return H.new(K0, C17 + entry, hashlib.sha256).digest()


def main():
    orig = extract_one("src/release_integrity.lua")
    orig_hash = hashlib.sha256(orig).hexdigest()
    stub = open(STUB, "rb").read()
    stub_hash = hashlib.sha256(stub).hexdigest()
    print("orig hash", orig_hash, "len", len(orig))
    print("stub hash", stub_hash, "len", len(stub))
    data = bytearray(open(MAIN, "rb").read())
    pat = orig_hash.encode()
    idx = data.find(pat)
    print("found at", idx)
    if idx < 0:
        # try uppercase
        pat = orig_hash.upper().encode()
        idx = data.find(pat)
        print("upper found at", idx)
    if idx >= 0:
        data[idx:idx + 64] = stub_hash.encode()[:64] if idx + 64 <= len(data) else stub_hash.encode()
        open(MAIN, "wb").write(data)
        print("patched main.lua")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main()
