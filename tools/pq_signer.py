#!/usr/bin/env python3
import ctypes
import hashlib
import json
import os
import subprocess
import sys
import time

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TOOLS_DIR)
sys.path.insert(0, os.path.join(ROOT_DIR, "lib", "lean-sphincs", "evm"))

import sphincs

_c_path = os.path.join(TOOLS_DIR, "keccak.c")
_c_hash = hashlib.sha256(open(_c_path, "rb").read()).hexdigest()[:12]
_so_path = os.path.join(TOOLS_DIR, f"libkeccak_{_c_hash}.so")
if not os.path.exists(_so_path):
    _tmp_so = f"{_so_path}.{os.getpid()}.tmp"
    try:
        subprocess.run(["cc", "-O3", "-shared", "-fPIC", _c_path, "-o", _tmp_so], check=True)
        os.replace(_tmp_so, _so_path)
    except Exception:
        if os.path.exists(_tmp_so):
            os.remove(_tmp_so)

if os.path.exists(_so_path):
    _lib = ctypes.CDLL(_so_path)
    _lib.keccak256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    _lib.keccak256.restype = None

    def fast_keccak256(data: bytes) -> bytes:
        out = ctypes.create_string_buffer(32)
        _lib.keccak256(data, len(data), out)
        return out.raw

    sphincs.keccak256 = fast_keccak256

def fast_shake256(data: bytes, length: int) -> bytes:
    return hashlib.shake_256(data).digest(length)

sphincs.shake256 = fast_shake256

CACHE_DIR = os.path.join(TOOLS_DIR, ".keycache")


def _encode_key(pk, sk):
    s, p, prf, root, b, kept, surrogates = sk
    return {
        "pk": pk.hex(),
        "s": s.hex(),
        "p": p.hex(),
        "prf": prf.hex(),
        "root": root.hex(),
        "b": b,
        "kept": [[x.hex() for x in lvl] for lvl in kept],
        "surrogates": [x.hex() for x in surrogates],
    }


def _decode_key(d):
    pk = bytes.fromhex(d["pk"])
    sk = (
        bytes.fromhex(d["s"]),
        bytes.fromhex(d["p"]),
        bytes.fromhex(d["prf"]),
        bytes.fromhex(d["root"]),
        int(d["b"]),
        [[bytes.fromhex(x) for x in lvl] for lvl in d["kept"]],
        [bytes.fromhex(x) for x in d["surrogates"]],
    )
    return pk, sk


def load_or_keygen(seed: bytes, use_cache: bool = True):
    if len(seed) != sphincs.SEED_LEN:
        sys.exit(f"seed must be {sphincs.SEED_LEN} bytes, got {len(seed)}")
    if not use_cache:
        return sphincs.keygen(seed, sphincs.STANDARD)
    os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
    os.chmod(CACHE_DIR, 0o700)
    tag = hashlib.sha256(seed + bytes([sphincs.STANDARD])).hexdigest()
    cache_path = os.path.join(CACHE_DIR, f"{tag}.json")
    if os.path.exists(cache_path):
        with open(cache_path, "r") as f:
            return _decode_key(json.load(f))
    pk, sk = sphincs.keygen(seed, sphincs.STANDARD)
    tmp_path = cache_path + f".{os.getpid()}.tmp"
    flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(_encode_key(pk, sk), f)
    os.replace(tmp_path, cache_path)
    return pk, sk


def parse_hex(s: str) -> bytes:
    if s.startswith(("0x", "0X")):
        s = s[2:]
    return bytes.fromhex(s)


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: pq_signer.py [selfcheck | pubkey <seed32_hex> | sign <seed32_hex> <msg40_hex>]")
    cmd = sys.argv[1]
    if cmd == "selfcheck":
        assert sphincs.keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        assert sphincs.keccak256(b"a" * 136).hex() == "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"
        assert fast_shake256(b"", 4).hex() == "46b9dd2b"
        t0 = time.time()
        pk, sk = load_or_keygen(bytes(32), use_cache=False)
        t1 = time.time()
        msg = bytes(range(sphincs.MSG_LEN))
        sig = sphincs.sign(sk, msg)
        t2 = time.time()
        assert sig is not None and len(sig) == 6772 and sphincs.verify(pk, msg, sig)
        print(f"selfcheck ok: pk=0x{pk.hex()} keygen={t1-t0:.2f}s sign={t2-t1:.2f}s sig_len={len(sig)}")
    elif cmd == "pubkey":
        seed = parse_hex(sys.argv[2])
        pk, _ = load_or_keygen(seed)
        sys.stdout.write("0x" + pk.hex())
    elif cmd == "sign":
        seed = parse_hex(sys.argv[2])
        msg = parse_hex(sys.argv[3])
        if len(msg) != sphincs.MSG_LEN:
            sys.exit(f"message must be {sphincs.MSG_LEN} bytes, got {len(msg)}")
        pk, sk = load_or_keygen(seed)
        sig = sphincs.sign(sk, msg)
        if sig is None:
            sys.exit("signing failed")
        assert sphincs.verify(pk, msg, sig), "internal verify failed"
        sys.stdout.write("0x" + sig.hex())
    else:
        sys.exit(f"unknown command: {cmd}")


if __name__ == "__main__":
    main()
