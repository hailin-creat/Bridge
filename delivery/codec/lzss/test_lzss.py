#!/usr/bin/env python3
"""LZSS Python<->C byte-exact interop: C decompress(Python compress) == original.
Run: python3 delivery/codec/lzss/test_lzss.py"""
import subprocess, sys, os, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "delivery", "codec", "lzss"))
from lzss import compress


def build_host():
    src = os.path.join(ROOT, "delivery", "codec", "lzss", "lzss_host.c")
    lzss = os.path.join(ROOT, "delivery", "codec", "lzss", "lzss.c")
    binp = tempfile.mktemp(prefix="lzss_host_")
    r = subprocess.run(["clang", "-O2", "-I", os.path.join(ROOT, "delivery", "codec", "lzss"),
                        src, lzss, "-o", binp], capture_output=True, text=True)
    assert r.returncode == 0, "host build failed: %s" % r.stderr
    return binp


def c_decompress(host, data):
    r = subprocess.run([host, data.hex()], capture_output=True, text=True)
    assert r.returncode == 0, "host run failed: %s" % r.stderr
    h = r.stdout.strip()
    return bytes.fromhex(h) if h else b""


def test_cross_impl_roundtrip():
    host = build_host()
    cases = [b"", b"a", b"abcdefgh", b"aaaaaaaaaaaaaaaa",
             b"abcabcabcabcabcabc", b"the quick brown fox " * 50,
             bytes(range(256)) * 4]
    for x in cases:
        got = c_decompress(host, compress(x))
        assert got == x, "C decompress(Python compress) != original (len %d)" % len(x)


if __name__ == "__main__":
    test_cross_impl_roundtrip()
    print("lzss cross-impl interop OK")
