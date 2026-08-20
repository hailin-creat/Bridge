#!/usr/bin/env python3
"""Task 2: bridge_crypto KAT + roundtrip + tamper tests.
Run: python3 delivery/test/test_bridge_crypto.py"""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from delivery.framework.bridge_crypto import (
    sha256, hkdf, aead_enc, aead_dec, ed_sign, ed_verify, ed_keypair,
    x25519_keypair, x25519_shared, seal, open_seal, ZERO12, ctx)


def test_hkdf_kat1():
    # RFC 5869 A.1: HKDF-SHA256
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = hkdf(ikm, salt, info, 42)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a"
                         "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")


def test_x25519_kat():
    # RFC 7748 6.1: X25519
    alice_sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bob_sk = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pk = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519_shared(alice_sk, bob_pk) == shared


def test_ed25519_roundtrip():
    sk, pk = ed_keypair()
    sig = ed_sign(sk, b"hello")
    assert ed_verify(pk, sig, b"hello") is True
    assert ed_verify(pk, sig, b"hello!") is False


def test_aead_roundtrip_and_tamper():
    k = bytes(range(32))
    ct = aead_enc(k, ZERO12, b"payload", b"aad")
    assert aead_dec(k, ZERO12, ct, b"aad") == b"payload"
    bad = bytearray(ct)
    bad[10] ^= 1
    try:
        aead_dec(k, ZERO12, bytes(bad), b"aad")
        assert False, "tampered ciphertext must fail AEAD"
    except Exception:
        pass


def test_seal_roundtrip():
    sk, pk = x25519_keypair()
    blob = seal(pk, b"kroot", b"ctx")
    assert open_seal(sk, blob, b"ctx") == b"kroot"


def test_ctx_bytes():
    assert ctx("abc", "demo", "1") == b"abc|demo|1"


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok %s" % t.__name__)
    print("ALL PASS")
