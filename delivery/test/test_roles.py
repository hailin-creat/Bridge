#!/usr/bin/env python3
"""Task 3: root 多签 RoleManifest 测试。
Run: python3 delivery/test/test_roles.py"""
import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "framework"))

from roles import role_manifest_bytes, sign_manifest, verify_manifest
from bridge_crypto import ed_keypair


def make_roots(n=3):
    return [ed_keypair() for _ in range(n)]


def test_valid_two_of_three():
    roots = make_roots()
    _, dpk = ed_keypair()
    m = role_manifest_bytes(dpk)
    art = sign_manifest(m, [r[0] for r in roots[:2]], t=2)
    assert verify_manifest(art, [r[1] for r in roots], t=2) == dpk


def test_one_sig_rejected():
    roots = make_roots()
    _, dpk = ed_keypair()
    m = role_manifest_bytes(dpk)
    art = sign_manifest(m, [roots[0][0]], t=1)      # 只有 1 份签名
    try:
        verify_manifest(art, [r[1] for r in roots], t=2)
        assert False, "1-of-3 signature must be rejected at t=2"
    except ValueError:
        pass


def test_same_key_twice_rejected():
    roots = make_roots()
    _, dpk = ed_keypair()
    m = role_manifest_bytes(dpk)
    art = sign_manifest(m, [roots[0][0], roots[0][0]], t=2)   # 同一把签两次
    try:
        verify_manifest(art, [r[1] for r in roots], t=2)
        assert False, "duplicate signer must not count as 2"
    except ValueError:
        pass


def test_tampered_manifest_rejected():
    roots = make_roots()
    _, dpk = ed_keypair()
    m = role_manifest_bytes(dpk)
    art = bytearray(sign_manifest(m, [r[0] for r in roots], t=2))
    art[10] ^= 1                                     # 篡改 manifest 字节
    try:
        verify_manifest(bytes(art), [r[1] for r in roots], t=2)
        assert False, "tampered manifest must fail verification"
    except ValueError:
        pass


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok %s" % t.__name__)
    print("ALL PASS")
