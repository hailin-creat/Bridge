#!/usr/bin/env python3
"""Task 4: Publisher upstream submission (self-decrypt roundtrip + field checks).
Run: python3 delivery/test/test_publisher.py"""
import sys, os, struct, json, tempfile, shutil, subprocess
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "framework"))

from bridge_crypto import (sha256, aead_dec, ed_verify, ed_keypair,
                           x25519_keypair, open_seal, ZERO12)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def test_roundtrip(tmp_path):
    p_sk, p_pk = ed_keypair()
    b_sk, b_pk = x25519_keypair()
    skf = os.path.join(tmp_path, "p_sk")
    bkf = os.path.join(tmp_path, "b_pk")
    open(skf, "wb").write(p_sk)
    open(bkf, "wb").write(b_pk)
    art = os.path.join(tmp_path, "a.bin")
    open(art, "wb").write(b"ARTIFACT-BYTES")
    out = os.path.join(tmp_path, "u.bin")
    subprocess.run([sys.executable, os.path.join(ROOT, "delivery", "framework", "publisher.py"),
                    "submit", art, "--pid", "demo", "--ver", "1",
                    "--sk", skf, "--broker-pk", bkf, "--out", out],
                   check=True, capture_output=True)
    data = open(out, "rb").read()
    assert data[:2] == b"U\x01"
    (la,) = struct.unpack("<H", data[2:4])
    aad = data[4:4 + la]
    assert aad == b"up|demo|1"
    pos = 4 + la
    (le,) = struct.unpack("<I", data[pos:pos + 4])
    k_u = open_seal(b_sk, data[pos + 4:pos + 4 + le], aad)
    pos += 4 + le
    (lc,) = struct.unpack("<I", data[pos:pos + 4])
    body = aead_dec(k_u, ZERO12, data[pos + 4:pos + 4 + lc], b"upstream")
    s_end = body.index(b"}")
    S = json.loads(body[:s_end + 1])
    assert S["pid"] == "demo" and S["ver"] == 1 and S["alg"] == "sha256"
    assert S["H_A"] == sha256(b"ARTIFACT-BYTES").hex()
    sig = body[s_end + 1:s_end + 65]
    assert ed_verify(p_pk, sig, body[:s_end + 1])
    assert body[s_end + 65:] == b"ARTIFACT-BYTES"


if __name__ == "__main__":
    tmp_path = tempfile.mkdtemp(prefix="bridge_t4_")
    try:
        tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
        for t in tests:
            t(tmp_path)
            print("ok %s" % t.__name__)
        print("ALL PASS")
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)
