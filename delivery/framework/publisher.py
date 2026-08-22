#!/usr/bin/env python3
"""BRIDGE Publisher: phase-one upstream submission (provenance declaration + Ed25519 signature + hybrid encryption).

Upstream format (parsed on the Broker side by broker.py):
  S   = canonical JSON {pid, H_A, alg:"sha256", t:unix, ver}
  aad = "up|<pid>|<ver>" (plaintext placed in the header: needed before decryption; the context label leaks nothing)
  E_u = seal(broker_pk, k_u, aad)          # X25519 ephemeral sealing of the session key
  C_u = AEAD_{k_u}(S ‖ σ_P ‖ A, aad="upstream")
  U_0 = U\x01 ‖ u16 len(aad) ‖ aad ‖ u32 len(E_u) ‖ E_u ‖ u32 len(C_u) ‖ C_u
"""
import argparse
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bridge_crypto import sha256, aead_enc, ed_sign, seal, ZERO12

MAGIC = b"U\x01"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def build_submission(A: bytes, pid: str, ver: int, p_sk: bytes,
                     broker_pk: bytes, t: int = None) -> bytes:
    S = canonical({"pid": pid, "H_A": sha256(A).hex(), "alg": "sha256",
                   "t": int(time.time()) if t is None else int(t), "ver": ver})
    sig = ed_sign(p_sk, S)
    k_u = os.urandom(32)
    aad = ("up|%s|%d" % (pid, ver)).encode()
    E_u = seal(broker_pk, k_u, aad)
    C_u = aead_enc(k_u, ZERO12, S + sig + A, b"upstream")
    return (MAGIC + struct.pack("<H", len(aad)) + aad
            + struct.pack("<I", len(E_u)) + E_u
            + struct.pack("<I", len(C_u)) + C_u)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("submit", help="build and write an upstream submission")
    s.add_argument("artifact")
    s.add_argument("--pid", required=True)
    s.add_argument("--ver", type=int, required=True)
    s.add_argument("--sk", required=True)
    s.add_argument("--broker-pk", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--t", type=int, default=None, help=argparse.SUPPRESS)  # freeze test: stale timestamp
    a = ap.parse_args()
    p_sk = open(a.sk, "rb").read()
    b_pk = open(a.broker_pk, "rb").read()
    A = open(a.artifact, "rb").read()
    open(a.out, "wb").write(build_submission(A, a.pid, a.ver, p_sk, b_pk, a.t))
    print("upstream submission -> %s" % a.out)


if __name__ == "__main__":
    main()
