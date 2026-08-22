#!/usr/bin/env python3
"""BRIDGE Broker: role initialization / upstream acceptance / device enrollment / delivery construction.

Delivery object format (parsed by firmware this way; consistent with the docs spec):
  ctx   = "<id_i>|<pid>|<ver>" (ascii)
  K_rt  = HKDF(K_root, salt="BRIDGE-rt-v1",  info=ctx+"|rt",  16)   # ledger PRF key
  K_enc = HKDF(K_root, salt="BRIDGE-enc-v1", info=ctx+"|enc", 32)
  E_i   = seal(pk_i, K_root, aad=ctx)
  M     = canonical JSON {decl, PI:{id_P,ver,id_i,H_U,H_P,t}, H_L, H_P, H_E}
  σ_B   = Ed25519_sign(delivery_sk, M)
  pt    = u32 lenP ‖ P ‖ u32 lenL ‖ L_i ‖ u32 lenM ‖ M ‖ u32 64 ‖ σ_B
  W_i   = AEAD(K_enc, pt, aad=ctx)          # aad=ctx: firmware cannot obtain M before decryption
  T_i   = T\x01 ‖ u16 len(ctx) ‖ ctx ‖ u32 len(E_i) ‖ E_i ‖ u32 len(W_i) ‖ W_i

Test hooks (negative demonstration): --wrong-payload tampers P after hashing; --forge-sig tampers σ_B after signing.
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bridge_crypto import (sha256, hkdf, aead_enc, aead_dec, ed_sign,
                           ed_verify, ed_keypair, x25519_keypair, seal,
                           open_seal, ZERO12, ctx)
from roles import role_manifest_bytes, sign_manifest
from registry import Registry

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "delivery", "codec", "lzss"))
from lzss import compress as lz_compress            # Broker-side payload compression
MAGIC_T = b"T\x01"
MAGIC_R = b"R\x01"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def cmd_init(a):
    os.makedirs(os.path.join(a.var, "keys"), exist_ok=True)
    os.makedirs(os.path.join(a.var, "upstreams"), exist_ok=True)
    root = [ed_keypair() for _ in range(a.n)]
    for i, (sk, pk) in enumerate(root):
        open(os.path.join(a.var, "keys", "root-%d.sk" % i), "wb").write(sk)
        open(os.path.join(a.var, "keys", "root-%d.pk" % i), "wb").write(pk)
    with open(os.path.join(a.var, "root_pubkeys.bin"), "wb") as f:
        f.write(b"K\x01" + struct.pack("<I", a.n))
        for sk, pk in root:
            f.write(pk)
    dsk, dpk = ed_keypair()
    open(os.path.join(a.var, "keys", "delivery.sk"), "wb").write(dsk)
    open(os.path.join(a.var, "keys", "delivery.pk"), "wb").write(dpk)
    m = role_manifest_bytes(dpk)
    with open(os.path.join(a.var, "role_manifest.bin"), "wb") as f:
        f.write(sign_manifest(m, [sk for sk, _ in root], a.t))
    psk, ppk = ed_keypair()
    open(os.path.join(a.var, "keys", "publisher.sk"), "wb").write(psk)
    open(os.path.join(a.var, "keys", "publisher.pk"), "wb").write(ppk)
    bsk, bpk = x25519_keypair()
    open(os.path.join(a.var, "keys", "broker_x25519.sk"), "wb").write(bsk)
    open(os.path.join(a.var, "keys", "broker_x25519.pk"), "wb").write(bpk)
    print("broker initialized (root n=%d t=%d)" % (a.n, a.t))


def cmd_accept(a):
    reg = Registry(a.var)
    data = open(a.submission, "rb").read()
    assert data[:2] == b"U\x01", "bad upstream magic"
    (la,) = struct.unpack("<H", data[2:4])
    aad = data[4:4 + la]
    pos = 4 + la
    (le,) = struct.unpack("<I", data[pos:pos + 4])
    E_u = data[pos + 4:pos + 4 + le]
    pos += 4 + le
    (lc,) = struct.unpack("<I", data[pos:pos + 4])
    C_u = data[pos + 4:pos + 4 + lc]
    bsk = open(os.path.join(a.var, "keys", "broker_x25519.sk"), "rb").read()
    k_u = open_seal(bsk, E_u, aad)
    body = aead_dec(k_u, ZERO12, C_u, b"upstream")
    s_end = body.index(b"}")
    S = json.loads(body[:s_end + 1])
    sig = body[s_end + 1:s_end + 65]
    A = body[s_end + 65:]
    p_pk = open(os.path.join(a.var, "keys", "publisher.pk"), "rb").read()
    if not ed_verify(p_pk, sig, body[:s_end + 1]):
        sys.exit("REJECT: bad publisher signature")
    if sha256(A).hex() != S["H_A"]:
        sys.exit("REJECT: artifact digest mismatch")
    if S["alg"] != "sha256":
        sys.exit("REJECT: unsupported alg")
    pid, ver = S["pid"], int(S["ver"])
    if ver <= reg.max_ver(pid):
        sys.exit("REJECT: stale version %d (max seen %d)" % (ver, reg.max_ver(pid)))
    if abs(int(time.time()) - int(S["t"])) > 3600:
        sys.exit("REJECT: timestamp outside freshness window")
    dest = os.path.join(a.var, "upstreams", "%s-%d.elf" % (pid, ver))
    shutil.copyfileobj(open(a.submission, "rb"), open(dest, "wb"))  # retain the original submission
    aelf = os.path.join(a.var, "upstreams", "%s-%d.artifact" % (pid, ver))
    with open(aelf, "wb") as f:
        f.write(A)
    H_U = sha256(data).hex()
    reg.accept_upstream(pid, ver, H_U, aelf)
    print("accepted upstream %s ver=%d (H_U=%s…)" % (pid, ver, H_U[:16]))


def cmd_register(a):
    reg = Registry(a.var)
    data = open(a.reg_file, "rb").read()
    assert data[:2] == MAGIC_R, "bad reg file magic"
    (lc,) = struct.unpack("<I", data[2:6])
    C_i = data[6:6 + lc]
    (lp,) = struct.unpack("<I", data[6 + lc:10 + lc])
    pk_i = data[10 + lc:10 + lc + lp]
    (li,) = struct.unpack("<I", data[10 + lc + lp:14 + lc + lp])
    id_i = data[14 + lc + lp:14 + lc + lp + li].decode()
    reg.add_device(id_i, pk_i.hex())
    print("registered device %s (C_i %s…)" % (id_i, C_i.hex()[:8]))


def cmd_deliver(a):
    reg = Registry(a.var)
    dev = reg.devices().get(a.id)
    if not dev:
        sys.exit("REJECT: unknown device id")
    pk_i = bytes.fromhex(dev["pk_i"])
    up = reg.upstreams().get(a.pid, {}).get(str(a.ver))
    if not up:
        sys.exit("REJECT: unknown upstream %s ver=%s" % (a.pid, a.ver))
    c = ctx(a.id, a.pid, str(a.ver))
    K_root = os.urandom(32)
    K_rt = hkdf(K_root, salt=b"BRIDGE-rt-v1", info=c + b"|rt", length=16)
    K_enc = hkdf(K_root, salt=b"BRIDGE-enc-v1", info=c + b"|enc", length=32)

    work = os.path.join(a.var, "work.elf")
    shutil.copy(up["path"], work)
    L_path = os.path.join(a.var, "L.bin")
    r = subprocess.run([sys.executable, os.path.join(ROOT, "runtime", "gen", "gen_ledger.py"),
                        work, "--key", K_rt.hex(), "--out", L_path,
                        "--table", str(a.table), "--no-embed-key"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("gen_ledger failed: %s" % r.stderr)
    L = open(L_path, "rb").read()

    P_path = os.path.join(a.var, "P.bin")
    r = subprocess.run(["llvm-objcopy", "-O", "binary", up["path"], P_path],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("objcopy failed: %s" % r.stderr)
    P = open(P_path, "rb").read()
    P = lz_compress(P)                                # delivered artifact is now P_cz (compressed)

    # Ledger install address + text base: read from payload ELF symbols (delivered to the device, authenticated via σ_B).
    # T_BASE = __text_start__: the device uses this to locate the content address of __bb_verify (text_base+off+4),
    # used for runtime protection and E1 attack injection (the A1/A2 byte tampering is applied to the verify-block content).
    r = subprocess.run(["llvm-nm", work], capture_output=True, text=True)
    lvma = 0
    tbase = 0
    for line in r.stdout.splitlines():
        if "__ledger_vma__" in line:
            lvma = int(line.split()[0], 16)
        if "__text_start__" in line:
            tbase = int(line.split()[0], 16)
    if not lvma:
        sys.exit("__ledger_vma__ not found in payload ELF")
    if not tbase:
        sys.exit("__text_start__ not found in payload ELF")

    E_i = seal(pk_i, K_root, aad=c)
    M = canonical({"decl": "BRIDGE delivery v1", "comp": "lzss", "PI": {
        "id_P": a.pid, "ver": a.ver, "id_i": a.id, "H_U": up["H_U"],
        "H_P": sha256(P).hex(), "t": int(time.time()), "L_VMA": lvma, "T_BASE": tbase},
        "H_L": sha256(L).hex(), "H_P": sha256(P).hex(),
        "H_E": sha256(E_i).hex()})
    dsk = open(os.path.join(a.var, "keys", "delivery.sk"), "rb").read()
    sig = ed_sign(dsk, M)
    if a.forge_sig:                          # test hook: wrong key / flip a byte
        sig = bytearray(sig)
        sig[0] ^= 1
        sig = bytes(sig)
    if a.wrong_payload:                      # test hook: tamper P after M (containing H_P) is signed
        P = bytearray(P)
        P[0x400 if len(P) > 0x400 else 0] ^= 1
        P = bytes(P)

    pt = (struct.pack("<I", len(P)) + P
          + struct.pack("<I", len(L)) + L
          + struct.pack("<I", len(M)) + M
          + struct.pack("<I", 64) + sig)
    W = aead_enc(K_enc, ZERO12, pt, aad=c)
    T = (MAGIC_T + struct.pack("<H", len(c)) + c
         + struct.pack("<I", len(E_i)) + E_i
         + struct.pack("<I", len(W)) + W)
    out = os.path.join(a.var, "delivery_%s.bin" % a.id)
    open(out, "wb").write(T)
    print("delivery T_i -> %s" % out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--var", default="delivery/var")
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init")
    i.add_argument("--n", type=int, default=3)
    i.add_argument("--t", type=int, default=2)

    ac = sub.add_parser("accept")
    ac.add_argument("--submission", required=True)

    rg = sub.add_parser("register")
    rg.add_argument("--reg-file", required=True)

    d = sub.add_parser("deliver")
    d.add_argument("--pid", required=True)
    d.add_argument("--ver", type=int, required=True)
    d.add_argument("--id", required=True)
    d.add_argument("--table", type=int, default=256)
    d.add_argument("--wrong-payload", action="store_true", help=argparse.SUPPRESS)
    d.add_argument("--forge-sig", action="store_true", help=argparse.SUPPRESS)

    a = ap.parse_args()
    if a.cmd == "init":
        cmd_init(a)
    elif a.cmd == "accept":
        cmd_accept(a)
    elif a.cmd == "register":
        cmd_register(a)
    elif a.cmd == "deliver":
        cmd_deliver(a)


if __name__ == "__main__":
    main()
