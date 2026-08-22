#!/usr/bin/env python3
"""Task 5: Broker full chain (init->accept->register->deliver->device-side simulated decrypt+verify).
Run: python3 delivery/test/test_broker.py"""
import sys, os, struct, json, tempfile, shutil, subprocess
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "framework"))

from bridge_crypto import (sha256, hkdf, aead_dec, ed_verify, x25519_keypair,
                           x25519_shared, open_seal, ZERO12, ctx)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PY = os.path.join(ROOT, "delivery", "framework")


def run(args, cwd=ROOT):
    return subprocess.run([sys.executable, os.path.join(PY, "broker.py")]
                          + ["--var"] + [args[0]] + args[1:],
                          capture_output=True, text=True)


def run_pub(var, elf, pid, ver):
    subprocess.run([sys.executable, os.path.join(PY, "publisher.py"), "submit", elf,
                    "--pid", pid, "--ver", str(ver),
                    "--sk", os.path.join(var, "keys", "publisher.sk"),
                    "--broker-pk", os.path.join(var, "keys", "broker_x25519.pk"),
                    "--out", os.path.join(var, "upstream.bin")],
                   check=True, capture_output=True)


def test_broker_flow(tmp_path):
    var = os.path.join(tmp_path, "var")
    os.makedirs(var)
    r = run([var, "init", "--n", "3", "--t", "2"])
    assert r.returncode == 0, r.stderr

    # Phase 1: publish + accept (A = delivery payload ELF, TABLE=256, contains __ledger_vma__ symbol)
    elf = os.path.join(ROOT, "delivery", "var", "app_payload.elf")
    if not os.path.exists(elf):
        subprocess.run(["bash", "delivery/payload/build.sh"], check=True, cwd=ROOT,
                       capture_output=True)
    assert os.path.exists(elf), "run bash delivery/payload/build.sh first"
    run_pub(var, elf, "demo", 1)
    r = run([var, "accept", "--submission", os.path.join(var, "upstream.bin")])
    assert r.returncode == 0, r.stderr
    assert "accepted" in r.stdout

    # freshness: duplicate version is rejected
    run_pub(var, elf, "demo", 1)
    r = run([var, "accept", "--submission", os.path.join(var, "upstream.bin")])
    assert r.returncode != 0 and "stale" in (r.stdout + r.stderr)

    # Phase 2: device registration
    dev_sk, dev_pk = x25519_keypair()
    id_i = sha256(dev_pk).hex()[:16]
    regfile = os.path.join(tmp_path, "reg.bin")
    with open(regfile, "wb") as f:
        f.write(b"R\x01" + struct.pack("<I", 16) + bytes(16)
                + struct.pack("<I", 32) + dev_pk
                + struct.pack("<I", len(id_i)) + id_i.encode())
    r = run([var, "register", "--reg-file", regfile])
    assert r.returncode == 0, r.stderr

    # Phase 3: delivery construction
    r = run([var, "deliver", "--pid", "demo", "--ver", "1", "--id", id_i])
    assert r.returncode == 0, r.stderr

    # Phase 4 (device-side simulation): parse T_i, decrypt K_root, verify σ_B, four-hash check
    T = open(os.path.join(var, "delivery_%s.bin" % id_i), "rb").read()
    assert T[:2] == b"T\x01"
    (lc,) = struct.unpack("<H", T[2:4])
    c = T[4:4 + lc]
    assert c == ctx(id_i, "demo", "1")
    pos = 4 + lc
    (le,) = struct.unpack("<I", T[pos:pos + 4])
    E_i = T[pos + 4:pos + 4 + le]
    pos += 4 + le
    (lw,) = struct.unpack("<I", T[pos:pos + 4])
    W = T[pos + 4:pos + 4 + lw]

    K_root = open_seal(dev_sk, E_i, aad=c)
    K_enc = hkdf(K_root, salt=b"BRIDGE-enc-v1", info=c + b"|enc", length=32)
    K_rt = hkdf(K_root, salt=b"BRIDGE-rt-v1", info=c + b"|rt", length=16)
    pt = aead_dec(K_enc, ZERO12, W, aad=c)
    p = 0
    (lp,) = struct.unpack("<I", pt[p:p + 4]); p += 4
    P = pt[p:p + lp]; p += lp
    (ll,) = struct.unpack("<I", pt[p:p + 4]); p += 4
    L = pt[p:p + ll]; p += ll
    (lm,) = struct.unpack("<I", pt[p:p + 4]); p += 4
    M = pt[p:p + lm]; p += lm
    (ls,) = struct.unpack("<I", pt[p:p + 4]); p += 4
    sig = pt[p:p + ls]

    d_pk = open(os.path.join(var, "keys", "delivery.pk"), "rb").read()
    assert ed_verify(d_pk, sig, M), "σ_B must verify"
    obj = json.loads(M.decode())
    assert obj["PI"]["id_i"] == id_i and obj["PI"]["ver"] == 1
    # L_VMA must equal the payload ELF's __ledger_vma__ symbol value (layout varies with build, read dynamically)
    r = subprocess.run(["llvm-nm", elf], capture_output=True, text=True)
    lvma = int([l.split()[0] for l in r.stdout.splitlines()
                if "__ledger_vma__" in l][0], 16)
    tbase = int([l.split()[0] for l in r.stdout.splitlines()
                 if "__text_start__" in l][0], 16)
    assert obj["PI"]["L_VMA"] == lvma
    assert obj["PI"]["T_BASE"] == tbase, "T_BASE must equal the payload __text_start__"
    assert obj["H_P"] == sha256(P).hex()
    assert obj["H_L"] == sha256(L).hex()
    assert obj["H_E"] == sha256(E_i).hex()
    # compressed delivery: P is now P_cz (the compressed delivery artifact), H_P covers it; the manifest declares the lzss recovery transform
    # (the final executed object is the decompression product — verified end-to-end by demo.sh in Task 4).
    assert obj["comp"] == "lzss", "manifest must declare the lzss recovery transform"
    # the delivered ledger carries only tags, not a key (broker --no-embed-key): the key field is zero;
    # the device derives K_rt from the device-bound K_root at acceptance and writes it into the ledger key field. Check: the keyless image's
    # key field is 0, while its per-block tags match byte-for-byte the (key-embedded) reference image generated with K_rt —
    # i.e. tags are still computed under K_rt, only the key is not shipped in cleartext with the delivery object.
    work = os.path.join(tmp_path, "work.elf"); shutil.copyfile(elf, work)
    ref = os.path.join(tmp_path, "ref.bin")
    subprocess.run([sys.executable, os.path.join(ROOT, "runtime", "gen", "gen_ledger.py"),
                    work, "--key", K_rt.hex(), "--out", ref, "--table", "256"],
                   check=True, capture_output=True)
    refimg = open(ref, "rb").read()
    assert L[0:4] == refimg[0:4] == struct.pack("<I", 0x42524944)
    assert L[8:24] == b"\x00" * 16, "delivered ledger carries NO cleartext key (keyless)"
    assert refimg[8:24] == K_rt, "reference (embedded) image carries K_rt"
    assert L[24:] == refimg[24:], "per-block tags match the K_rt-keyed reference"


if __name__ == "__main__":
    tmp_path = tempfile.mkdtemp(prefix="bridge_t5_")
    try:
        tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
        for t in tests:
            t(tmp_path)
            print("ok %s" % t.__name__)
        print("ALL PASS")
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)
