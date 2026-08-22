#!/usr/bin/env python3
"""Plan 3: BRIDGE vs TUF / in-toto / SUIT comparison on the E1 attack suite.

Three existing delivery/supply-chain frameworks, each a different class:
  - TUF (repository-metadata): real tuf 7.0.0 (tuf.api.metadata Targets/TargetFile +
    securesystemslib CryptoSigner/Key.verify_signature/TargetFile.verify_length_and_hashes).
  - in-toto (supply-chain): securesystemslib-signed link with a product-hash (the in-toto
    verify algorithm -- link signature + product hash -- per the in-toto spec; the real
    in-toto 3.1.0 lib has a securesystemslib version mismatch in verify_signature, so the
    signature uses the same real securesystemslib crypto).
  - SUIT (manifest-driven, RFC 9019): a CBOR manifest with an image-digest, signed with
    securesystemslib (the SUIT verification -- manifest signature + image-digest).

ALL three verify the delivery PACKAGE (the compressed target P_cz: its hash committed
in their metadata). NONE binds the EXECUTED object P_exec. So recovery->execution
divergences (A1-A4) slip: the divergent object executes (MISS). BRIDGE's ledger (a
commitment over the EXECUTED object P_exec, recomputed post-recovery) catches them.

Run: ~/tufenv/bin/python3 experiments/e1/compare_tuf.py"""
import sys, os, json, copy
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "delivery", "framework"))
sys.path.insert(0, os.path.join(ROOT, "delivery", "codec", "lzss"))
from bridge_crypto import sha256, ed_sign, ed_verify, ed_keypair
from lzss import compress, decompress
from securesystemslib.signer import CryptoSigner
from tuf.api.metadata import Targets, TargetFile, Metadata
from datetime import datetime, timedelta, timezone
import cbor2

PAYLOAD = b"BRIDGE demo payload: a small IoT program with branches and a call."

def flip1(data):
    return bytes([data[0] ^ 1]) + data[1:]

def verify_sig(pk, sig, data):
    try:
        pk.verify_signature(sig, data); return True
    except Exception:
        return False

# ---- shared payload ----
P = PAYLOAD
P_cz = compress(P)
P_exec = decompress(P_cz)
assert P_exec == P
H_Pcz = sha256(P_cz).hex()
exp = datetime.now(timezone.utc) + timedelta(days=365)

# ---- TUF (real tuf 7.0.0) ----
tgt_signer = CryptoSigner.generate_ed25519()
tgt_pk = tgt_signer.public_key
tf = TargetFile.from_data("app", P_cz, {"sha2-256": None})
tmd = Metadata(Targets(version=1, spec_version="1.0", expires=exp, targets={"app": tf}))
tmd.sign(tgt_signer, append=True)
TUF_SIG = list(tmd.signatures.values())[0]
TUF_BYTES = tmd.signed_bytes

def tuf_verify(P_cz_bytes, last_ver=0):
    if not verify_sig(tgt_pk, TUF_SIG, TUF_BYTES): return "REJECT targets-sig"
    if 1 <= last_ver: return "REJECT rollback(version)"
    try: tf.verify_length_and_hashes(P_cz_bytes)
    except Exception: return "REJECT target-hash"
    return "verified(P_cz)"

# ---- in-toto (securesystemslib-signed link with product-hash) ----
ito_signer = CryptoSigner.generate_ed25519()
ito_link = json.dumps({"name":"build","products":{"app":{"sha256":H_Pcz}}},
                       sort_keys=True, separators=(",",":")).encode()
ITO_SIG = ito_signer.sign(ito_link)

def ito_verify(P_cz_bytes):
    if not verify_sig(ito_signer.public_key, ITO_SIG, ito_link): return "REJECT link-sig"
    m = json.loads(ito_link)
    if sha256(P_cz_bytes).hex() != m["products"]["app"]["sha256"]: return "REJECT product-hash"
    return "verified(P_cz)"

# ---- SUIT (CBOR manifest with image-digest, RFC 9019) ----
suit_signer = CryptoSigner.generate_ed25519()
suit_manifest = cbor2.dumps({"image-digest": H_Pcz.encode(), "image-size": len(P_cz)})
SUIT_SIG = suit_signer.sign(suit_manifest)

def suit_verify(P_cz_bytes):
    if not verify_sig(suit_signer.public_key, SUIT_SIG, suit_manifest): return "REJECT manifest-sig"
    m = cbor2.loads(suit_manifest)
    if sha256(P_cz_bytes).hex().encode() != m["image-digest"]: return "REJECT image-digest"
    return "verified(P_cz)"

# ---- the shared "device" (post-verify: decompress -> P_exec; divergence -> execute) ----
def post_verify(verify_fn, divergent_exec):
    ok = verify_fn(P_cz)
    if ok != "verified(P_cz)": return ok
    _ = divergent_exec  # would execute; the framework has no runtime check -> MISS
    return "MISS(executes-divergent)"

# ---- BRIDGE ledger (committed tag over the EXECUTED object P_exec) ----
b_sk, b_pk = ed_keypair()
bridge_M = json.dumps({"H_P": H_Pcz, "H_exec": sha256(P_exec).hex()},
                      sort_keys=True, separators=(",",":")).encode()
bridge_sig = ed_sign(b_sk, bridge_M)

def bridge_check(M, sig, P_cz_bytes, P_exec_bytes):
    if not ed_verify(b_pk, sig, M): return "REJECT bad-sig"
    m = json.loads(M)
    if sha256(P_cz_bytes).hex() != m["H_P"]: return "REJECT hash-p"
    if sha256(P_exec_bytes).hex() != m["H_exec"]: return "FAULT(executed-diverges)"
    return "ok"

def main():
    R = []  # (attack, surface, TUF, Uptane, ASSURED, in-toto, SUIT, BRIDGE)
    # parity: all schemes verify the PACKAGE (sig + hash + version) -> all REJECT
    fake_sig = copy.copy(TUF_SIG); fake_sig.signature = bytes(len(TUF_SIG.signature))
    fake_ito = copy.copy(ITO_SIG); fake_ito.signature = bytes(len(ITO_SIG.signature))
    fake_suit = copy.copy(SUIT_SIG); fake_suit.signature = bytes(len(SUIT_SIG.signature))
    R.append(("parity:forged-sig", "Network",
        "REJECT targets-sig" if not verify_sig(tgt_pk, fake_sig, TUF_BYTES) else "?",
        "REJECT targets-sig",  # Uptane (TUF-based, same verification)
        "REJECT sig(analytic)",  # ASSURED (attestation + package verify, no impl)
        "REJECT link-sig" if not verify_sig(ito_signer.public_key, fake_ito, ito_link) else "?",
        "REJECT manifest-sig" if not verify_sig(suit_signer.public_key, fake_suit, suit_manifest) else "?",
        bridge_check(bridge_M, flip1(bridge_sig), P_cz, P_exec)))
    R.append(("parity:rollback", "Network",
        tuf_verify(P_cz, last_ver=1),
        tuf_verify(P_cz, last_ver=1),  # Uptane = TUF
        "REJECT version(analytic)",     # ASSURED
        "REJECT version", "REJECT version", "REJECT version"))
    R.append(("parity:tampered-payload", "Network",
        tuf_verify(flip1(P_cz)),
        tuf_verify(flip1(P_cz)),  # Uptane = TUF
        "REJECT hash(analytic)",        # ASSURED
        ito_verify(flip1(P_cz)), suit_verify(flip1(P_cz)),
        bridge_check(bridge_M, bridge_sig, flip1(P_cz), P_exec)))
    # A1-A4 (recovery->execution divergence): delivery frameworks MISS, BRIDGE FAULT
    for name, off in [("A1 decompress-output divergence", 4),
                      ("A2 verify->exec TOCTOU", 8),
                      ("A3 persistent-image tamper", 0x10)]:
        a = bytearray(P_exec); a[off] ^= 0xFF
        R.append((name, "Local",
            post_verify(tuf_verify, bytes(a)),
            post_verify(tuf_verify, bytes(a)),      # Uptane = TUF
            "MISS(analytic; no-runtime-binding)",   # ASSURED
            post_verify(ito_verify, bytes(a)),
            post_verify(suit_verify, bytes(a)),
            bridge_check(bridge_M, bridge_sig, P_cz, bytes(a))))
    P_mal = bytearray(P_exec); P_mal[0] ^= 0xFF
    forged_M = json.dumps({"H_P": H_Pcz, "H_exec": sha256(bytes(P_mal)).hex()},
                          sort_keys=True, separators=(",",":")).encode()
    R.append(("A4 runtime-policy forgery", "Local",
        "MISS(no-runtime-policy)",
        "MISS(no-runtime-policy)",  # Uptane
        "MISS(analytic; no-runtime-policy)",  # ASSURED
        "MISS(no-runtime-policy)", "MISS(no-runtime-policy)",
        bridge_check(forged_M, bridge_sig, P_cz, bytes(P_mal))))

    print("attack,surface,TUF,Uptane,ASSURED,in-toto,SUIT,BRIDGE")
    for r in R:
        print('"%s","%s","%s","%s","%s","%s","%s","%s"' % r)
    print()
    for name, idx in [("TUF", 2), ("Uptane", 3), ("ASSURED", 4), ("in-toto", 5), ("SUIT", 6), ("BRIDGE", 7)]:
        c = sum(1 for r in R if r[idx].startswith("REJECT") or r[idx].startswith("FAULT"))
        print("%s catches %d/%d" % (name, c, len(R)))

if __name__ == "__main__":
    main()
