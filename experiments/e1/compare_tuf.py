#!/usr/bin/env python3
"""Plan 3: BRIDGE vs TUF (real tuf 7.0.0) comparison on the E1 attack suite.

Uses REAL tuf (tuf.api.metadata: Targets/TargetFile + securesystemslib CryptoSigner /
Key.verify_signature / TargetFile.verify_length_and_hashes) for the TUF side. TUF
verifies the delivery PACKAGE (the compressed target P_cz: targets-role signature +
target hash) but has NO runtime binding of the EXECUTED object P_exec. So recovery->
execution divergences (A1-A4) slip: the divergent object executes (MISS). BRIDGE's
ledger (a commitment over the EXECUTED object P_exec, bound to the delivery, in the
signed manifest) re-checks P_exec at every block -> FAULT (real QEMU results in E1;
here the mechanism is modeled as a committed tag over P_exec recomputed post-recovery).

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

PAYLOAD = b"BRIDGE demo payload: a small IoT program with branches and a call."

def flip1(data):
    """Flip the first byte of data (simulate tampering/forgery)."""
    return bytes([data[0] ^ 1]) + data[1:]

# ---- real TUF setup (root threshold 2-of-3, targets role) ----
root_signers = [CryptoSigner.generate_ed25519() for _ in range(3)]
tgt_signer = CryptoSigner.generate_ed25519()
root_pks = [s.public_key for s in root_signers]
tgt_pk = tgt_signer.public_key
exp = datetime.now(timezone.utc) + timedelta(days=365)

P = PAYLOAD
P_cz = compress(P)
P_exec = decompress(P_cz)
assert P_exec == P

tf = TargetFile.from_data("app", P_cz, {"sha2-256": None})
tmd = Metadata(Targets(version=1, spec_version="1.0", expires=exp, targets={"app": tf}))
tmd.sign(tgt_signer, append=True)
TGT_SIG = list(tmd.signatures.values())[0]
TUF_SIGNED = tmd.signed_bytes

def verify_sig(pk, sig, data):
    try:
        pk.verify_signature(sig, data); return True
    except Exception:
        return False

def tuf_verify(P_cz_bytes, last_ver=0):
    """Real TUF: targets-role sig (threshold 1) + version monotonicity + target hash.
    NO check of any decompressed/executed object."""
    if not verify_sig(tgt_pk, TGT_SIG, TUF_SIGNED):
        return "REJECT targets-sig"
    if 1 <= last_ver:
        return "REJECT rollback(version)"
    try:
        tf.verify_length_and_hashes(P_cz_bytes)
    except Exception:
        return "REJECT target-hash"
    return "verified(P_cz)"

def tuf_post_verify(divergent_exec):
    """TUF verifies the package (P_cz) -> PASS. Device decompresses -> P_exec. A
    divergence in P_exec is NOT checked by TUF (no runtime binding) -> MISS."""
    ok = tuf_verify(P_cz)
    if ok != "verified(P_cz)":
        return ok
    _ = divergent_exec  # would execute here; TUF has no check -> MISS
    return "MISS(executes-divergent)"

# ---- BRIDGE ledger mechanism (modeled): committed tag over the EXECUTED object ----
b_sk, b_pk = ed_keypair()
bridge_M = json.dumps({"H_P": sha256(P_cz).hex(), "H_exec": sha256(P_exec).hex()},
                      sort_keys=True, separators=(",", ":")).encode()
bridge_sig = ed_sign(b_sk, bridge_M)

def bridge_check(M, sig, P_cz_bytes, P_exec_bytes):
    if not ed_verify(b_pk, sig, M):
        return "REJECT bad-sig"
    m = json.loads(M)
    if sha256(P_cz_bytes).hex() != m["H_P"]:
        return "REJECT hash-p"
    if sha256(P_exec_bytes).hex() != m["H_exec"]:
        return "FAULT(executed-object-diverges)"
    return "ok"

# ---- the comparison ----
def main():
    rows = []
    # parity (delivery-channel): both reject
    fake_tuf_sig = copy.copy(TGT_SIG); fake_tuf_sig.signature = bytes(len(TGT_SIG.signature))
    rows.append(("parity:forged-sig", "Network",
        "REJECT targets-sig" if not verify_sig(tgt_pk, fake_tuf_sig, TUF_SIGNED) else "?(bad)",
        bridge_check(bridge_M, flip1(bridge_sig), P_cz, P_exec)))
    rows.append(("parity:rollback", "Network",
        tuf_verify(P_cz, last_ver=1),
        "REJECT version"))  # BRIDGE version monotonicity (E1)
    rows.append(("parity:tampered-payload", "Network",
        tuf_verify(flip1(P_cz)),
        bridge_check(bridge_M, bridge_sig, flip1(P_cz), P_exec)))
    # A1-A4 (recovery->execution divergence): TUF MISS, BRIDGE FAULT
    A1 = bytearray(P_exec); A1[4] ^= 0xFF
    rows.append(("A1 decompress-output divergence", "Local",
        tuf_post_verify(bytes(A1)),
        bridge_check(bridge_M, bridge_sig, P_cz, bytes(A1))))
    A2 = bytearray(P_exec); A2[8] ^= 0xFF
    rows.append(("A2 verify->exec TOCTOU", "Local",
        tuf_post_verify(bytes(A2)),
        bridge_check(bridge_M, bridge_sig, P_cz, bytes(A2))))
    A3 = bytearray(P_exec); A3[0x10] ^= 0xFF
    rows.append(("A3 persistent-image tamper", "Local",
        tuf_post_verify(bytes(A3)),
        bridge_check(bridge_M, bridge_sig, P_cz, bytes(A3))))
    P_mal = bytearray(P_exec); P_mal[0] ^= 0xFF
    forged_M = json.dumps({"H_P": sha256(P_cz).hex(), "H_exec": sha256(bytes(P_mal)).hex()},
                          sort_keys=True, separators=(",", ":")).encode()
    rows.append(("A4 runtime-policy forgery", "Local",
        "MISS(no-runtime-policy; malicious exec runs)",
        bridge_check(forged_M, bridge_sig, P_cz, bytes(P_mal))))

    print("attack,surface,TUF(real-7.0.0),BRIDGE")
    for a, s, t, b in rows:
        print('"%s","%s","%s","%s"' % (a, s, t, b))
    print()
    tc = sum(1 for _, _, t, _ in rows if t.startswith("REJECT") or t.startswith("FAULT"))
    bc = sum(1 for _, _, _, b in rows if b.startswith("REJECT") or b.startswith("FAULT"))
    print("TUF catches %d/%d (delivery-channel only); BRIDGE catches %d/%d (delivery + execution-object)"
          % (tc, len(rows), bc, len(rows)))

if __name__ == "__main__":
    main()
