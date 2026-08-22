#!/usr/bin/env python3
"""Generate Monocypher host interop test vectors (Python cryptography side).
mc_vectors.bin layout (all little-endian):
  ask(32) apk(32) bsk(32) bpk(32) shared(32)
  epk(32) sig(64) u32 mlen msg(mlen)
  key(32) nonce(12) u32 ctlen ct(ctlen) u32 alen ad(alen)
Message length is given by the file — the C side hardcodes no strings."""
import struct, sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "framework"))
from bridge_crypto import x25519_keypair, x25519_shared, ed_keypair, ed_sign, aead_enc

MSG = b"mc-interop-payload-32-bytes!!!!!"[:32]
AD = b"mc-test"
out = bytearray()
ask, apk = x25519_keypair()
bsk, bpk = x25519_keypair()
out += ask + apk + bsk + bpk + x25519_shared(ask, bpk)
esk, epk = ed_keypair()
out += epk + ed_sign(esk, MSG)
out += struct.pack("<I", len(MSG)) + MSG
key = bytes(range(32))
nonce = b"0123456789ab"
ct = aead_enc(key, nonce, MSG, AD)
out += key + nonce + struct.pack("<I", len(ct)) + ct
out += struct.pack("<I", len(AD)) + AD
with open(os.path.join(os.path.dirname(__file__), "mc_vectors.bin"), "wb") as f:
    f.write(out)
print("mc_vectors.bin written (%d bytes, msg len %d)" % (len(out), len(MSG)))
