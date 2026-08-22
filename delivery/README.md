# BRIDGE delivery framework (end-to-end secure software delivery)

BRIDGE's core contribution: **the runtime protection policy (the ledger L_i) is not a
static build-time artifact, but part of the delivery semantics** — derived from the
delivery binding key and committed into the signed manifest, so that provenance,
device binding, and runtime policy jointly constrain the same final execution
object. Three entities: Publisher, Broker (delivery agent), and Device (QEMU
lm3s6965evb bare-metal firmware).

Design spec: `docs/superpowers/specs/2026-08-20-bridge-delivery-framework-design.md`

## Running

```bash
bash delivery/scripts/demo.sh            # forward path (publish → deliver → device acceptance → execute)
bash delivery/scripts/demo.sh negative   # + 5 negative cases (all expected to REJECT)
```

The device firmware interacts with the Broker via semihosting file I/O
(`delivery/var/` is the delivery channel); QEMU runs under the `delivery/`
directory.

## Four stages

1. **Trusted input**: the Publisher signs a provenance statement σ_P over artifact A
   and uploads it via hybrid encryption (a one-time k_u + Broker X25519 public-key
   encapsulation + ChaCha20-Poly1305); the Broker verifies identity/signature/
   digest/freshness (strictly increasing version) → unique provenance anchor U.
2. **Device enrollment**: performed inside the firmware — software-simulated PUF
   (HMAC + bounded noise) → 3× repetition-code fuzzy extractor → SK_i; an X25519
   key pair; the private key sk_i is sealed with SK_i; the enrollment
   (id_i, pk_i, C_i) is written to `var/reg_<id>.bin`, and local state is written to
   `var/state.bin`.
3. **Delivery construction**: the Broker generates K_root → HKDF derives K_rt
   (ledger PRF key, 16B) and K_enc (payload encryption, 32B);
   `gen_ledger.py --key K_rt --out` generates the device-specific ledger L_i;
   E_i = X25519 encapsulation of K_root; **commitment-based binding**: M commits the
   four hashes H(U)/H(P)/H(L_i)/H(E_i), σ_B = Ed25519 signature under the delivery
   role; (P, L_i, M, σ_B) is encrypted with K_enc into W_i → delivery object
   T_i = (E_i, W_i).
4. **Device recovery and unified acceptance** (inside the firmware): the PUF recovers
   SK_i → unseal sk_i → decrypt K_root → decrypt W_i → verify σ_B, cross-check
   header/Π, **version monotonicity** (last_ver is sealed together with sk_i under
   SK_i → genuine anti-rollback), verify H(P)/H(E_i)/H(L_i) item by item plus the
   ledger metadata → install (P→0x20000000, L_i→M.L_VMA, first copy P skipping the
   ledger region, then write the ledger) → `bx 0x20000001` jumps to execute P.

## Trust model

- root role: **t-of-n Ed25519 multi-signature** (n=3, t=2). The RoleManifest is
  signed independently by any t root private keys; the device preinstalls the n root
  public keys and itself verifies ≥t valid signatures before trusting the delivery
  public key. The term is honestly called "multi-signature" rather than "threshold
  signature".
- delivery role: Ed25519 single signature σ_B.
- Device binding: software-simulated PUF + fuzzy extractor (a physical PUF at
  deployment time).
- The targets/snapshot/timestamp three roles are architectural placeholders
  (explained in the paper).

## Cryptography (Python cryptography ↔ device-side C, byte-for-byte interop)

| Use | Python | Device side |
|---|---|---|
| Signing/verification | Ed25519 (RFC 8032) | Monocypher `crypto_eddsa_check_equation` + self-written SHA-512 + mod-L challenge (`ed_rfc8032.c`) |
| Key encapsulation | X25519 + HKDF + AEAD | Monocypher `crypto_x25519` + self-written HKDF-SHA256 |
| Symmetric encryption | ChaCha20-Poly1305 (IETF 96-bit) | Monocypher `crypto_aead_init_ietf` wrapper (`aead_ietf.c`) |
| Digest/HKDF | hashlib / HKDF | self-written SHA-256/HMAC-SHA256/HKDF-SHA256 (RFC KAT verified) |
| Fuzzy extractor | — | 3× bit-level repetition code + HKDF (`puf.c`/`fe.c`, host noise-tolerance tests) |

## Directory layout

```
delivery/
  framework/ bridge_crypto.py  roles.py  publisher.py  broker.py  registry.py
  device/    firmware (fw_main.c acceptance flow + crypto/ common cryptography + identity/ PUF-FE)
  payload/   delivery payload P construction (entry stub + fixed layout + flat image)
  test/      Python-side unit tests + device-side C host KAT/interop tests
  scripts/   demo.sh
  var/       demo artifacts (key/manifest/delivery object/device state)
```

## Tests

```bash
python3 delivery/test/test_gen_ledger_key.py    # gen_ledger --key/--out
python3 delivery/test/test_bridge_crypto.py     # HKDF/X25519/Ed25519/AEAD KAT
python3 delivery/test/test_roles.py             # multi-sig RoleManifest
python3 delivery/test/test_publisher.py         # upstream submission round-trip
python3 delivery/test/test_broker.py            # full Broker pipeline (Python-side device simulation)
clang -O2 -o /tmp/tc delivery/device/test/test_crypto.c delivery/device/crypto/sha256.c \
  delivery/device/crypto/hmac_sha256.c delivery/device/crypto/hkdf.c && /tmp/tc     # SHA-256/HMAC/HKDF KAT
clang -O2 -o /tmp/tf delivery/device/test/test_fe.c delivery/device/identity/puf.c \
  delivery/device/identity/fe.c delivery/device/crypto/sha256.c delivery/device/crypto/hmac_sha256.c \
  delivery/device/crypto/hkdf.c && /tmp/tf                                    # PUF+FE noise tolerance
python3 delivery/device/test/gen_mc_vectors.py && clang -O2 -o /tmp/tm \
  delivery/device/test/test_mc.c delivery/device/crypto/aead_ietf.c delivery/device/crypto/ed_rfc8032.c \
  delivery/device/crypto/sha512.c delivery/device/crypto/monocypher.c && /tmp/tm     # cross-implementation interop
```

## Negative cases (demo.sh negative)

| Case | Attack | Detection point |
|---|---|---|
| N1 | P in the delivery object is tampered with | H(P) check → REJECT hash-p |
| N2 | Replay an old-version delivery object | version monotonicity → REJECT version |
| N3 | Delivery object delivered to the wrong device | K_root cannot be decrypted → REJECT kroot |
| N4 | RoleManifest has only t-1 valid signatures | startup multi-sig verification → REJECT role-manifest-sigs |
| N5 | Forged σ_B | Ed25519 signature verification → REJECT bad-sig |

## Prototype assumptions and out of scope

- Device state is persisted via semihosting files (QEMU RAM does not persist across
  runs); in a real deployment it lives in flash/OTP.
- D (the device master secret) is derived from a compile-time seed (for the demo,
  which has no RNG); at deployment it comes from physical PUF enrollment.
- The targets/snapshot/timestamp metadata chain, key-rotation demo, network channel,
  and multi-device concurrency are out of scope (architectural placeholders, explained
  in the paper).
- The device firmware is a trusted verifier (it does not compile BridgePass); the
  delivery payload P compiles BridgePass.
