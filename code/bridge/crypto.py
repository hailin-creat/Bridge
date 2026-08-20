"""Cryptographic primitives for BRIDGE.

Implements the primitives referenced by the paper's equations (1)–(28):
secure hash, digital signatures, hybrid encapsulation, symmetric encryption,
key derivation, HMAC tags, plus the PUF and fuzzy-extractor building blocks
used for device-bound recoverability.

Primitive choices (modern standard suite):
  H(·)            — SHA-256
  Sign/Verify     — Ed25519
  Enc/Dec (asym)  — RSA-OAEP (used to encapsulate one-time session keys)
  Enc/Dec (sym)   — AES-256-GCM
  KDF             — HKDF-SHA256
  HMAC            — HMAC-SHA256
  PUF             — keyed HMAC (deterministic, with optional reproducible noise)
  Fuzzy extractor — repetition-code syndrome construction (Gen/Rep)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, is_dataclass
from typing import Tuple

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives import hmac as _unused  # noqa: F401  (ensure import path stable)
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ---------------------------------------------------------------------------
# Secure hash H(·) — Equation (1), (6)
# ---------------------------------------------------------------------------

HASH_NAME = "sha256"
HASH_DIGEST_BYTES = 32


def H(data: bytes) -> bytes:
    """Secure hash function H(·) used throughout the framework."""
    return hashlib.sha256(data).digest()


def H_hex(data: bytes) -> str:
    """Hex-encoded digest, for human-readable identifiers in manifests."""
    return H(data).hex()


# ---------------------------------------------------------------------------
# Canonical serialization — needed so signed/manifest fields hash deterministically
# ---------------------------------------------------------------------------

def canonical_bytes(obj) -> bytes:
    """Canonical byte encoding for structured objects.

    Dataclasses are recursively converted; dicts/lists/bytes/ints/strs are
    encoded with sorted JSON keys and base64 for bytes — so identical logical
    content produces identical bytes for hashing or signing.
    """
    if isinstance(obj, bytes):
        return b"b64:" + obj.hex().encode()
    if isinstance(obj, bytearray):
        return canonical_bytes(bytes(obj))
    if isinstance(obj, str):
        return b"s:" + obj.encode("utf-8")
    if isinstance(obj, int):
        return b"i:" + str(obj).encode()
    if isinstance(obj, bool):
        return b"i:" + (b"1" if obj else b"0")
    if is_dataclass(obj):
        return canonical_bytes(asdict(obj))
    if isinstance(obj, dict):
        out = b"{"
        for i, (k, v) in enumerate(sorted(obj.items())):
            if i:
                out += b","
            out += canonical_bytes(str(k)) + b":" + canonical_bytes(v)
        return out + b"}"
    if isinstance(obj, (list, tuple)):
        out = b"["
        for i, v in enumerate(obj):
            if i:
                out += b","
            out += canonical_bytes(v)
        return out + b"]"
    if obj is None:
        return b"n"
    raise TypeError(f"canonical_bytes: unsupported type {type(obj)!r}")


# ---------------------------------------------------------------------------
# Ed25519 signatures — Equation (3), (5), (21)
# ---------------------------------------------------------------------------

def generate_signing_keypair() -> Tuple[bytes, bytes]:
    """Generate (sk_bytes, pk_bytes) for Ed25519 signing.

    Returns raw 32/32-byte keys — used by Publisher and Broker.
    """
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sk_pem = sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pk_pem = pk.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sk_pem, pk_pem


def _load_signing_sk(sk_pem: bytes):
    return serialization.load_pem_private_key(
        sk_pem, password=None, backend=default_backend())


def _load_signing_pk(pk_pem: bytes):
    return serialization.load_pem_public_key(
        pk_pem, backend=default_backend())


def sign(sk_pem: bytes, data: bytes) -> bytes:
    """Sign(sk, data) → signature bytes."""
    return _load_signing_sk(sk_pem).sign(data)


def verify(pk_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Verify(pk, data, signature) → True if valid, False otherwise."""
    try:
        _load_signing_pk(pk_pem).verify(signature, data)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# RSA-OAEP — encapsulation of one-time session keys (Equations (8), (19))
# ---------------------------------------------------------------------------

def generate_encapsulation_keypair(key_size: int = 2048) -> Tuple[bytes, bytes]:
    """Generate (sk_pem, pk_pem) for RSA-OAEP encapsulation."""
    sk = rsa.generate_private_key(
        public_exponent=65537, key_size=key_size,
        backend=default_backend(),
    )
    pk = sk.public_key()
    sk_pem = sk.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pk_pem = pk.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sk_pem, pk_pem


def encapsulate(pk_pem: bytes, key: bytes) -> bytes:
    """Enc_pk(key) — encapsulate a symmetric key under an RSA public key."""
    pk = _load_encapsulation_pk(pk_pem)
    return pk.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decapsulate(sk_pem: bytes, ciphertext: bytes) -> bytes:
    """Dec_sk(ciphertext) — recover a symmetric key using the RSA private key."""
    sk = _load_encapsulation_sk(sk_pem)
    return sk.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def _load_encapsulation_sk(sk_pem: bytes):
    return serialization.load_pem_private_key(
        sk_pem, password=None, backend=default_backend())


def _load_encapsulation_pk(pk_pem: bytes):
    return serialization.load_pem_public_key(
        pk_pem, backend=default_backend())


# ---------------------------------------------------------------------------
# AES-256-GCM — symmetric encryption of payloads (Equation (23), upload body)
# ---------------------------------------------------------------------------

def sym_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Enc_K(plaintext) → ciphertext (nonce is supplied separately)."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def sym_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Dec_K(ciphertext) → plaintext; raises on integrity failure."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key")
    if len(nonce) != 12:
        raise ValueError("AES-GCM nonce must be 12 bytes")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def random_symmetric_key() -> bytes:
    """Random 256-bit symmetric key."""
    return secrets.token_bytes(32)


def random_nonce() -> bytes:
    """Random 96-bit GCM nonce."""
    return secrets.token_bytes(12)


# ---------------------------------------------------------------------------
# HKDF — key derivation from K_root (Equations (14), (15))
# ---------------------------------------------------------------------------

def kdf(root: bytes, info: bytes, length: int = 32) -> bytes:
    """KDF(K_root, info) → derived key bytes.

    HKDF-SHA256 with empty salt. `info` binds the derived key to its role
    (runtime vs payload), device id, program id, and version, matching the
    paper's KDF(K_root, "runtime" || id_i || id_P || ver) and similar.
    """
    if length > 255 * 32:
        raise ValueError("HKDF length too large")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=info,
        backend=default_backend(),
    ).derive(root)


# ---------------------------------------------------------------------------
# BLAKE2s — keyed hash for runtime validation tags (§4.6 ledger entries)
# ---------------------------------------------------------------------------

def blake2s_tag(key: bytes, data: bytes) -> bytes:
    """BLAKE2s keyed hash — full 32-byte tag (RFC 7693).

    Replaces HMAC-SHA256 for runtime validation tags. BLAKE2s uses ARX
    (Add-Rotate-XOR) operations that are native single-cycle instructions
    on ARM, giving ~3-5× speedup over HMAC-SHA256 for short messages.

    Security: BLAKE2s(key, data) is a PRF — equivalent to HMAC-SHA256
    for our use case (tag forgery requires breaking BLAKE2s's PRF property).
    """
    import hashlib
    return hashlib.blake2s(data, key=key, digest_size=32).digest()


# ---------------------------------------------------------------------------
# HMAC-SHA256 — kept for backward compatibility (used by x86 ptrace path)
# ---------------------------------------------------------------------------

def hmac_tag(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256 — full 32-byte tag (legacy, superseded by blake2s_tag)."""
    return hmac.new(key, data, hashlib.sha256).digest()


def truncate_tag(tag: bytes, n_bits: int) -> bytes:
    """Truncate an HMAC tag to n bits (XOR-fold would also work; truncation
    is simpler and gives a clean security bound)."""
    if n_bits <= 0:
        raise ValueError("n_bits must be positive")
    if n_bits >= len(tag) * 8:
        return tag
    n_bytes = (n_bits + 7) // 8
    out = bytearray(tag[:n_bytes])
    excess = n_bits % 8
    if excess:
        mask = (1 << excess) - 1
        out[-1] &= mask
    return bytes(out)


# ---------------------------------------------------------------------------
# Threshold signatures — t-of-n Ed25519 multi-sig for RoleManifest (§3.2 / §4.4)
# ---------------------------------------------------------------------------

def verify_threshold(
    message: bytes,
    root_pks: list,
    signer_indices: list,
    signatures: list,
    threshold: int,
) -> bool:
    """Verify a t-of-n threshold signature over `message`.

    `root_pks` is the list of n root role public keys (PEM bytes).
    `signer_indices[i]` is the index into root_pks of the key that
    allegedly produced `signatures[i]`.

    Returns True iff at least `threshold` of the (index, sig) pairs are
    valid Ed25519 signatures over `message` from root_pks[index], AND
    each root key is used at most once (no duplicate signers).
    """
    if threshold <= 0:
        return False
    if len(signer_indices) != len(signatures):
        return False
    used_signers = set()
    valid_count = 0
    for idx, sig in zip(signer_indices, signatures):
        if idx in used_signers:
            continue  # duplicate signer, skip
        if idx < 0 or idx >= len(root_pks):
            continue  # out-of-range signer
        if verify(root_pks[idx], message, sig):
            used_signers.add(idx)
            valid_count += 1
            if valid_count >= threshold:
                return True
    return False


# ---------------------------------------------------------------------------
# PUF — simulated physical unclonable function (Equation (9), (25))
# ---------------------------------------------------------------------------

class PUF:
    """Simulated PUF.

    Produces a deterministic keyed-HMAC response of the requested length for a
    given challenge, with optional reproducible noise to exercise the fuzzy
    extractor. The same (device_id, challenge, length) always yields the same
    base response; noise is keyed by an additional seed so it is reproducible
    across re-evaluations on the "same device" but differs across devices.
    """

    def __init__(self, device_id: str, noise_rate: float = 0.0, noise_seed: bytes = b""):
        self.device_id = device_id
        self.noise_rate = max(0.0, min(1.0, noise_rate))
        self.noise_seed = noise_seed or (b"noise:" + device_id.encode())

    def __call__(self, challenge: bytes, length: int = 32) -> bytes:
        # Base response: keyed HMAC expanded to the requested length.
        out = b""
        counter = 0
        while len(out) < length:
            out += hmac.new(
                b"PUF::" + self.device_id.encode(),
                challenge + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            counter += 1
        base = out[:length]

        if self.noise_rate <= 0.0:
            return base

        # Reproducible noise: a per-bit pseudo-random byte, compared against a
        # threshold scaled by noise_rate. Same noise_seed → same flips.
        noise_stream = b""
        counter = 0
        while len(noise_stream) < length * 8:
            noise_stream += hmac.new(
                self.noise_seed,
                challenge + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            counter += 1
        threshold = int(self.noise_rate * 256)
        flipped = bytearray(base)
        for i in range(length * 8):
            if noise_stream[i] < threshold:
                flipped[i // 8] ^= 1 << (i % 8)
        return bytes(flipped)


# ---------------------------------------------------------------------------
# Fuzzy extractor — Gen / Rep with helper data (Equation (10), (26))
# ---------------------------------------------------------------------------

class FuzzyExtractor:
    """Interleaved repetition-code fuzzy extractor.

    Gen(R) produces (SK, helper): SK is a fresh secret, helper is R XOR
    encode(SK), where each bit of SK is repeated `self.repeat` times so that
    encode(SK) has the same length as R. Rep(R', helper) recovers SK if R' is
    within Hamming distance `t = (repeat - 1) // 2` per bit-group of R.

    Because helper = R XOR encode(SK), small changes in R produce small
    changes in (R' XOR helper), so majority-vote decoding recovers SK. The PUF
    response length must be a multiple of `repeat * 8` bytes; SK length
    follows from len(R) // repeat.
    """

    def __init__(self, repeat: int = 5):
        if repeat < 3 or repeat % 2 == 0:
            raise ValueError("repeat must be odd and >= 3")
        self.repeat = repeat
        self.tolerance = (repeat - 1) // 2

    def _sk_length_for(self, response_len: int) -> int:
        """Derive SK byte length from the available PUF response length."""
        sk_bits = (response_len * 8) // self.repeat
        return sk_bits // 8

    def _encode(self, sk: bytes) -> bytes:
        """Repetition code: each bit of SK becomes `self.repeat` identical bits."""
        bits = "".join(f"{b:08b}" for b in sk)
        repeated = "".join(bit * self.repeat for bit in bits)
        pad = (-len(repeated)) % 8
        repeated += "0" * pad
        return bytes(int(repeated[i:i + 8], 2) for i in range(0, len(repeated), 8))

    def _decode(self, codeword: bytes) -> bytes:
        """Majority-vote decode — recovers SK from a (possibly noisy) codeword."""
        bits = "".join(f"{b:08b}" for b in codeword)
        n_bits = (len(bits) // (8 * self.repeat)) * (8 * self.repeat)
        bits = bits[:n_bits]
        out_bits = []
        for i in range(0, n_bits, self.repeat):
            group = bits[i:i + self.repeat]
            out_bits.append("1" if group.count("1") > self.repeat // 2 else "0")
        s = "".join(out_bits)
        pad = (-len(s)) % 8
        s += "0" * pad
        return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))

    def gen(self, response: bytes) -> Tuple[bytes, bytes]:
        """Gen(R) → (SK, helper_data). SK length follows from len(R)."""
        if len(response) * 8 % (self.repeat * 8) != 0:
            raise ValueError(
                f"response length {len(response)} not a multiple of "
                f"{self.repeat * 8} bits"
            )
        sk_len = self._sk_length_for(len(response))
        sk = secrets.token_bytes(sk_len)
        codeword = self._encode(sk)
        if len(codeword) != len(response):
            raise ValueError("codeword/response length mismatch (encoder bug)")
        helper = bytes(a ^ b for a, b in zip(response, codeword))
        return sk, helper

    def rep(self, response_prime: bytes, helper: bytes) -> bytes:
        """Rep(R', helper) → SK (recovers SK if R' is close enough to R)."""
        if len(response_prime) != len(helper):
            raise ValueError("response and helper length mismatch")
        codeword = bytes(a ^ b for a, b in zip(response_prime, helper))
        return self._decode(codeword)


# ---------------------------------------------------------------------------
# Misc helpers
# ---------------------------------------------------------------------------

def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def random_bit_string(n_bits: int) -> bytes:
    """Random `n_bits`-bit value as bytes."""
    n_bytes = (n_bits + 7) // 8
    return secrets.token_bytes(n_bytes)
