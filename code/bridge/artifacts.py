"""Core artifacts for BRIDGE (§4.2 Table 2, equations (2)–(24)).

These dataclasses are the typed surface of the framework's protocol messages
and persisted state. Each one carries a `to_bytes()` that delegates to
`crypto.canonical_bytes` so signing and hashing are reproducible across
process boundaries, and a `to_dict()` / `from_dict()` pair for JSON storage
of workspace artifacts between pipeline stages.
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Optional

from . import crypto


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


# ---------------------------------------------------------------------------
# Publisher's digest statement (Equation 2)
# ---------------------------------------------------------------------------

@dataclass
class Statement:
    pid: str           # program identifier
    h_A: bytes         # H(A), artifact digest
    alg: str           # hash algorithm name (e.g., "sha256")
    t: int             # timestamp (epoch seconds)
    ver: int           # version (monotonic)

    def to_bytes(self) -> bytes:
        return crypto.canonical_bytes({
            "pid": self.pid,
            "h_A": self.h_A,
            "alg": self.alg,
            "t": self.t,
            "ver": self.ver,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pid": self.pid,
            "h_A": _b64(self.h_A),
            "alg": self.alg,
            "t": self.t,
            "ver": self.ver,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Statement":
        return cls(
            pid=d["pid"],
            h_A=_unb64(d["h_A"]),
            alg=d["alg"],
            t=int(d["t"]),
            ver=int(d["ver"]),
        )


# ---------------------------------------------------------------------------
# Upstream submission U_0 (Equation 4) and trusted input U (Equation 8)
# ---------------------------------------------------------------------------

@dataclass
class UpstreamSubmission:
    A: bytes           # raw program artifact
    S: Statement
    sigma_P: bytes     # publisher signature over S
    cred_P: bytes      # publisher credential (public key PEM)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "A": _b64(self.A),
            "S": self.S.to_dict(),
            "sigma_P": _b64(self.sigma_P),
            "cred_P": _b64(self.cred_P),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "UpstreamSubmission":
        return cls(
            A=_unb64(d["A"]),
            S=Statement.from_dict(d["S"]),
            sigma_P=_unb64(d["sigma_P"]),
            cred_P=_unb64(d["cred_P"]),
        )


@dataclass
class TrustedInput:
    A: bytes
    S: Statement
    sigma_P: bytes
    cred_P: bytes
    meta_U: Dict[str, Any] = field(default_factory=dict)

    def to_bytes(self) -> bytes:
        """Bytes that downstream H(U) is computed over (§4.4 provenance)."""
        return crypto.canonical_bytes({
            "A": self.A,
            "S": self.S.to_dict(),
            "sigma_P": self.sigma_P,
            "cred_P": self.cred_P,
            "meta_U": self.meta_U,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "A": _b64(self.A),
            "S": self.S.to_dict(),
            "sigma_P": _b64(self.sigma_P),
            "cred_P": _b64(self.cred_P),
            "meta_U": self.meta_U,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "TrustedInput":
        return cls(
            A=_unb64(d["A"]),
            S=Statement.from_dict(d["S"]),
            sigma_P=_unb64(d["sigma_P"]),
            cred_P=_unb64(d["cred_P"]),
            meta_U=d.get("meta_U", {}),
        )


# ---------------------------------------------------------------------------
# Upload package T_u (§4.3 hybrid-encrypted channel to Broker)
# ---------------------------------------------------------------------------

@dataclass
class UploadPackage:
    E_u: bytes         # Enc_{pk_B}(k_u) — RSA-OAEP encapsulated session key
    C_u: bytes         # Enc_{k_u}(U_0)  — AES-GCM ciphertext of U_0
    nonce_u: bytes     # AES-GCM nonce for C_u
    aad_u: bytes       # associated data (algorithm info, etc.)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "E_u": _b64(self.E_u),
            "C_u": _b64(self.C_u),
            "nonce_u": _b64(self.nonce_u),
            "aad_u": _b64(self.aad_u),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "UploadPackage":
        return cls(
            E_u=_unb64(d["E_u"]),
            C_u=_unb64(d["C_u"]),
            nonce_u=_unb64(d["nonce_u"]),
            aad_u=_unb64(d["aad_u"]),
        )


# ---------------------------------------------------------------------------
# Device registration & device-local state (§4.4 enrollment)
# ---------------------------------------------------------------------------

@dataclass
class DeviceRegistration:
    id_i: str
    pk_i: bytes        # RSA public key PEM (used to encapsulate K_root)
    C_i: bytes         # PUF challenge

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id_i": self.id_i,
            "pk_i": _b64(self.pk_i),
            "C_i": _b64(self.C_i),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeviceRegistration":
        return cls(
            id_i=d["id_i"],
            pk_i=_unb64(d["pk_i"]),
            C_i=_unb64(d["C_i"]),
        )


@dataclass
class DeviceState:
    """Device-local recovery state st_i = (C_i, h_i, s_i)."""
    id_i: str
    C_i: bytes         # PUF challenge
    h_i: bytes         # fuzzy-extractor helper data
    s_i: bytes         # Enc_{SK_i}(sk_i) — device signing/RSA private key sealed under SK_i
    pk_i: bytes        # corresponding public key (RSA, for cross-checking with Broker)
    last_ver: int = 0  # highest version accepted so far (for rollback protection)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id_i": self.id_i,
            "C_i": _b64(self.C_i),
            "h_i": _b64(self.h_i),
            "s_i": _b64(self.s_i),
            "pk_i": _b64(self.pk_i),
            "last_ver": self.last_ver,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeviceState":
        return cls(
            id_i=d["id_i"],
            C_i=_unb64(d["C_i"]),
            h_i=_unb64(d["h_i"]),
            s_i=_unb64(d["s_i"]),
            pk_i=_unb64(d["pk_i"]),
            last_ver=int(d.get("last_ver", 0)),
        )


# ---------------------------------------------------------------------------
# Delivery provenance Π (Equation 18) and manifest M (Equation 20)
# ---------------------------------------------------------------------------

@dataclass
class Provenance:
    id_P: str
    ver: int
    id_i: str
    H_U: bytes         # H(U) — trusted-input anchor
    H_P_dagger: bytes  # H(P†) — protected execution payload
    t: int             # construction timestamp

    def to_bytes(self) -> bytes:
        return crypto.canonical_bytes({
            "id_P": self.id_P,
            "ver": self.ver,
            "id_i": self.id_i,
            "H_U": self.H_U,
            "H_P_dagger": self.H_P_dagger,
            "t": self.t,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id_P": self.id_P,
            "ver": self.ver,
            "id_i": self.id_i,
            "H_U": _b64(self.H_U),
            "H_P_dagger": _b64(self.H_P_dagger),
            "t": self.t,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Provenance":
        return cls(
            id_P=d["id_P"],
            ver=int(d["ver"]),
            id_i=d["id_i"],
            H_U=_unb64(d["H_U"]),
            H_P_dagger=_unb64(d["H_P_dagger"]),
            t=int(d["t"]),
        )


@dataclass
class Manifest:
    Pi: Provenance
    decl: Dict[str, Any]   # recovery conditions, algorithms, runtime requirements
    H_L: bytes             # H(L_i) — runtime ledger hash
    H_P_dagger: bytes      # H(P†) — protected payload hash
    H_E: bytes             # H(E_i) — encapsulated-key hash

    def to_bytes(self) -> bytes:
        return crypto.canonical_bytes({
            "Pi": self.Pi.to_dict(),
            "decl": self.decl,
            "H_L": self.H_L,
            "H_P_dagger": self.H_P_dagger,
            "H_E": self.H_E,
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "Pi": self.Pi.to_dict(),
            "decl": self.decl,
            "H_L": _b64(self.H_L),
            "H_P_dagger": _b64(self.H_P_dagger),
            "H_E": _b64(self.H_E),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Manifest":
        return cls(
            Pi=Provenance.from_dict(d["Pi"]),
            decl=d["decl"],
            H_L=_unb64(d["H_L"]),
            H_P_dagger=_unb64(d["H_P_dagger"]),
            H_E=_unb64(d["H_E"]),
        )


# ---------------------------------------------------------------------------
# Delivery bundle B_i (Equation 22) and final delivery object T_i (Equation 24)
# ---------------------------------------------------------------------------

@dataclass
class DeliveryBundle:
    P_dagger: bytes    # protected execution payload (Bind(P, L_i))
    L_i: bytes         # runtime protection material (ledger)
    M: Manifest
    sigma_B: bytes     # Broker signature over M

    def to_dict(self) -> Dict[str, Any]:
        return {
            "P_dagger": _b64(self.P_dagger),
            "L_i": _b64(self.L_i),
            "M": self.M.to_dict(),
            "sigma_B": _b64(self.sigma_B),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeliveryBundle":
        return cls(
            P_dagger=_unb64(d["P_dagger"]),
            L_i=_unb64(d["L_i"]),
            M=Manifest.from_dict(d["M"]),
            sigma_B=_unb64(d["sigma_B"]),
        )


@dataclass
class DeliveryObject:
    """Final delivery object T_i = (E_i, W_i) — the only thing transmitted.

    `header` carries (id_i, id_P, ver) in plaintext so the device can derive
    K_enc before decrypting W_i. The header is bound back into the signed
    manifest (Π.id_i, Π.id_P, Π.ver) so the device-side unified acceptance
    catches any tampering of these fields.
    """
    E_i: bytes         # Enc_{pk_i}(K_root) — RSA-OAEP encapsulated session root key
    W_i: bytes         # Enc_{K_enc}(B_i) — AES-GCM ciphertext of the bundle
    nonce_w: bytes     # AES-GCM nonce for W_i
    aad_w: bytes       # associated data for W_i (e.g., id_i || id_P || ver)
    header: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "E_i": _b64(self.E_i),
            "W_i": _b64(self.W_i),
            "nonce_w": _b64(self.nonce_w),
            "aad_w": _b64(self.aad_w),
            "header": self.header,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "DeliveryObject":
        return cls(
            E_i=_unb64(d["E_i"]),
            W_i=_unb64(d["W_i"]),
            nonce_w=_unb64(d["nonce_w"]),
            aad_w=_unb64(d["aad_w"]),
            header=d.get("header", {}),
        )


# ---------------------------------------------------------------------------
# Broker role hierarchy (§3.2 / §4.4 — TUF-inspired trust model)
# ---------------------------------------------------------------------------

@dataclass
class RoleManifest:
    """Root-signed manifest of all broker role public keys.

    Replaces the single broker_pk_B anchor. The device pre-provisions the
    root role key set (root_pks, list of n Ed25519 pks) + threshold t.
    At enrollment, the device fetches this manifest from the broker,
    verifies that at least t of the root_pks produced valid signatures
    over the manifest, and caches the role_keys for σ_B verification.

    Compromise of any single non-root role key is recoverable: the root
    key holders sign a new RoleManifest with a fresh key for the
    compromised role. Devices pick up the new manifest via /pubroles.
    """
    version: int                          # monotonic version (rotates on key update)
    expires_at: int                       # timestamp after which the manifest is stale
    broker_id: str                         # this broker's identifier
    role_keys: Dict[str, bytes]            # role_name → pk_pem (root/targets/snapshot/timestamp/delivery)

    def to_bytes(self) -> bytes:
        """Bytes that the root threshold signature is computed over."""
        items = sorted(self.role_keys.items())
        return crypto.canonical_bytes({
            "version": self.version,
            "expires_at": self.expires_at,
            "broker_id": self.broker_id,
            "role_keys": [(name, pk) for name, pk in items],
        })

    def to_dict(self) -> Dict[str, Any]:
        items = sorted(self.role_keys.items())
        return {
            "version": self.version,
            "expires_at": self.expires_at,
            "broker_id": self.broker_id,
            "role_keys": [
                {"role": name, "pk": _b64(pk)} for name, pk in items
            ],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "RoleManifest":
        role_keys: Dict[str, bytes] = {}
        for item in d["role_keys"]:
            role_keys[item["role"]] = _unb64(item["pk"])
        return cls(
            version=int(d["version"]),
            expires_at=int(d["expires_at"]),
            broker_id=d["broker_id"],
            role_keys=role_keys,
        )


@dataclass
class ThresholdSignature:
    """A t-of-n multi-sig over a RoleManifest.

    signer_indices[i] indicates which root key produced signatures[i].
    Verification: count how many (index, sig) pairs are valid Ed25519
    signatures over the manifest by root_pks[index]; if >= t, accept.
    """
    signer_indices: Tuple[int, ...] = ()
    signatures: Tuple[bytes, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signer_indices": list(self.signer_indices),
            "signatures": [_b64(s) for s in self.signatures],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ThresholdSignature":
        return cls(
            signer_indices=tuple(d["signer_indices"]),
            signatures=tuple(_unb64(s) for s in d["signatures"]),
        )


# ---------------------------------------------------------------------------
# Runtime ledger — what GenRT produces and the validator consumes (§4.6)
# ---------------------------------------------------------------------------

@dataclass
class LedgerEntry:
    offset: int        # instruction offset from text_start
    length: int        # instruction byte length
    tag: bytes         # truncated HMAC tag — intra-BB integrity
    # Forward-edge CFI (BRED v2): per-BB successor set + its integrity tag.
    # Empty for x86 per-instruction ledgers (ptrace validator); populated
    # for ARM per-BB ledgers (instrumented runtime).
    succ_list: tuple = ()       # tuple of successor bb_ids (immutable for hashing)
    succ_tag: bytes = b""       # truncated HMAC tag over succ_list


@dataclass
class CallSiteEntry:
    """Per-call-site metadata for backward CFI (BRED v3)."""
    call_site_id: int           # unique per call site, assigned by pass
    return_offset: int          # offset (from text_start) of instruction after `bl`
    callsite_tag: bytes = b""   # truncated HMAC tag = HMAC(K_rt, "cs"||cs_id||return_offset)


@dataclass
class RuntimeMaterial:
    """Serialized form of L_i + the runtime context needed by the validator."""
    id_P: str
    ver: int
    id_i: str
    text_start: int    # virtual address of .text start
    text_size: int      # .text size in bytes
    entry: int          # program entry point
    tag_bits: int       # HMAC tag truncation width
    entries: Dict[int, LedgerEntry] = field(default_factory=dict)  # offset -> entry
    bb_id_by_offset: Dict[int, int] = field(default_factory=dict)
    """For per-BB ledgers (ARM/instrumentation mode): maps offset → bb_id.
    Empty for per-instruction ledgers (x86/ptrace mode)."""
    callsites: Dict[int, CallSiteEntry] = field(default_factory=dict)
    """Per-call-site entries for backward CFI. Keyed by call_site_id."""

    def to_bytes(self) -> bytes:
        """Bytes hashed for H(L_i) in the manifest."""
        # Hash-friendly canonical form: sorted lists of fields.
        items = sorted(self.entries.items())
        bb_items = sorted(self.bb_id_by_offset.items()) if self.bb_id_by_offset else []
        cs_items = sorted(self.callsites.items()) if self.callsites else []
        return crypto.canonical_bytes({
            "id_P": self.id_P,
            "ver": self.ver,
            "id_i": self.id_i,
            "text_start": self.text_start,
            "text_size": self.text_size,
            "entry": self.entry,
            "tag_bits": self.tag_bits,
            "entries": [
                (o, e.length, e.tag, len(e.succ_list), e.succ_tag, list(e.succ_list))
                for o, e in items
            ],
            "bb_id_by_offset": [(o, b) for o, b in bb_items],
            "callsites": [
                (cs_id, cs.return_offset, cs.callsite_tag)
                for cs_id, cs in cs_items
            ],
        })

    def to_dict(self) -> Dict[str, Any]:
        items = sorted(self.entries.items())
        bb_items = sorted(self.bb_id_by_offset.items()) if self.bb_id_by_offset else []
        cs_items = sorted(self.callsites.items()) if self.callsites else []
        return {
            "id_P": self.id_P,
            "ver": self.ver,
            "id_i": self.id_i,
            "text_start": self.text_start,
            "text_size": self.text_size,
            "entry": self.entry,
            "tag_bits": self.tag_bits,
            "entries": [
                {
                    "offset": o,
                    "length": e.length,
                    "tag": _b64(e.tag),
                    "succ_list": list(e.succ_list),
                    "succ_tag": _b64(e.succ_tag),
                }
                for o, e in items
            ],
            "bb_id_by_offset": [
                {"offset": o, "bb_id": b} for o, b in bb_items
            ],
            "callsites": [
                {
                    "call_site_id": cs_id,
                    "return_offset": cs.return_offset,
                    "callsite_tag": _b64(cs.callsite_tag),
                }
                for cs_id, cs in cs_items
            ],
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "RuntimeMaterial":
        entries: Dict[int, LedgerEntry] = {}
        for item in d["entries"]:
            entries[int(item["offset"])] = LedgerEntry(
                offset=int(item["offset"]),
                length=int(item["length"]),
                tag=_unb64(item["tag"]),
                succ_list=tuple(item.get("succ_list", [])),
                succ_tag=_unb64(item.get("succ_tag", "")) if item.get("succ_tag") else b"",
            )
        bb_id_by_offset: Dict[int, int] = {}
        for item in d.get("bb_id_by_offset", []):
            bb_id_by_offset[int(item["offset"])] = int(item["bb_id"])
        callsites: Dict[int, CallSiteEntry] = {}
        for item in d.get("callsites", []):
            cs_id = int(item["call_site_id"])
            callsites[cs_id] = CallSiteEntry(
                call_site_id=cs_id,
                return_offset=int(item["return_offset"]),
                callsite_tag=_unb64(item["callsite_tag"]) if item.get("callsite_tag") else b"",
            )
        return cls(
            id_P=d["id_P"],
            ver=int(d["ver"]),
            id_i=d["id_i"],
            text_start=int(d["text_start"]),
            text_size=int(d["text_size"]),
            entry=int(d["entry"]),
            tag_bits=int(d["tag_bits"]),
            entries=entries,
            bb_id_by_offset=bb_id_by_offset,
            callsites=callsites,
        )


# ---------------------------------------------------------------------------
# Recovered execution representation — output of unified acceptance (§4.5)
# ---------------------------------------------------------------------------

@dataclass
class AcceptedProgram:
    """The recovered execution object accepted by the device for execution."""
    P_dagger: bytes         # protected payload bytes (executable)
    L_i: RuntimeMaterial    # runtime material (ledger)
    Pi: Provenance          # provenance record for traceability
    M: Manifest             # accepted manifest (for reference)
