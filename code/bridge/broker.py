"""Broker side of BRIDGE (§4.3 right half + §4.4 delivery construction).

The Broker:
  Phase A — Trusted-Input Establishment (Algorithm 1, right half):
    * recover k_u and decrypt the upload to recover U_0
    * verify publisher identity (cred_P), publisher signature σ_P, and
      digest consistency H(A) ?= S.h_A
    * emit U = (A, S, σ_P, cred_P, meta_U) as the trusted upstream input
  Phase B — Device-Bound Delivery Construction (Algorithm 2, Phase II):
    * record device-binding state ρ_i = (id_i, pk_i, C_i)
    * generate K_root, derive K_rt and K_enc via HKDF
    * GenRT: build the runtime ledger L_i from the program ELF
    * Bind: P† = P with the (P, L_i) pair referenced by H(P†), H(L_i)
    * build provenance Π, manifest M, sign σ_B
    * hybrid-encrypt the bundle into T_i = (E_i, W_i)
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from . import crypto
from .artifacts import (
    DeliveryBundle,
    DeliveryObject,
    DeviceRegistration,
    LedgerEntry,
    Manifest,
    Provenance,
    RoleManifest,
    RuntimeMaterial,
    Statement,
    ThresholdSignature,
    TrustedInput,
    UploadPackage,
    UpstreamSubmission,
)


# Default HMAC tag truncation width — paper mentions "compressed" tags; 4 bits
# is the smallest plausible option and matches the existing Ledger_generate.py
# default; the value is recorded in `decl` so the device picks up the same.
DEFAULT_TAG_BITS = 16

# Role names in the TUF-inspired broker key hierarchy.
# - root: offline, t-of-n threshold, signs RoleManifest (key rotations)
# - targets: signs trusted-input metadata (placeholder for §6 demo; not
#            directly in the per-delivery protocol path)
# - snapshot: signs snapshot.json (placeholder; §7 future work)
# - timestamp: signs freshness/timestamp (placeholder; §7 future work)
# - delivery: signs σ_B on per-device manifests (the BRIDGE-specific role)
ROLE_NAMES = ("root", "targets", "snapshot", "timestamp", "delivery")
DELIVERY_ROLE = "delivery"

# Default threshold for root role (3-of-5).
DEFAULT_ROOT_THRESHOLD = 3
DEFAULT_ROOT_KEY_COUNT = 5


@dataclass
class BrokerConfig:
    """Configuration for the Broker entity.

    Single-broker trust model:
      - root_keys: list of (sk, pk) Ed25519 keypairs (n=5 by default).
      - root_threshold: t (default 3). Compromise of < t root keys is safe.
      - role_keys: dict role_name → (sk, pk) for the 4 non-root roles.
      - sk_B_enc / pk_B_enc: RSA-OAEP keypair for receiving publisher uploads
        (separate from signing; the upload path uses hybrid encryption).
      - authorized_publishers: pid → publisher pk whitelist.

    The broker signs σ_B with role_keys['delivery'][0]; the device verifies
    against the delivery pk from the root-signed RoleManifest.
    """
    root_keys: List[Tuple[bytes, bytes]] = field(default_factory=list)
    root_threshold: int = DEFAULT_ROOT_THRESHOLD
    role_keys: Dict[str, Tuple[bytes, bytes]] = field(default_factory=dict)
    sk_B_enc: bytes = b""
    pk_B_enc: bytes = b""
    authorized_publishers: Dict[str, bytes] = field(default_factory=dict)
    broker_id: str = "broker-default"

    tag_bits: int = DEFAULT_TAG_BITS


class Broker:
    """Broker entity — verifies publisher inputs and constructs delivery objects."""

    def __init__(self, cfg: BrokerConfig):
        self.cfg = cfg

    # ===================================================================
    # Role manifest management (TUF-inspired trust hierarchy)
    # ===================================================================

    def build_role_manifest(self, version: int = 1,
                             expires_at: Optional[int] = None) -> Tuple[RoleManifest, ThresholdSignature]:
        """Build a RoleManifest from current role_keys + sign with t-of-n root keys.

        The manifest is canonical-serialized, then signed by `root_threshold`
        of the `root_keys`. The (manifest, threshold_sig) pair is what the
        device fetches via /pubroles and verifies against its pre-provisioned
        root_pks.
        """
        if len(self.cfg.root_keys) < self.cfg.root_threshold:
            raise ValueError(
                f"not enough root keys ({len(self.cfg.root_keys)}) for "
                f"threshold {self.cfg.root_threshold}"
            )
        if DELIVERY_ROLE not in self.cfg.role_keys:
            raise ValueError(f"missing {DELIVERY_ROLE} role key")

        exp = expires_at if expires_at is not None else (int(time.time()) + 365 * 24 * 3600)
        manifest = RoleManifest(
            version=version,
            expires_at=exp,
            broker_id=self.cfg.broker_id,
            role_keys={name: pk for name, (_, pk) in self.cfg.role_keys.items()},
        )
        msg = manifest.to_bytes()

        # Sign with the first `root_threshold` root keys (in real deployment,
        # each root key holder would sign independently; for the prototype,
        # we simulate this by signing with the first t keys we have access to).
        signer_indices = list(range(self.cfg.root_threshold))
        signatures = [
            crypto.sign(self.cfg.root_keys[i][0], msg)
            for i in signer_indices
        ]
        threshold_sig = ThresholdSignature(
            signer_indices=tuple(signer_indices),
            signatures=tuple(signatures),
        )
        return manifest, threshold_sig

    # ===================================================================
    # Phase A: Trusted-Input Establishment (Algorithm 1, right half)
    # ===================================================================

    def receive_upload(self, T_u: UploadPackage) -> TrustedInput:
        """Recover, verify, and accept publisher submission U_0 → U."""
        # Step 12: k_u ← Dec_{sk_B}(E_u)
        try:
            k_u = crypto.decapsulate(self.cfg.sk_B_enc, T_u.E_u)
        except Exception:
            raise ValueError("encapsulation recovery failed (G1: upload path)")

        # Step 15: U_0' ← Dec_{k_u}(C_u)
        try:
            plaintext = crypto.sym_decrypt(k_u, T_u.nonce_u, T_u.C_u, T_u.aad_u)
        except Exception:
            raise ValueError("upload payload decryption failed (G1: upload path)")

        # Step 18: parse U_0'
        try:
            d = json.loads(plaintext.decode("utf-8"))
            U_0 = UpstreamSubmission.from_dict(d)
        except Exception:
            raise ValueError("upload parsing failed (G1: upload path)")

        # Step 21: verify publisher identity
        if self.cfg.authorized_publishers:
            # Match cred_P against an authorized publisher entry.
            match = False
            for pid, pk_pem in self.cfg.authorized_publishers.items():
                if U_0.cred_P == pk_pem:
                    match = True
                    publisher_id = pid
                    break
            if not match:
                raise ValueError(
                    f"publisher identity not authorized (G1: identity check)"
                )
        else:
            publisher_id = U_0.S.pid

        # Step 24: signature verification
        if not crypto.verify(U_0.cred_P, U_0.S.to_bytes(), U_0.sigma_P):
            raise ValueError(
                f"publisher signature invalid (G1: signature check, attack: "
                f"publisher signature forgery)"
            )

        # Step 26-27: digest consistency
        h_A_recomputed = crypto.H(U_0.A)
        if h_A_recomputed != U_0.S.h_A:
            raise ValueError(
                f"artifact digest mismatch (G1: digest consistency, attack: "
                f"artifact substitution)"
            )

        # Step 29-30: record provenance evidence and accept as trusted input U
        meta_U = {
            "verified_at": int(time.time()),
            "publisher_id": publisher_id,
            "broker_id": self.cfg.broker_id,
        }
        return TrustedInput(
            A=U_0.A,
            S=U_0.S,
            sigma_P=U_0.sigma_P,
            cred_P=U_0.cred_P,
            meta_U=meta_U,
        )

    # ===================================================================
    # Phase B: Device-Bound Delivery Construction (Algorithm 2, Phase II)
    # ===================================================================

    def gen_runtime_material(
        self,
        U: TrustedInput,
        K_rt: bytes,
        id_i: str,
        tag_bits: int = None,
    ) -> RuntimeMaterial:
        """GenRT(P, K_rt, ctx) — §4.6.

        Generates per-BB runtime ledger for ARM-instrumented binaries.
        The binary must be compiled with `bridge_pass.so` (LLVM ModulePass)
        which emits `.bridge_table` and `.bridge_succ` side-tables.

        Raises ValueError if the binary is not ARM or not instrumented.
        """
        tag_bits = tag_bits or self.cfg.tag_bits
        from .arch import detect_arch
        arch = detect_arch(U.A)
        if arch not in ("arm", "aarch64"):
            raise ValueError(
                f"unsupported architecture '{arch}' — BRIDGE runtime "
                f"protection requires ARM binaries compiled with "
                f"build_arm_program.sh (LLVM bridge-instrument pass)"
            )
        from .arm_runtime import gen_arm_runtime_material
        return gen_arm_runtime_material(U, K_rt, id_i, tag_bits=tag_bits)

    @staticmethod
    def bind_payload(P: bytes, L_i: RuntimeMaterial) -> bytes:
        """Bind(P, L_i) — Equation (17).

        For the prototype the binding is *reference* binding: P† is the
        executable bytes themselves (so the device can still execute it),
        while H(P†) and H(L_i) are jointly committed to in the signed
        manifest, which is what the device verifies at acceptance time.
        """
        return P

    def construct_delivery(
        self,
        U: TrustedInput,
        reg: DeviceRegistration,
        decl: Optional[Dict[str, Any]] = None,
        tag_bits: Optional[int] = None,
        t: Optional[int] = None,
    ) -> Tuple[DeliveryObject, Manifest, bytes]:
        """Algorithm 2 Phase II: build T_i = (E_i, W_i).

        Returns (T_i, M, K_root) — the manifest is returned separately so
        tests can inspect it; K_root is returned for tests but is not part of
        the transmitted object.
        """
        tag_bits = tag_bits or self.cfg.tag_bits
        decl = dict(decl or {})
        decl.setdefault("runtime", "hmac-sha256")
        decl.setdefault("tag_bits", tag_bits)
        decl.setdefault("kdf_alg", "hkdf-sha256")
        decl.setdefault("enc_alg", "aes-256-gcm")
        decl.setdefault("encapsulation", "rsa-oaep-sha256")

        id_i = reg.id_i
        id_P = U.S.pid
        ver = U.S.ver

        # Step 11: K_root ← random
        K_root = crypto.random_symmetric_key()

        # Steps 12-13: K_rt, K_enc via HKDF with role-specific info strings
        K_rt = crypto.kdf(
            K_root,
            b"runtime|" + id_i.encode() + b"|" + id_P.encode() + b"|" + str(ver).encode(),
        )
        K_enc = crypto.kdf(
            K_root,
            b"payload|" + id_i.encode() + b"|" + id_P.encode() + b"|" + str(ver).encode(),
        )

        # Step 14: L_i ← GenRT(P, K_rt, ctx)
        L_i = self.gen_runtime_material(U, K_rt, id_i, tag_bits=tag_bits)

        # Step 15: P† ← Bind(P, L_i)
        P_dagger = self.bind_payload(U.A, L_i)

        # Step 16: Π ← (id_P, ver, id_i, H(U), H(P†), t)
        t = t if t is not None else int(time.time())
        Pi = Provenance(
            id_P=id_P,
            ver=ver,
            id_i=id_i,
            H_U=crypto.H(U.to_bytes()),
            H_P_dagger=crypto.H(P_dagger),
            t=t,
        )

        # Step 17: E_i ← Enc_{pk_i}(K_root)
        E_i = crypto.encapsulate(reg.pk_i, K_root)

        # Step 18: M ← (Π, decl, H(L_i), H(P†), H(E_i))
        M = Manifest(
            Pi=Pi,
            decl=decl,
            H_L=crypto.H(L_i.to_bytes()),
            H_P_dagger=crypto.H(P_dagger),
            H_E=crypto.H(E_i),
        )

        # Step 19: σ_B ← Sign_{sk_delivery}(M)
        # σ_B is signed by the delivery role key (not the old single sk_B).
        # The device verifies σ_B against the delivery pk from the root-signed
        # RoleManifest it cached at enrollment.
        delivery_sk = self.cfg.role_keys[DELIVERY_ROLE][0]
        sigma_B = crypto.sign(delivery_sk, M.to_bytes())

        # Steps 20-22: B_i ← (P†, L_i, M, σ_B). L_i is serialized as JSON so
        # the device can reconstruct a RuntimeMaterial whose to_bytes() hashes
        # back to M.H_L — the manifest hash binds the canonical form.
        bundle = DeliveryBundle(
            P_dagger=P_dagger,
            L_i=json.dumps(L_i.to_dict()).encode("utf-8"),
            M=M,
            sigma_B=sigma_B,
        )

        # Step 23: W_i ← Enc_{K_enc}(B_i)
        nonce_w = crypto.random_nonce()
        aad_w = (
            b"BRIDGE-delivery|"
            + id_i.encode() + b"|"
            + id_P.encode() + b"|"
            + str(ver).encode()
        )
        bundle_bytes = json.dumps(bundle.to_dict()).encode("utf-8")
        W_i = crypto.sym_encrypt(K_enc, nonce_w, bundle_bytes, aad_w)

        # Step 24: T_i ← (E_i, W_i)
        header = {"id_i": id_i, "id_P": id_P, "ver": ver}
        T_i = DeliveryObject(
            E_i=E_i, W_i=W_i, nonce_w=nonce_w, aad_w=aad_w, header=header,
        )
        return T_i, M, K_root


__all__ = [
    "Broker", "BrokerConfig", "DEFAULT_TAG_BITS",
    "ROLE_NAMES", "DELIVERY_ROLE", "DEFAULT_ROOT_THRESHOLD", "DEFAULT_ROOT_KEY_COUNT",
]
