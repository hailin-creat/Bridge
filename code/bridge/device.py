"""Device side of BRIDGE (§4.4 Phase I + §4.5).

The Device:
  Phase I — Enrollment (Algorithm 2, Phase I):
    * pick a PUF challenge C_i, derive R_i = PUF(C_i)              (Eq 9)
    * run the fuzzy extractor Gen(R_i) → (SK_i, h_i)               (Eq 10)
    * generate device keypair (sk_i, pk_i) = KeyGen(1^λ)            (Eq 11)
    * seal sk_i under SK_i: s_i = Enc_{SK_i}(sk_i)                  (Eq 12)
    * register (id_i, pk_i, C_i) with the Broker, store st_i locally
  Phase II — Recovery and Unified Acceptance (§4.5):
    * recompute R_i' = PUF(C_i)                                     (Eq 25)
    * recover SK_i = Rep(R_i', h_i)                                  (Eq 26)
    * decrypt sk_i = Dec_{SK_i}(s_i)                                 (Eq 27)
    * decapsulate K_root = Dec_{sk_i}(E_i)
    * derive K_enc via KDF and decrypt W_i → bundle B_i
    * unified acceptance: verify σ_B, manifest digest consistency,
      header ↔ Π cross-check, and version monotonicity
    * accept (P†, L_i) as the recovered execution representation
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from . import crypto
from .artifacts import (
    AcceptedProgram,
    DeliveryBundle,
    DeliveryObject,
    DeviceRegistration,
    DeviceState,
    LedgerEntry,
    Manifest,
    RoleManifest,
    RuntimeMaterial,
    ThresholdSignature,
)


@dataclass
class DeviceConfig:
    id_i: str
    root_pks: List[bytes] = field(default_factory=list)
    """List of n root role public keys (PEM), pre-provisioned out-of-band.
    Used to verify the threshold signature on the broker's RoleManifest."""
    root_threshold: int = 3
    """t (default 3) — at least t of root_pks must sign the RoleManifest."""
    puf_noise_rate: float = 0.05  # simulate noisy PUF to exercise FE
    puf_response_len: int = 160   # bytes; must be a multiple of repeat*8
    cached_role_manifest: Optional[RoleManifest] = None
    """RoleManifest fetched at enrollment, used to verify σ_B against the
    delivery role pk it contains."""


class Device:
    """Device entity — enrolls, recovers, and accepts protected payloads."""

    def __init__(self, cfg: DeviceConfig):
        self.cfg = cfg
        self.puf = crypto.PUF(cfg.id_i, noise_rate=cfg.puf_noise_rate)
        self.fe = crypto.FuzzyExtractor(repeat=5)
        self.state: Optional[DeviceState] = None
        self.sk_i: Optional[bytes] = None  # RSA private key (PEM), recovered on demand

    # ===================================================================
    # Role manifest verification (TUF-inspired trust hierarchy)
    # ===================================================================

    def verify_role_manifest(self, manifest: RoleManifest,
                              threshold_sig: ThresholdSignature) -> bool:
        """Verify the t-of-n threshold signature on a RoleManifest.

        The device checks that at least `root_threshold` of its pre-provisioned
        `root_pks` produced valid Ed25519 signatures over the manifest bytes.
        If so, the manifest's role_keys (especially delivery pk) are trusted.
        """
        if not self.cfg.root_pks:
            raise ValueError("device has no pre-provisioned root_pks")
        return crypto.verify_threshold(
            manifest.to_bytes(),
            self.cfg.root_pks,
            list(threshold_sig.signer_indices),
            list(threshold_sig.signatures),
            self.cfg.root_threshold,
        )

    def delivery_pk(self) -> bytes:
        """The delivery role's public key, from the cached RoleManifest.
        Used to verify σ_B in unified acceptance."""
        if self.cfg.cached_role_manifest is None:
            raise RuntimeError("no cached RoleManifest — fetch via /pubroles first")
        return self.cfg.cached_role_manifest.role_keys["delivery"]

    # ===================================================================
    # Phase I: Enrollment (Algorithm 2, Phase I)
    # ===================================================================

    def enroll(self) -> Tuple[DeviceRegistration, DeviceState]:
        """Generate PUF + fuzzy extractor + RSA keypair, register with Broker.

        Returns (registration_to_send, local_state_stored).
        """
        # Step 2: C_i ← random
        C_i = crypto.random_bytes(32)

        # Step 3: R_i ← PUF(C_i)  (with the configured PUF response length)
        R_i = self.puf(C_i, length=self.cfg.puf_response_len)

        # Step 4: (SK_i, h_i) ← Gen(R_i)
        SK_i, h_i = self.fe.gen(R_i)

        # Step 5: (sk_i, pk_i) ← KeyGen(1^λ)  — RSA-OAEP keypair
        sk_i_pem, pk_i_pem = crypto.generate_encapsulation_keypair(key_size=1024)

        # Step 6: s_i ← Enc_{SK_i}(sk_i)  — seal sk_i under SK_i
        nonce_s = crypto.random_nonce()
        aad_s = b"BRIDGE-sealed-sk|" + self.cfg.id_i.encode()
        s_i = crypto.sym_encrypt(SK_i, nonce_s, sk_i_pem, aad_s)
        # Stash nonce/aad alongside the ciphertext.
        s_i_payload = json.dumps({
            "ct": __import__("base64").b64encode(s_i).decode(),
            "nonce": __import__("base64").b64encode(nonce_s).decode(),
            "aad": __import__("base64").b64encode(aad_s).decode(),
        }).encode("utf-8")

        # Step 7: register (id_i, pk_i, C_i) with Broker
        reg = DeviceRegistration(id_i=self.cfg.id_i, pk_i=pk_i_pem, C_i=C_i)

        # Step 8: st_i ← (C_i, h_i, s_i, pk_i, last_ver=0)
        self.state = DeviceState(
            id_i=self.cfg.id_i,
            C_i=C_i,
            h_i=h_i,
            s_i=s_i_payload,
            pk_i=pk_i_pem,
            last_ver=0,
        )
        self.sk_i = sk_i_pem  # cache while we still hold it; recovery will reproduce it
        return reg, self.state

    # ===================================================================
    # Phase II: Recovery and Unified Acceptance (§4.5)
    # ===================================================================

    def recover_local_secret(self) -> bytes:
        """Equations (25)–(27): recover SK_i and sk_i from local state."""
        if self.state is None:
            raise RuntimeError("device has not enrolled")

        # Eq (25): R_i' = PUF(C_i)
        R_i_prime = self.puf(self.state.C_i, length=self.cfg.puf_response_len)

        # Eq (26): SK_i ← Rep(R_i', h_i)
        SK_i = self.fe.rep(R_i_prime, self.state.h_i)

        # Eq (27): sk_i ← Dec_{SK_i}(s_i)
        # Parse the sealed-sk payload we stored at enrollment.
        import base64 as _b64
        payload = json.loads(self.state.s_i.decode("utf-8"))
        ct = _b64.b64decode(payload["ct"])
        nonce_s = _b64.b64decode(payload["nonce"])
        aad_s = _b64.b64decode(payload["aad"])
        try:
            sk_i_pem = crypto.sym_decrypt(SK_i, nonce_s, ct, aad_s)
        except Exception as e:
            raise ValueError(
                f"local sk_i recovery failed (G2: device-bound recoverability, "
                f"attack: device-state tampering): {e}"
            )
        self.sk_i = sk_i_pem
        return sk_i_pem

    def _derive_kenc(self, K_root: bytes, id_i: str, id_P: str, ver: int) -> bytes:
        info = (
            b"payload|" + id_i.encode()
            + b"|" + id_P.encode()
            + b"|" + str(ver).encode()
        )
        return crypto.kdf(K_root, info)

    def recover_and_accept(self, T_i: DeliveryObject) -> AcceptedProgram:
        """Full §4.5 pipeline: recover K_root, decrypt W_i, unified acceptance."""
        if self.state is None:
            raise RuntimeError("device has not enrolled")

        header = T_i.header or {}
        id_i = header.get("id_i", self.cfg.id_i)
        id_P = header.get("id_P")
        ver = header.get("ver")
        if id_i != self.cfg.id_i:
            raise ValueError(
                f"delivery header id_i mismatch (G2: device-bound; this "
                f"delivery was not built for this device)"
            )
        if id_P is None or ver is None:
            raise ValueError("delivery header missing id_P or ver")

        # Eq (25)-(27): recover sk_i
        if self.sk_i is None:
            self.recover_local_secret()
        sk_i = self.sk_i

        # Step: K_root ← Dec_{sk_i}(E_i)  — RSA-OAEP decapsulate
        try:
            K_root = crypto.decapsulate(sk_i, T_i.E_i)
        except Exception:
            raise ValueError(
                "E_i decapsulation failed (G2: device-bound recoverability, "
                "attack: cross-device replay or device substitution)"
            )

        # Derive K_enc and decrypt W_i
        K_enc = self._derive_kenc(K_root, id_i, id_P, int(ver))
        try:
            bundle_bytes = crypto.sym_decrypt(K_enc, T_i.nonce_w, T_i.W_i, T_i.aad_w)
        except Exception:
            raise ValueError(
                "W_i decryption failed (G1/G3: payload integrity, attack: "
                "outer-manifest tampering or delivery-object tampering)"
            )

        # Parse the bundle
        bundle = DeliveryBundle.from_dict(json.loads(bundle_bytes.decode("utf-8")))
        M = bundle.M

        # ----- Unified acceptance (§4.5) -----
        # (a) Verify σ_B over M using the delivery role pk from the cached
        # RoleManifest (not the old single broker_pk_B). The RoleManifest
        # itself was threshold-verified at enrollment.
        if self.cfg.cached_role_manifest is None:
            raise ValueError(
                "no cached RoleManifest — fetch via /pubroles at enrollment first"
            )
        delivery_pk = self.delivery_pk()
        if not crypto.verify(delivery_pk, M.to_bytes(), bundle.sigma_B):
            raise ValueError(
                "Broker signature invalid (G1: delivery provenance, attack: "
                "manifest tampering or delivery key compromise + rotation)"
            )

        # (b) Header ↔ Π cross-check
        if M.Pi.id_i != id_i or M.Pi.id_P != id_P or M.Pi.ver != int(ver):
            raise ValueError(
                "header / provenance mismatch (G3: recovered-object consistency)"
            )

        # (c) Version monotonicity (rollback protection)
        if int(ver) <= self.state.last_ver:
            raise ValueError(
                f"version {ver} not greater than last accepted {self.state.last_ver} "
                f"(G1: rollback protection, attack: rollback replay)"
            )

        # (d) H(U) — we can't recompute (we don't have U), but we accept it
        #     as part of the signed manifest. The Broker's signature already
        #     binds Π to U at construction time.

        # (e) H(P†) consistency
        if crypto.H(bundle.P_dagger) != M.H_P_dagger:
            raise ValueError(
                "H(P†) mismatch (G3: recovered-object consistency, attack: "
                "payload substitution after manifest signing)"
            )

        # (f) H(E_i) consistency
        if crypto.H(T_i.E_i) != M.H_E:
            raise ValueError(
                "H(E_i) mismatch (G3: recovered-object consistency, attack: "
                "encapsulated-key substitution)"
            )

        # (g) Deserialize L_i and check H(L_i)
        L_i = RuntimeMaterial.from_dict(json.loads(bundle.L_i.decode("utf-8")))
        if crypto.H(L_i.to_bytes()) != M.H_L:
            raise ValueError(
                "H(L_i) mismatch (G4: runtime protection, attack: ledger tampering)"
            )

        # (h) Cross-check that L_i's metadata matches the delivery context
        if L_i.id_P != id_P or L_i.ver != int(ver) or L_i.id_i != id_i:
            raise ValueError(
                "L_i metadata mismatch (G4: runtime protection, attack: "
                "ledger cross-binding)"
            )

        # Accept (P†, L_i) as the recovered execution representation
        self.state.last_ver = int(ver)
        return AcceptedProgram(P_dagger=bundle.P_dagger, L_i=L_i, Pi=M.Pi, M=M)


__all__ = ["Device", "DeviceConfig"]
