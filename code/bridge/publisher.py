"""Publisher side of BRIDGE (§4.3, Algorithm 1 left half).

The Publisher:
  1. computes h_A = H(A)                  (Equation 1)
  2. builds the digest statement S        (Equation 2)
  3. signs σ_P = Sign_{sk_P}(S)            (Equation 3)
  4. packages U_0 = (A, S, σ_P, cred_P)    (Equation 4)
  5. hybrid-encrypts under pk_B: E_u = Enc_{pk_B}(k_u), C_u = Enc_{k_u}(U_0)

Output is an `UploadPackage` ready to be sent over an untrusted channel.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from . import crypto
from .artifacts import Statement, UpstreamSubmission, UploadPackage


@dataclass
class PublisherConfig:
    pid: str                 # program identifier
    ver: int                  # version
    sk_P: bytes               # Ed25519 private key (PEM)
    cred_P: bytes             # publisher credential (Ed25519 public key PEM)
    alg: str = crypto.HASH_NAME


class Publisher:
    """Publisher entity — produces signed provenance evidence for a program."""

    def __init__(self, cfg: PublisherConfig):
        self.cfg = cfg

    def build_statement(self, A: bytes, t: Optional[int] = None) -> Statement:
        """Equation (1)+(2): H(A) and the digest statement S."""
        h_A = crypto.H(A)
        return Statement(
            pid=self.cfg.pid,
            h_A=h_A,
            alg=self.cfg.alg,
            t=t if t is not None else int(time.time()),
            ver=self.cfg.ver,
        )

    def sign_statement(self, S: Statement) -> bytes:
        """Equation (3): σ_P = Sign_{sk_P}(S)."""
        return crypto.sign(self.cfg.sk_P, S.to_bytes())

    def build_submission(self, A: bytes, t: Optional[int] = None) -> UpstreamSubmission:
        """Equation (4): U_0 = (A, S, σ_P, cred_P)."""
        S = self.build_statement(A, t=t)
        sigma_P = self.sign_statement(S)
        return UpstreamSubmission(
            A=A,
            S=S,
            sigma_P=sigma_P,
            cred_P=self.cfg.cred_P,
        )

    def hybrid_encrypt(self, U_0: UpstreamSubmission, pk_B: bytes) -> UploadPackage:
        """Hybrid-encrypt U_0 under Broker public key pk_B.

        Generates a one-time upload session key k_u, encapsulates it with the
        Broker's RSA-OAEP public key, then encrypts the serialized U_0 with
        AES-256-GCM under k_u. The associated data binds the upload to its
        program identifier and version.
        """
        import json
        k_u = crypto.random_symmetric_key()
        E_u = crypto.encapsulate(pk_B, k_u)
        nonce_u = crypto.random_nonce()
        aad_u = (
            b"BRIDGE-upload|"
            + self.cfg.pid.encode()
            + b"|"
            + str(self.cfg.ver).encode()
        )
        plaintext = json.dumps(U_0.to_dict()).encode("utf-8")
        C_u = crypto.sym_encrypt(k_u, nonce_u, plaintext, aad_u)
        return UploadPackage(E_u=E_u, C_u=C_u, nonce_u=nonce_u, aad_u=aad_u)

    def upload(self, A: bytes, pk_B: bytes, t: Optional[int] = None) -> UploadPackage:
        """Full Publisher pipeline: build, sign, and hybrid-encrypt U_0."""
        U_0 = self.build_submission(A, t=t)
        return self.hybrid_encrypt(U_0, pk_B)


__all__ = ["Publisher", "PublisherConfig"]
