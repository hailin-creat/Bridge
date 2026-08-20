"""BRIDGE 交付框架密码层（Python 侧，基于 cryptography）。

所有接口 bytes 进 bytes 出；设备侧 C 实现（Monocypher + 自写 HKDF）必须与
本模块的字节序、HKDF salt/info 串、AEAD 构造逐字节一致（见 docs 规格）。
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

ZERO12 = b"\x00" * 12


def sha256(data):
    d = hashes.Hash(hashes.SHA256())
    d.update(data)
    return d.finalize()


def hkdf(ikm, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=info).derive(ikm)


def aead_enc(key, nonce, pt, aad):
    return ChaCha20Poly1305(key).encrypt(nonce, pt, aad)


def aead_dec(key, nonce, ct, aad):
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


def ed_sign(sk, msg):
    return Ed25519PrivateKey.from_private_bytes(sk).sign(msg)


def ed_verify(pk, sig, msg):
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except Exception:
        return False


def ed_keypair():
    sk = Ed25519PrivateKey.generate()
    return (sk.private_bytes_raw(), sk.public_key().public_bytes_raw())


def x25519_keypair():
    sk = X25519PrivateKey.generate()
    return (sk.private_bytes_raw(), sk.public_key().public_bytes_raw())


def x25519_shared(sk, pk):
    return X25519PrivateKey.from_private_bytes(sk).exchange(
        X25519PublicKey.from_public_bytes(pk))


def seal(k_pub, msg, aad):
    """X25519 临时封装：eph_pk(32) || AEAD_{K_ecdh}(msg)；K_ecdh = HKDF(shared)."""
    esk = X25519PrivateKey.generate()
    shared = esk.exchange(X25519PublicKey.from_public_bytes(k_pub))
    key = hkdf(shared, salt=b"BRIDGE-ecdh-v1", info=aad, length=32)
    return esk.public_key().public_bytes_raw() + aead_enc(key, ZERO12, msg, aad)


def open_seal(k_sk, blob, aad):
    shared = X25519PrivateKey.from_private_bytes(k_sk).exchange(
        X25519PublicKey.from_public_bytes(blob[:32]))
    key = hkdf(shared, salt=b"BRIDGE-ecdh-v1", info=aad, length=32)
    return aead_dec(key, ZERO12, blob[32:], aad)


def ctx(id_i, pid, ver):
    """交付上下文串：设备/程序/版本绑定（HKDF info 与 AEAD aad 共用）。"""
    return f"{id_i}|{pid}|{ver}".encode()
