"""BRIDGE 信任模型：t-of-n Ed25519 多签 RoleManifest（root 角色）。

root 角色由 n 把 Ed25519 公钥构成；RoleManifest 由任意 t 把独立签名；
验证方（Broker 工具或设备固件）要求 ≥t 个来自不同 root 公钥的有效签名。
术语诚实称为"多签"（multisig）而非"阈值签名"。固件侧验证逻辑与本模块
的字节布局逐字节一致（见 docs 规格）。
"""
import json
import struct

from bridge_crypto import ed_sign, ed_verify, ed_keypair

ROLE_MAGIC = b"M\x01"


def role_manifest_bytes(delivery_pk, version=1):
    obj = {"ver": version, "delivery_pk": delivery_pk.hex()}
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign_manifest(manifest, root_sks, t):
    """artifact = M\x01 ‖ u32 len(manifest) ‖ manifest ‖ u16 nsig ‖ (u8 idx ‖ sig64)*"""
    sigs = b""
    for idx in range(min(t, len(root_sks))):
        sigs += struct.pack("<B", idx) + ed_sign(root_sks[idx], manifest)
    out = ROLE_MAGIC + struct.pack("<I", len(manifest)) + manifest
    out += struct.pack("<H", len(sigs) // 65)
    out += sigs
    return out


def verify_manifest(artifact, root_pks, t):
    """校验 ≥t 个来自不同 root 公钥的有效签名；成功返回 delivery_pk。"""
    ml = len(ROLE_MAGIC)
    if artifact[:ml] != ROLE_MAGIC:
        raise ValueError("bad role manifest magic")
    (mlen,) = struct.unpack("<I", artifact[ml:ml + 4])
    manifest = artifact[ml + 4:ml + 4 + mlen]
    rest = artifact[ml + 4 + mlen:]
    (nsig,) = struct.unpack("<H", rest[:2])
    pos, used, ok = 2, set(), 0
    for _ in range(nsig):
        idx = rest[pos]
        sig = rest[pos + 1:pos + 65]
        pos += 65
        if idx >= len(root_pks) or idx in used:
            continue
        if ed_verify(root_pks[idx], sig, manifest):
            used.add(idx)
            ok += 1
    if ok < t:
        raise ValueError("fewer than %d valid distinct root signatures" % t)
    obj = json.loads(manifest.decode())
    return bytes.fromhex(obj["delivery_pk"])
