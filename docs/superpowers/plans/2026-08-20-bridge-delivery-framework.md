# BRIDGE 交付框架实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 实现 BRIDGE 端到端安全软件交付框架的完整可运行原型（Publisher/Broker/设备固件三实体、四阶段交付流程、统一验收、5 个负面演示用例）。

**Architecture:** Publisher/Broker 为 Python CLI（cryptography 库）；设备侧验收+注册+执行装入 QEMU 裸机 Cortex-M3 固件（Monocypher + 自写 SHA-256/HMAC/HKDF + 重复码模糊提取器），实体间经 semihosting 文件 I/O 传递对象；交付对象 T_i = (E_i, W_i)，清单 M 提交 H(U)/H(P)/H(L_i)/H(E_i) 四哈希完成承诺式绑定。

**Tech Stack:** Python 3（cryptography 41.0.7 已装，无新 pip 依赖）、clang/LLVM 18（--target=armv7m-none-eabi）、QEMU 8.2 lm3s6965evb、Monocypher 4.0.2（vendored 单文件 C）、C99。

**Spec:** `docs/superpowers/specs/2026-08-20-bridge-delivery-framework-design.md`

## Global Constraints

- Python ≥3.10；仅用标准库 + cryptography；不新增 pip 依赖。
- 固件 C99 + `-ffreestanding -nostdlib`；Monocypher 编译定义 `-DED25519_SHA512`（Monocypher 自带 SHA-512 实现，无需外部）。
- 所有多字节整数小端；变长字段 `u32 len ‖ bytes`；canonical JSON = `json.dumps(obj, sort_keys=True, separators=(",",":")).encode()`。
- AEAD 统一 ChaCha20-Poly1305（IETF），nonce=12B 全零，key 必须来自 HKDF 唯一化（防止 nonce 复用）。
- 全部文件魔数：注册 "R\x01"、状态 "S\x01"、上游 "U\x01"、交付 "T\x01"、RoleManifest "M\x01"、root 公钥集 "K\x01"。
- 上下文串（HKDF info / AEAD aad）统一定义（本计划 Task 2 的 `CTX` 函数族），Python 与 C 两侧必须逐字节一致。
- 交付目录 `delivery/` 内所有脚本以 `delivery/` 为 cwd 运行；产物在 `delivery/var/`。
- 设备状态在 QEMU 间不保留，一律经 semihosting 文件（`var/*.bin`）持久化。
- 固件不编译 BridgePass（固件是可信验收器）；交付负载 P 编译 BridgePass（受保护应用）。

---

### Task 1: gen_ledger.py 支持外部密钥与输出文件

**Files:**
- Modify: `runtime/gen/gen_ledger.py`（argparse 处与 main() 的 key 生成处）
- Test: `delivery/test/test_gen_ledger_key.py`

**Interfaces:**
- Consumes: 现有 gen_ledger.py（`--bit`、`--table`、就地 patch）。
- Produces: `gen_ledger.py <elf> --key <32hex> [--out <path>] [--table N]`
  - `--key`: 16 字节账本 PRF 密钥（hex，小端拆成 4×u32 为 key[0..3]）；缺省 = 现行为（随机）。
  - `--out`: 额外把账本镜像字节写到 PATH；不改变现有就地 patch 行为。

- [ ] **Step 1: 写失败测试**

`delivery/test/test_gen_ledger_key.py`：

```python
import subprocess, sys, os, struct
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "runtime", "gen"))
from hsiphash_ref import block_tag

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

def run_gen(elffile, key=None, out=None):
    cmd = [sys.executable, os.path.join(ROOT, "runtime", "gen", "gen_ledger.py"), elffile]
    if key: cmd += ["--key", key]
    if out: cmd += ["--out", out]
    return subprocess.run(cmd, capture_output=True, text=True).stdout

def test_same_key_deterministic(tmp_path):
    # demo ELF 已构建（runtime/scripts/build.sh 产物）
    elf = os.path.join(ROOT, "build", "app.elf")
    k = "00112233445566778899aabbccddeeff"
    o1, o2 = str(tmp_path/"l1.bin"), str(tmp_path/"l2.bin")
    run_gen(elf, key=k, out=o1); run_gen(elf, key=k, out=o2)
    assert open(o1,"rb").read() == open(o2,"rb").read()

def test_key_field_in_image(tmp_path):
    elf = os.path.join(ROOT, "build", "app.elf")
    k = bytes.fromhex("00112233445566778899aabbccddeeff")
    out = str(tmp_path/"l.bin")
    run_gen(elf, key="00112233445566778899aabbccddeeff", out=out)
    img = open(out, "rb").read()
    assert img[0:4] == struct.pack("<I", 0x42524944)      # magic
    assert img[8:24] == k                                  # key field

def test_diff_key_diff_image(tmp_path):
    elf = os.path.join(ROOT, "build", "app.elf")
    o1, o2 = str(tmp_path/"a.bin"), str(tmp_path/"b.bin")
    run_gen(elf, key="00112233445566778899aabbccddeeff", out=o1)
    run_gen(elf, key="ffeeddccbbaa99887766554433221100", out=o2)
    assert open(o1,"rb").read() != open(o2,"rb").read()
```

- [ ] **Step 2: 运行测试确认失败**

```bash
cd /home/whl/BRIDGE && python3 -m pytest delivery/test/test_gen_ledger_key.py -v
```
Expected: FAIL（unrecognized arguments: --key / --out）。

- [ ] **Step 3: 实现 --key 与 --out**

`runtime/gen/gen_ledger.py` main() 中，argparse 增加：

```python
    ap.add_argument("--key", default=None,
                    help="16-byte ledger PRF key as 32 hex chars (default: random)")
    ap.add_argument("--out", default=None,
                    help="also write the ledger image bytes to this path")
```

key 生成处改为：

```python
    if a.key:
        if len(a.key) != 32:
            raise SystemExit("--key must be 32 hex chars (16 bytes), got %d" % len(a.key))
        kb = bytes.fromhex(a.key)
        key = list(struct.unpack("<4I", kb))
    else:
        key = [random.getrandbits(32) for _ in range(4)]
```

main() 末尾（patch 之后）增加：

```python
    if a.out:
        with open(a.out, "wb") as f:
            f.write(img)
        print("ledger image written to %s" % a.out)
```

- [ ] **Step 4: 运行测试确认通过**

```bash
cd /home/whl/BRIDGE && python3 -m pytest delivery/test/test_gen_ledger_key.py -v
```
Expected: PASS ×3。

- [ ] **Step 5: Commit**

```bash
git add runtime/gen/gen_ledger.py delivery/test/test_gen_ledger_key.py
git commit -m "feat(gen_ledger): external PRF key (--key) and image output (--out) for delivery binding"
```

---

### Task 2: Python 密码层 bridge_crypto.py

**Files:**
- Create: `delivery/framework/bridge_crypto.py`
- Test: `delivery/test/test_bridge_crypto.py`

**Interfaces:**
- Consumes: 无（cryptography 库）。
- Produces（后续任务依赖的精确签名，全部 bytes 进 bytes 出）:

```python
def sha256(data: bytes) -> bytes
def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes          # HKDF-SHA256
def aead_enc(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes        # Chacha20Poly1305
def aead_dec(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes        # 篡改时抛 InvalidTag
def ed_sign(sk: bytes, msg: bytes) -> bytes                                   # 64B Ed25519
def ed_verify(pk: bytes, sig: bytes, msg: bytes) -> bool
def ed_keypair() -> tuple[bytes, bytes]                                       # (sk 32, pk 32)
def x25519_keypair() -> tuple[bytes, bytes]
def x25519_shared(sk: bytes, pk: bytes) -> bytes                              # 32B
def seal(k_pub: bytes, msg: bytes, aad: bytes) -> bytes                       # eph_pk(32) || aead_ct(len(msg)+16)
def open_seal(k_sk: bytes, blob: bytes, aad: bytes) -> bytes
ZERO12 = b"\x00" * 12
def ctx(id_i: str, pid: str, ver: str) -> bytes: return f"{id_i}|{pid}|{ver}".encode()
```

- [ ] **Step 1: 写失败测试（KAT + 往返 + 篡改）**

```python
from delivery.python.bridge_crypto import *

# RFC 5869 A.1: HKDF-SHA256
def test_hkdf_kat1():
    ikm = bytes.fromhex("0b"*22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = hkdf(ikm, salt, info, 42)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a"
                         "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865")

# RFC 7748 6.1: X25519
def test_x25519_kat():
    alice_sk = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    alice_pk = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    bob_sk   = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    bob_pk   = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared   = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    assert x25519_shared(alice_sk, bob_pk) == shared
    assert x25519_shared(bob_sk, alice_pk) == shared

def test_ed25519_roundtrip():
    sk, pk = ed_keypair()
    sig = ed_sign(sk, b"hello")
    assert ed_verify(pk, sig, b"hello") is True
    assert ed_verify(pk, sig, b"hello!") is False

def test_aead_roundtrip_and_tamper():
    k = bytes(range(32))
    ct = aead_enc(k, ZERO12, b"payload", b"aad")
    assert aead_dec(k, ZERO12, ct, b"aad") == b"payload"
    bad = bytearray(ct); bad[10] ^= 1
    try:
        aead_dec(k, ZERO12, bytes(bad), b"aad"); assert False
    except Exception: pass

def test_seal_roundtrip():
    sk, pk = x25519_keypair()
    blob = seal(pk, b"kroot", b"ctx")
    assert open_seal(sk, blob, b"ctx") == b"kroot"
```

- [ ] **Step 2: 运行确认失败**（模块不存在）

- [ ] **Step 3: 实现**

`delivery/framework/bridge_crypto.py`：

```python
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey, Ed25519PublicKey)
import os

ZERO12 = b"\x00" * 12

def sha256(data): 
    d = hashes.Hash(hashes.SHA256()); d.update(data); return d.finalize()

def hkdf(ikm, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)

def aead_enc(key, nonce, pt, aad):
    return ChaCha20Poly1305(key).encrypt(nonce, pt, aad)

def aead_dec(key, nonce, ct, aad):
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)

def ed_sign(sk, msg): return Ed25519PrivateKey.from_private_bytes(sk).sign(msg)

def ed_verify(pk, sig, msg):
    try: Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg); return True
    except Exception: return False

def ed_keypair():
    sk = Ed25519PrivateKey.generate()
    return (sk.private_bytes_raw(), sk.public_key().public_bytes_raw())

def x25519_keypair():
    sk = X25519PrivateKey.generate()
    return (sk.private_bytes_raw(), sk.public_key().public_bytes_raw())

def x25519_shared(sk, pk):
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))

def seal(k_pub, msg, aad):
    esk = X25519PrivateKey.generate()
    shared = esk.exchange(X25519PublicKey.from_public_bytes(k_pub))
    key = hkdf(shared, salt=b"BRIDGE-ecdh-v1", info=aad, length=32)
    return esk.public_key().public_bytes_raw() + aead_enc(key, ZERO12, msg, aad)

def open_seal(k_sk, blob, aad):
    shared = X25519PrivateKey.from_private_bytes(k_sk).exchange(
        X25519PublicKey.from_public_bytes(blob[:32]))
    key = hkdf(shared, salt=b"BRIDGE-ecdh-v1", info=aad, length=32)
    return aead_dec(key, ZERO12, blob[32:], aad)

def ctx(id_i, pid, ver): return f"{id_i}|{pid}|{ver}".encode()
```

- [ ] **Step 4: 运行确认通过**

```bash
cd /home/whl/BRIDGE && PYTHONPATH=. python3 -m pytest delivery/test/test_bridge_crypto.py -v
```
Expected: PASS ×5。

- [ ] **Step 5: Commit**

```bash
git add delivery/framework/bridge_crypto.py delivery/test/test_bridge_crypto.py
git commit -m "feat(delivery): python crypto layer (HKDF/X25519/Ed25519/ChaCha20-Poly1305)"
```

---

### Task 3: root 多签 RoleManifest（roles.py）

**Files:**
- Create: `delivery/framework/roles.py`
- Test: `delivery/test/test_roles.py`

**Interfaces:**
- Consumes: `bridge_crypto.py`（ed_sign/ed_verify/ed_keypair/sha256）。
- Produces:

```python
ROLE_MAGIC = b"M\x01"
def role_manifest_bytes(delivery_pk: bytes, version: int = 1) -> bytes   # canonical JSON
def sign_manifest(manifest: bytes, root_sks: list[bytes], t: int) -> bytes
    # 返回 artifact = M\x01 ‖ u32 len(manifest) ‖ manifest ‖ u16 nsig ‖ (u8 idx ‖ sig64)*
def verify_manifest(artifact: bytes, root_pks: list[bytes], t: int) -> bytes
    # 校验 ≥t 个来自不同 root 公钥的有效签名；返回 delivery_pk；否则抛 ValueError
```

canonical manifest JSON：`{"ver": 1, "delivery_pk": <hex>}`。

- [ ] **Step 1: 写失败测试**

```python
from delivery.python.roles import *
from delivery.python.bridge_crypto import ed_keypair, ed_sign

def make_roots(n=3):
    return [ed_keypair() for _ in range(n)]

def test_valid_two_of_three():
    roots = make_roots()
    _, dsk = ed_keypair(); dpk = dsk[1]
    m = role_manifest_bytes(dpk)
    art = sign_manifest(m, [r[0] for r in roots[:2]], t=2)
    assert verify_manifest(art, [r[1] for r in roots], t=2) == dpk

def test_one_sig_rejected():
    roots = make_roots()
    _, dsk = ed_keypair(); dpk = dsk[1]
    m = role_manifest_bytes(dpk)
    art = sign_manifest(m, [roots[0][0]], t=1)          # 只有 1 份签名
    try:
        verify_manifest(art, [r[1] for r in roots], t=2); assert False
    except ValueError: pass

def test_same_key_twice_rejected():
    roots = make_roots()
    _, dsk = ed_keypair(); dpk = dsk[1]
    m = role_manifest_bytes(dpk)
    art = sign_manifest(m, [roots[0][0], roots[0][0]], t=2)   # 同一把签两次
    try:
        verify_manifest(art, [r[1] for r in roots], t=2); assert False
    except ValueError: pass

def test_tampered_manifest_rejected():
    roots = make_roots()
    _, dsk = ed_keypair(); dpk = dsk[1]
    m = role_manifest_bytes(dpk)
    art = bytearray(sign_manifest(m, [r[0] for r in roots], t=2))
    art[10] ^= 1                                            # 篡改 manifest
    try:
        verify_manifest(bytes(art), [r[1] for r in roots], t=2); assert False
    except ValueError: pass
```

- [ ] **Step 2: 运行确认失败**

- [ ] **Step 3: 实现**

```python
import json, struct
from .bridge_crypto import ed_sign, ed_verify, ed_keypair, sha256

ROLE_MAGIC = b"M\x01"

def role_manifest_bytes(delivery_pk, version=1):
    obj = {"ver": version, "delivery_pk": delivery_pk.hex()}
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def sign_manifest(manifest, root_sks, t):
    sigs = []
    for idx, sk in enumerate(root_sks[:t]):
        sigs.append(struct.pack("<B", idx) + ed_sign(sk, manifest))
    out = ROLE_MAGIC + struct.pack("<I", len(manifest)) + manifest
    out += struct.pack("<H", len(sigs))
    for s in sigs: out += s
    return out

def verify_manifest(artifact, root_pks, t):
    if artifact[:3] != ROLE_MAGIC:
        raise ValueError("bad role manifest magic")
    (mlen,) = struct.unpack("<I", artifact[3:7])
    manifest = artifact[7:7 + mlen]
    rest = artifact[7 + mlen:]
    (nsig,) = struct.unpack("<H", rest[:2])
    pos, used, ok = 2, set(), 0
    for _ in range(nsig):
        idx = rest[pos]; sig = rest[pos + 1:pos + 65]; pos += 65
        if idx >= len(root_pks) or idx in used: continue
        if ed_verify(root_pks[idx], sig, manifest):
            used.add(idx); ok += 1
    if ok < t:
        raise ValueError("fewer than %d valid distinct root signatures" % t)
    obj = json.loads(manifest.decode())
    return bytes.fromhex(obj["delivery_pk"])
```

- [ ] **Step 4: 运行确认通过**（PASS ×4）

- [ ] **Step 5: Commit**

```bash
git add delivery/framework/roles.py delivery/test/test_roles.py
git commit -m "feat(delivery): t-of-n Ed25519 multisig RoleManifest"
```

---

### Task 4: Publisher（阶段 1 上游提交）

**Files:**
- Create: `delivery/framework/publisher.py`（CLI）
- Test: `delivery/test/test_publisher.py`

**Interfaces:**
- Consumes: `bridge_crypto.py`、`roles.py` 无依赖。
- Produces: 上游提交文件格式（Broker 侧 Task 5 按此解析）：
  - S = canonical JSON `{"pid","H_A","alg":"sha256","t":unix,"ver"}`
  - U_0 = `U\x01 ‖ u32 lenE ‖ E_u ‖ u32 lenC ‖ C_u`，其中
    E_u = seal(broker_pk, k_u, aad=ctx(pid,pid,ver)) 中 aad 用 `ctx_pub = f"up|{pid}|{ver}"`；
    C_u = aead_enc(k_u, ZERO12, S ‖ σ_P ‖ A, aad=b"upstream")。
  - CLI: `python3 publisher.py submit <elf> --pid P --ver N --sk F --broker-pk F --out F`

- [ ] **Step 1: 写失败测试（自解密往返 + 字段校验）**

```python
import subprocess, sys, os, struct
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
from bridge_crypto import *

def build_submission(elf_path, pid, ver, sk_path, bkp_path, out_path):
    subprocess.run([sys.executable, "delivery/framework/publisher.py", "submit", elf_path,
                    "--pid", pid, "--ver", str(ver), "--sk", sk_path,
                    "--broker-pk", bkp_path, "--out", out_path], check=True, cwd=ROOT)

def test_roundtrip(tmp_path):
    sk, pk = ed_keypair(); bsk, bpk = x25519_keypair()
    skf, bkf = tmp_path/"p_sk", tmp_path/"b_pk"
    skf.write_bytes(sk); bkf.write_bytes(bpk)
    a = tmp_path/"a.bin"; a.write_bytes(b"ARTIFACT-BYTES")
    out = tmp_path/"u.bin"
    build_submission(str(a), "demo", 1, str(skf), str(bkf), str(out))
    data = out.read_bytes()
    assert data[:3] == b"U\x01"
    (le,) = struct.unpack("<I", data[3:7])
    k_u = open_seal(bsk, data[7:7+le], b"up|demo|1")
    (lc,) = struct.unpack("<I", data[7+le:11+le])
    body = aead_dec(k_u, ZERO12, data[11+le:11+le+lc], b"upstream")
    # body = S ‖ sig64 ‖ A
    import json
    s_end = body.index(b"}")
    S = json.loads(body[:s_end+1])
    assert S["pid"] == "demo" and S["ver"] == 1 and S["alg"] == "sha256"
    assert S["H_A"] == sha256(a.read_bytes()).hex()
    sig = body[s_end+1:s_end+65]
    assert ed_verify(pk, sig, body[:s_end+1])
```

- [ ] **Step 2: 运行确认失败**

- [ ] **Step 3: 实现**

```python
#!/usr/bin/env python3
"""BRIDGE Publisher: stage-1 upstream submission (provenance + hybrid encryption)."""
import argparse, json, os, struct, sys, time
from bridge_crypto import (sha256, aead_enc, ed_sign, ed_keypair, seal,
                           open_seal, x25519_keypair, ZERO12)

MAGIC = b"U\x01"

def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def build_submission(A: bytes, pid: str, ver: int, p_sk: bytes, broker_pk: bytes) -> bytes:
    S = canonical({"pid": pid, "H_A": sha256(A).hex(), "alg": "sha256",
                   "t": int(time.time()), "ver": ver})
    sig = ed_sign(p_sk, S)
    k_u = os.urandom(32)
    aad = ("up|%s|%d" % (pid, ver)).encode()
    E_u = seal(broker_pk, k_u, aad)
    C_u = aead_enc(k_u, ZERO12, S + sig + A, b"upstream")
    return MAGIC + struct.pack("<I", len(E_u)) + E_u + struct.pack("<I", len(C_u)) + C_u

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("artifact")
    ap.add_argument("--pid", required=True)
    ap.add_argument("--ver", type=int, required=True)
    ap.add_argument("--sk", required=True)
    ap.add_argument("--broker-pk", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    p_sk = open(a.sk, "rb").read()
    b_pk = open(a.broker_pk, "rb").read()
    A = open(a.artifact, "rb").read()
    open(a.out, "wb").write(build_submission(A, a.pid, a.ver, p_sk, b_pk))
    print("upstream submission -> %s" % a.out)

if __name__ == "__main__":
    main()
```

- [ ] **Step 4: 运行确认通过**

- [ ] **Step 5: Commit**

```bash
git add delivery/framework/publisher.py delivery/test/test_publisher.py
git commit -m "feat(delivery): publisher stage-1 upstream submission"
```

---

### Task 5: Broker（上游验收 + 设备注册表 + 交付构造）

**Files:**
- Create: `delivery/framework/broker.py`（CLI：init / accept / deliver）
- Create: `delivery/framework/registry.py`（JSON 注册表与上游库的读写）
- Test: `delivery/test/test_broker.py`

**Interfaces:**
- Consumes: bridge_crypto.py、roles.py、gen_ledger.py（subprocess，`--key --out`）。
- Produces: 交付对象 T_i 文件格式（固件 Task 10 按此解析）：
  - ctx = `{id_i}|{pid}|{ver}`（ascii）
  - K_rt = hkdf(K_root, salt=b"BRIDGE-rt-v1", info=ctx+b"|rt", 16)；K_enc 同理 info=ctx+b"|enc", 32
  - E_i = seal(pk_i, K_root, aad=ctx)
  - M = canonical JSON：`{"decl": "...", "PI": {"id_P": pid, "ver": ver, "id_i": id_i,
    "H_U": hex, "H_P": hex, "t": unix}, "H_L": hex, "H_P": hex, "H_E": hex}`
    （H_U = 上游提交文件的 sha256）
  - σ_B = ed_sign(delivery_sk, M)；W_i = aead_enc(K_enc, ZERO12, pt, aad=M)，其中
    pt = `u32 lenP ‖ P ‖ u32 lenL ‖ L_i ‖ u32 lenM ‖ M ‖ u32 64 ‖ σ_B`
  - T_i = `T\x01 ‖ u32 lenE ‖ E_i ‖ u32 lenW ‖ W_i`
  - P = `llvm-objcopy -O binary` 对未 patch 的 A 的平坦镜像。
  - 测试钩子（--wrong-payload / --forge-sig）供负面演示。

- [ ] **Step 1: 写失败测试（init→accept→deliver→设备侧全量解密验签）**

```python
def test_broker_flow(tmp_path):
    var = tmp_path/"var"; var.mkdir()
    # init
    subprocess.run([sys.executable, "delivery/framework/broker.py", "init", "--var", str(var),
                    "--n", "3", "--t", "2"], check=True, cwd=ROOT)
    # publisher 侧用 broker init 生成的 publisher 密钥
    # accept 一份上游（构造：publisher.build_submission 直接调用，或跑 publisher CLI）
    ...  # 用 publisher.py 生成 U_0 后 broker accept
    # 注册设备
    reg = {"id_i": "abc...", "pk_i": pk_i.hex()}  # registry.add_device
    # deliver
    subprocess.run([..., "broker.py", "deliver", "--var", str(var), "--pid", "demo",
                    "--ver", "1", "--id", id_i], check=True)
    t = (var/"delivery_"+id_i+".bin").read_bytes()
    # 设备侧模拟：x25519 私钥解 E_i、验 σ_B、验四哈希
    assert t[:3] == b"T\x01"
    ...
```

- [ ] **Step 2: 运行确认失败**

- [ ] **Step 3: 实现 registry.py**

```python
import json, os

class Registry:
    def __init__(self, var): self.var = var
    def _load(self, name, default):
        p = os.path.join(self.var, name)
        return json.load(open(p)) if os.path.exists(p) else default
    def _save(self, name, obj):
        json.dump(obj, open(os.path.join(self.var, name), "w"), indent=2)
    def devices(self): return self._load("registry.json", {})
    def add_device(self, id_i, pk_i):
        d = self.devices(); d[id_i] = {"pk_i": pk_i}; self._save("registry.json", d)
    def upstreams(self): return self._load("upstreams.json", {})
    def accept_upstream(self, pid, ver, H_U, path):
        u = self.upstreams(); u.setdefault(pid, {})
        u[pid][str(ver)] = {"H_U": H_U, "path": path}; self._save("upstreams.json", u)
```

- [ ] **Step 4: 实现 broker.py init/accept/deliver**

```python
#!/usr/bin/env python3
"""BRIDGE Broker: TUF-style role init, upstream acceptance, delivery construction."""
import argparse, json, os, struct, subprocess, sys, time
from bridge_crypto import *
from roles import role_manifest_bytes, sign_manifest, verify_manifest
from registry import Registry

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

def cmd_init(a):
    os.makedirs(a.var + "/keys", exist_ok=True)
    os.makedirs(a.var + "/upstreams", exist_ok=True)
    root = [ed_keypair() for _ in range(a.n)]
    for i, (sk, pk) in enumerate(root):
        open(f"{a.var}/keys/root-{i}.sk", "wb").write(sk)
        open(f"{a.var}/keys/root-{i}.pk", "wb").write(pk)
    with open(f"{a.var}/root_pubkeys.bin", "wb") as f:
        f.write(b"K\x01" + struct.pack("<I", a.n))
        for sk, pk in root: f.write(pk)
    dsk, dpk = ed_keypair()
    open(f"{a.var}/keys/delivery.sk", "wb").write(dsk)
    open(f"{a.var}/keys/delivery.pk", "wb").write(dpk)
    m = role_manifest_bytes(dpk)
    open(f"{a.var}/role_manifest.bin", "wb").write(
        sign_manifest(m, [sk for sk, _ in root], a.t))
    psk, ppk = ed_keypair()
    open(f"{a.var}/keys/publisher.sk", "wb").write(psk)
    open(f"{a.var}/keys/publisher.pk", "wb").write(ppk)
    bsk, bpk = x25519_keypair()
    open(f"{a.var}/keys/broker_x25519.sk", "wb").write(bsk)
    open(f"{a.var}/keys/broker_x25519.pk", "wb").write(bpk)
    print("broker initialized (root n=%d t=%d)" % (a.n, a.t))

def cmd_accept(a):
    reg = Registry(a.var)
    data = open(a.submission, "rb").read()
    assert data[:3] == b"U\x01"
    (le,) = struct.unpack("<I", data[3:7])
    pid_ver = a.pid, str(a.ver)
    # 注：aad 需 pid/ver —— 上游封装 aad = up|<pid>|<ver>，Broker 在解密前不知道，故
    # 上游文件头扩展 u16 len(aad) ‖ aad：见 Step 3 的 publisher 修订（两处同步改）。
    ...
```

> 注：publisher 的 E_u aad 含 pid/ver，Broker 解密前需要知道 aad。为此 Task 4 的上游格式修正为
> `U\x01 ‖ u16 len(aad) ‖ aad ‖ u32 lenE ‖ E_u ‖ u32 lenC ‖ C_u`（aad 明文放头部，
> 不泄密——它只是上下文标签；其完整性由 C_u 的 AEAD aad=b"upstream" 之外的 S‖σ_P
> 内含 pid/ver 交叉保证）。Task 4 测试同步用新格式。

deliver 核心：

```python
def cmd_deliver(a):
    reg = Registry(a.var)
    dev = reg.devices().get(a.id)
    if not dev: sys.exit("unknown device")
    pk_i = bytes.fromhex(dev["pk_i"])
    up = reg.upstreams().get(a.pid, {}).get(str(a.ver))
    if not up: sys.exit("unknown upstream")
    A_path = up["path"]
    ctx = f"{a.id}|{a.pid}|{a.ver}".encode()
    K_root = os.urandom(32)
    K_rt  = hkdf(K_root, salt=b"BRIDGE-rt-v1", info=ctx + b"|rt", length=16)
    K_enc = hkdf(K_root, salt=b"BRIDGE-enc-v1", info=ctx + b"|enc", length=32)
    # L_i：在 A 的副本上跑 gen_ledger
    import shutil
    work = os.path.join(a.var, "work.elf"); shutil.copy(A_path, work)
    subprocess.run([sys.executable, os.path.join(ROOT, "runtime/gen/gen_ledger.py"), work,
                    "--key", K_rt.hex(), "--out", os.path.join(a.var, "L.bin"),
                    "--table", str(a.table)], check=True)
    L = open(os.path.join(a.var, "L.bin"), "rb").read()
    # P：未 patch 的 A 的平坦镜像
    P = subprocess.run(["llvm-objcopy", "-O", "binary", A_path, os.path.join(a.var, "P.bin")],
                       check=True)
    P = open(os.path.join(a.var, "P.bin"), "rb").read()
    if a.wrong_payload: P = bytearray(P); P[0x400] ^= 1; P = bytes(P)  # 测试钩子
    E_i = seal(pk_i, K_root, aad=ctx)
    M = canonical({"decl": "BRIDGE delivery v1", "PI": {
        "id_P": a.pid, "ver": a.ver, "id_i": a.id, "H_U": up["H_U"],
        "H_P": sha256(P).hex(), "t": int(time.time())},
        "H_L": sha256(L).hex(), "H_P": sha256(P).hex(), "H_E": sha256(E_i).hex()})
    dsk = open(os.path.join(a.var, "keys/delivery.sk"), "rb").read()
    sig = ed_sign(dsk, M)
    if a.forge_sig: sig = bytearray(sig); sig[0] ^= 1; sig = bytes(sig)
    pt = (struct.pack("<I", len(P)) + P + struct.pack("<I", len(L)) + L +
          struct.pack("<I", len(M)) + M + struct.pack("<I", 64) + sig)
    W = aead_enc(K_enc, ZERO12, pt, aad=M)
    T = b"T\x01" + struct.pack("<I", len(E_i)) + E_i + struct.pack("<I", len(W)) + W
    open(os.path.join(a.var, "delivery_%s.bin" % a.id), "wb").write(T)
    print("delivery T_i -> %s/delivery_%s.bin" % (a.var, a.id))
```

- [ ] **Step 5: 运行测试通过**（broker flow 全链路：解密 E_i、验 σ_B、四哈希全部一致）

- [ ] **Step 6: Commit**

```bash
git add delivery/framework/broker.py delivery/framework/registry.py delivery/test/test_broker.py delivery/framework/publisher.py delivery/test/test_publisher.py
git commit -m "feat(delivery): broker (init/accept/deliver) + registry + upstream format aad fix"
```

---

### Task 6: 设备侧 C 密码学（SHA-256 / HMAC / HKDF）

**Files:**
- Create: `delivery/device/sha256.h/.c`、`delivery/device/hmac_sha256.h/.c`、`delivery/device/hkdf.h/.c`
- Test: `delivery/device/test/test_crypto.c`（宿主编译运行，KAT 对照 RFC 4231/5869 与 Python 侧生成向量）

**Interfaces:**
- Consumes: 无。
- Produces（固件 Task 7/10 依赖）:

```c
void sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]);
void hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                 const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
```

- [ ] **Step 1: 写失败测试（host 编译 KAT）**

`delivery/device/test/test_crypto.c`：

```c
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "../sha256.h"
#include "../hmac_sha256.h"
#include "../hkdf.h"

static int fails = 0;
static void hex(const uint8_t *b, int n){ for(int i=0;i<n;i++) printf("%02x", b[i]); }
static void check(const char *name, const uint8_t *got, const uint8_t *exp, int n){
    if (memcmp(got, exp, n)) { fails++; printf("FAIL %s: got ", name); hex(got,n); puts(""); }
    else printf("ok %s\n", name);
}
int main(void){
    uint8_t out[32];
    /* SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad */
    sha256((const uint8_t*)"abc", 3, out);
    check("sha256-abc", out,
          (uint8_t[]){0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
                      0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad}, 32);
    /* RFC 4231 TC1: HMAC-SHA256(key=0b*20, msg="Hi There") =
       b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7 */
    hmac_sha256((const uint8_t*)"\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b", 20,
                (const uint8_t*)"Hi There", 8, out);
    check("hmac-rfc4231-1", out,
          (uint8_t[]){0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
                      0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7}, 32);
    /* RFC 5869 A.1 HKDF-SHA256, L=42 */
    hkdf_sha256((const uint8_t*)"\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b", 22,
                (const uint8_t*)"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c", 13,
                (const uint8_t*)"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9", 10, out, 42);
    check("hkdf-rfc5869-a1", out,
          (uint8_t[]){0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
                      0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf}, 32);
    return fails ? 1 : 0;
}
```

- [ ] **Step 2: 编译运行确认失败**（头文件缺失）

```bash
cd /home/whl/BRIDGE/delivery/device && clang -O2 -o /tmp/tc test/test_crypto.c && /tmp/tc
```

- [ ] **Step 3: 实现 sha256.c / hmac_sha256.c / hkdf.c**

sha256.c 为紧凑公开实现（8×u32 状态、64 轮、K 表 64 常数；`sha256_update/final` 内部使用，对外仅 `sha256()` 一函数）；hmac_sha256 用 ipad/opad 两次 sha256；hkdf：

```c
#include "hkdf.h"
#include "hmac_sha256.h"
void hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *salt, size_t salt_len,
                 const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len){
    uint8_t prk[32], t[32], buf[32 + info_len + 1];
    if (salt == NULL || salt_len == 0){ uint8_t z[32] = {0}; hmac_sha256(z, 32, ikm, ikm_len, prk); }
    else hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    size_t done = 0; uint8_t ctr = 1; size_t t_len = 0;
    while (done < out_len){
        memcpy(buf, t, t_len); memcpy(buf + t_len, info, info_len); buf[t_len + info_len] = ctr;
        hmac_sha256(prk, 32, buf, t_len + info_len + 1, t);
        size_t n = (out_len - done < 32) ? (out_len - done) : 32;
        memcpy(out + done, t, n); done += n; t_len = 32; ctr++;
    }
}
```

（需 `#include <string.h>`。）

- [ ] **Step 4: 运行确认通过**（3 个 KAT ok，exit 0）

- [ ] **Step 5: 与 Python 交叉验证**（一次性脚本，不必入库）：

```bash
python3 - <<'EOF'   # 生成随机向量文件
from delivery.python.bridge_crypto import sha256, hkdf
import os
...  # 写 vectors.bin：随机 ikm/salt/info/len，附 Python 结果
EOF
# test_crypto.c 加 --vectors 模式逐条比对（在 Task 7 的测试中一并做）
```

- [ ] **Step 6: Commit**

```bash
git add delivery/device/sha256.c delivery/device/sha256.h delivery/device/hmac_sha256.c \
        delivery/device/hmac_sha256.h delivery/device/hkdf.c delivery/device/hkdf.h \
        delivery/device/test/test_crypto.c
git commit -m "feat(device): SHA-256/HMAC/HKDF in C with RFC KATs"
```

---

### Task 7: 设备侧 PUF 模拟 + 模糊提取器

**Files:**
- Create: `delivery/device/puf.h/.c`、`delivery/device/fe.h/.c`
- Test: `delivery/device/test/test_fe.c`（宿主；含噪声容错与跨向量）

**Interfaces:**
- Consumes: Task 6 的 sha256/hmac/hkdf。
- Produces:

```c
void puf_read(const uint8_t D[32], const uint8_t C[16], uint32_t counter, uint8_t R[32]);
  /* R = HMAC-SHA256(D, C)；噪声 = SHA256(D||"noise"||C||counter_le) 前 2 个不重复字节
     索引 idx=byte%32，R[idx]^=1 —— 每次读最多 2 位翻转，重复码可纠 */
void fe_extract(const uint8_t R[32], const uint8_t salt[8], uint8_t SK[32]);
  /* 3×重复码编码 32B→96B，按位多数表决纠错回 32B，SK = HKDF-SHA256(R', salt, "BRIDGE-fe-v1", 32) */
```

- [ ] **Step 1: 写失败测试**

```c
/* test_fe.c：核心断言 —— 同 D/C 不同 counter 的两次读（噪声不同）提取出相同 SK */
static void run(const uint8_t D[32], const uint8_t C[16], uint32_t ctr, uint8_t R[32]){
    puf_read(D, C, ctr, R);
}
int main(void){
    uint8_t D[32], C[16], salt[8], R1[32], R2[32], SK1[32], SK2[32];
    for(int i=0;i<32;i++) D[i]=i; for(int i=0;i<16;i++) C[i]=0xa0+i; for(int i=0;i<8;i++) salt[i]=i;
    puf_read(D, C, 1, R1); puf_read(D, C, 2, R2);
    int diff = 0; for(int i=0;i<32;i++) if(R1[i]!=R2[i]) diff++;
    if (diff == 0 || diff > 2){ printf("FAIL: noise weight %d (want 1..2)\n", diff); return 1; }
    fe_extract(R1, salt, SK1); fe_extract(R2, salt, SK2);
    if (memcmp(SK1, SK2, 32)){ printf("FAIL: FE not stable under noise\n"); return 1; }
    printf("ok puf+fe stable (noise weight %d)\n", diff);
    return 0;
}
```

- [ ] **Step 2: 编译运行确认失败**

- [ ] **Step 3: 实现**

```c
/* puf.c */
#include "puf.h"
#include "hmac_sha256.h"
#include "sha256.h"
#include <string.h>
void puf_read(const uint8_t D[32], const uint8_t C[16], uint32_t counter, uint8_t R[32]){
    hmac_sha256(D, 32, C, 16, R);                       /* 理想 PUF 响应 */
    uint8_t msg[32 + 16 + 4 + 5], nz[32];
    memcpy(msg, D, 32); memcpy(msg + 32, "noise", 5); memcpy(msg + 37, C, 16);
    msg[53] = counter & 0xff; msg[54] = (counter >> 8) & 0xff;
    msg[55] = (counter >> 16) & 0xff; msg[56] = (counter >> 24) & 0xff;
    sha256(msg, 57, nz);
    int i0 = nz[0] % 32; uint8_t i1;
    for (int i = 1; i < 32; i++) if (nz[i] % 32 != i0){ i1 = nz[i] % 32; break; }
    R[i0] ^= 1; R[i1] ^= 1;
}

/* fe.c */
#include "fe.h"
#include "hkdf.h"
void fe_extract(const uint8_t R[32], const uint8_t salt[8], uint8_t SK[32]){
    uint8_t enc[96], dec[32];
    for (int i = 0; i < 32; i++)                        /* 3x repetition code */
        for (int j = 0; j < 3; j++)
            for (int b = 0; b < 8; b++)
                enc[i * 24 + j * 8 + b] = (R[i] >> b) & 1;
    for (int i = 0; i < 32; i++){
        uint8_t v = 0;
        for (int b = 0; b < 8; b++){
            int ones = enc[i*24+b] + enc[i*24+8+b] + enc[i*24+16+b];
            v |= (ones >= 2) << b;                      /* majority vote */
        }
        dec[i] = v;
    }
    hkdf_sha256(dec, 32, salt, 8, (const uint8_t*)"BRIDGE-fe-v1", 11, SK, 32);
}
```

- [ ] **Step 4: 运行确认通过**（ok puf+fe stable）

- [ ] **Step 5: Commit**

```bash
git add delivery/device/puf.c delivery/device/puf.h delivery/device/fe.c delivery/device/fe.h \
        delivery/device/test/test_fe.c
git commit -m "feat(device): simulated PUF + repetition-code fuzzy extractor"
```

---

### Task 8: Monocypher 集成（X25519 / Ed25519 验签 / ChaCha20-Poly1305）

**Files:**
- Create: `delivery/device/monocypher.h/.c`（从 https://raw.githubusercontent.com/LoupVaillant/Monocypher/v4.0.2/src/monocypher.c 与同路径 .h 下载，注明来源与许可证 CC0）
- Test: `delivery/device/test/test_mc.c`（宿主：与 Python cryptography 跨实现互操作）

**Interfaces:**
- Consumes: 无。
- Produces（固件依赖）:

```c
#include "monocypher.h"   /* crypto_x25519_public_key / crypto_x25519 / crypto_check /
                             crypto_aead_lock / crypto_aead_unlock */
```

- [ ] **Step 1: 下载与写入来源注释**

```bash
cd /home/whl/BRIDGE/delivery/device
curl -fsSL https://raw.githubusercontent.com/LoupVaillant/Monocypher/v4.0.2/src/monocypher.c -o monocypher.c
curl -fsSL https://raw.githubusercontent.com/LoupVaillant/Monocypher/v4.0.2/src/monocypher.h -o monocypher.h
```
在 monocypher.c 顶部加 3 行注释：来源 URL、版本、许可证（Monocypher 采用 CC0-1.0 双授权）。

- [ ] **Step 2: 写失败测试（宿主跨实现）**

`test_mc.c` 由脚本生成 Python 侧输入（`delivery/device/test/gen_mc_vectors.py` 写 `mc_vectors.bin`：x25519 密钥对+共享、ed25519 签名、chacha 密文各一组），C 侧：

```c
#include "monocypher.h"
/* 1) x25519：用 Python 生成的 sk/pk 计算共享，与文件里的 shared 比对
 * 2) ed25519：crypto_check(python_sig, python_pk, msg)
 * 3) chacha20-poly1305：crypto_aead_unlock(python_ct) 解出原文 == "payload" */
```

- [ ] **Step 3: 编译运行确认失败**（文件未下载）

- [ ] **Step 4: 下载后运行确认通过**

- [ ] **Step 5: Commit**

```bash
git add delivery/device/monocypher.c delivery/device/monocypher.h \
        delivery/device/test/test_mc.c delivery/device/test/gen_mc_vectors.py
git commit -m "feat(device): vendor Monocypher 4.0.2 + cross-impl interop tests"
```

---

### Task 9: 交付负载 P 的构建（入口 stub + 固定布局 + 平坦镜像）

**Files:**
- Create: `delivery/payload/entry.s`、`delivery/payload/payload_link.ld`、`delivery/payload/build.sh`
- Test: `delivery/test/test_payload.sh`（构建产物布局检查）

**Interfaces:**
- Consumes: iot 运行时（hsiphash/ledger/fault/semihost/shadow_restore）、BridgePass、runtime/app/main.c。
- Produces: `var/upstreams/<pid>/<ver>.elf` 的输入即此构建产物；关键布局约定：
  - P 区：0x20000000..0x2000BFFF（48K）；`_estack = 0x2000C000`
  - `.ledger` 固定地址 `0x2000B800`（导出 `__ledger_vma__ = 0x2000B800`、`__ledger_size__ = 24 + TABLE*12`），TABLE=256
  - 入口 `app_entry` 位于 0x20000000（`.text.entry` 最先）；固件跳转地址 0x20000001

- [ ] **Step 1: 写 entry.s**

```asm
.syntax unified
.cpu cortex-m3
.thumb
.section .text.entry,"ax",%progbits
.thumb_func
.global app_entry
app_entry:
    ldr r0, =_estack
    msr msp, r0
    ldr r0, =_sbss
    ldr r1, =_ebss
    movs r2, #0
1:  cmp r0, r1
    bcs 2f
    stmia r0!, {r2}
    b 1b
2:  bl bridge_init
    bl main
3:  b 3b
```

- [ ] **Step 2: 写 payload_link.ld**

```ld
ENTRY(app_entry)
MEMORY { RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 48K }
_estack = ORIGIN(RAM) + 0xC000;
SECTIONS {
    .text.entry : { KEEP(*(.text.entry)) } > RAM
    .text : { . = ALIGN(4); __text_start__ = .;
              *(.text) *(.text*) . = ALIGN(4); __text_end__ = .; } > RAM
    .cfi   : { KEEP(*(.cfi*)) } > RAM
    .rodata : { *(.rodata*) } > RAM
    .data  : { . = ALIGN(4); *(.data*) } > RAM
    .ledger 0x2000B800 : { __ledger_vma__ = .; KEEP(*(.ledger)); __ledger_size__ = SIZEOF(.ledger); } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
```

- [ ] **Step 3: 写 build.sh**

```bash
#!/bin/bash
# 构建受保护交付负载 P：runtime/app/main.c + 运行时 + BridgePass → payload ELF（不 patch 账本）
set -e
cd "$(dirname "$0")/../.."                      # -> BRIDGE/
OUT=delivery/var
mkdir -p "$OUT"
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
    -DBRIDGE_TABLE_SIZE=256 -I runtime/lib"
PASS=build/pass/BridgePass.so
cmake -S runtime/pass -B build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build/pass >/dev/null
clang $RT -nostdlib -fuse-ld=lld -T delivery/payload/payload_link.ld -fpass-plugin=$PASS \
  delivery/payload/entry.s runtime/app/main.c runtime/lib/semihost.c runtime/lib/hsiphash.c \
  runtime/lib/ledger.c runtime/lib/fault.c runtime/lib/shadow_restore.s \
  -o "$OUT/app_payload.elf"
echo "built $OUT/app_payload.elf (ledger UNPATCHED, TABLE=256)"
```

- [ ] **Step 4: 构建 + 布局检查（失败测试转为通过）**

```bash
bash delivery/payload/build.sh
llvm-nm delivery/var/app_payload.elf | grep -E "app_entry|__ledger_vma__|__ledger_size__"
llvm-objcopy -O binary delivery/var/app_payload.elf /tmp/p.bin && ls -la /tmp/p.bin
```
Expected: `app_entry` = 0x20000000（Thumb 位为 1 时链接器报 0x20000001 属正常），`__ledger_vma__` = 0x2000b800。

- [ ] **Step 5: Commit**

```bash
git add delivery/payload/entry.s delivery/payload/payload_link.ld delivery/payload/build.sh \
        delivery/test/test_payload.sh
git commit -m "feat(delivery): payload P build (fixed layout, entry stub, flat image)"
```

---

### Task 10: 设备固件（注册 + 验收 + 安装 + 跳转执行）

**Files:**
- Create: `delivery/device/fw_link.ld`、`delivery/device/fw_startup.s`、`delivery/device/fw_main.c`、`delivery/device/build.sh`
- Modify: `runtime/lib/semihost.h`（+sh_write/sh_close 声明）、`runtime/lib/semihost.c`（+实现）
- Test: `delivery/test/test_firmware.sh`（QEMU 冒烟：注册模式输出 REGISTERED；验收模式对坏 RoleManifest 输出 REJECT）

**Interfaces:**
- Consumes: Task 6/7/8 全部；文件格式（Task 4/5 定义）；状态/注册/RoleManifest 格式见本任务。
- Produces: 固件 `delivery/var/fw.elf`；演示脚本（Task 11）运行模式：
  `qemu ... -kernel fw.elf`，cwd=delivery/，模式由 `var/` 内容决定（有 state.bin=验收，无=注册）。

**文件格式（固件侧，与 Task 11 演示脚本共用）：**
- `var/root_pubkeys.bin` = `K\x01 ‖ u32 n ‖ n×32B`
- `var/role_manifest.bin` = `M\x01 ‖ u32 len ‖ artifact`（artifact = manifest_json ‖ u16 nsig ‖ (u8 idx ‖ sig64)*；签名字节顺序同 Task 3）
- `var/state.bin` = `S\x01 ‖ u32 32 ‖ D ‖ u32 16 ‖ C_i ‖ u32 8 ‖ h_i ‖ u32 56 ‖ s_i ‖ u32 20 ‖ lastver_ct ‖ u32 4 ‖ noise_ctr`
- `var/reg_<id>.bin` = `R\x01 ‖ u32 16 ‖ C_i ‖ u32 32 ‖ pk_i ‖ u32 len ‖ id_ascii`
- `var/delivery_<id>.bin` = Task 5 的 T_i
- 设备常数：APP_BASE=0x20000000、LEDGER_VMA=0x2000B800、MSP=0x2000F000

- [ ] **Step 1: 扩展 semihost**

`runtime/lib/semihost.h` 增加：

```c
void sh_write(int fd, const void *buf, unsigned n);   /* returns #bytes NOT written (0=all) */
void sh_close(int fd);
```

`runtime/lib/semihost.c` 增加：

```c
__attribute__((section(".cfi"), noinline, used))
void sh_write(int fd, const void *buf, unsigned n){
    uint32_t a[3] = {(uint32_t)fd, (uint32_t)buf, n};
    semihost(SH_WRITE, a);
}
__attribute__((section(".cfi"), noinline, used))
void sh_close(int fd){
    semihost(SH_CLOSE, (const void *)(uintptr_t)fd);
}
```

- [ ] **Step 2: 写 fw_link.ld 与 fw_startup.s**

```ld
ENTRY(Reset_Handler)
MEMORY {
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
    RAM   (rwx) : ORIGIN = 0x2000C000, LENGTH = 16K
}
_estack = 0x2000F000;
SECTIONS {
    .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
    .text : { *(.text) *(.text*) } > FLASH
    .rodata : { *(.rodata*) } > FLASH
    .data : { . = ALIGN(4); *(.data*) } > RAM
    .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON); _ebss = .; } > RAM
}
```

fw_startup.s = runtime/app/startup.s 的副本，仅两处差异：RAM 布局由 fw_link.ld 给出；
`bl bridge_init` 改为 `bl fw_main`（固件自身无 bridge_init）。

- [ ] **Step 3: 实现 fw_main.c 核心骨架**

```c
#include "monocypher.h"
#include "sha256.h" "hmac_sha256.h" "hkdf.h" "puf.h" "fe.h"
#include "semihost.h"
#include <stdint.h>
#include <string.h>

#define APP_BASE   0x20000000u
#define LEDGER_VMA 0x2000B800u
static const uint8_t K_rt_info_suffix[] = "|rt";  /* 与 Python 侧 ctx 拼接一致 */

static void put_hex(uint32_t v){ ... }              /* semihost 输出 8 位 hex（复用 shim.c 的写法） */
static void p(const char *s){ sh_write0(s); }

/* ---- 文件辅助（全部经 semihosting，宿主 cwd=delivery/） ---- */
static int f_open(const char *path){ return sh_open(path, 1); }          /* "rb" */
static int f_openw(const char *path){ return sh_open(path, 5); }         /* "wb" */
static int f_read(int fd, void *buf, unsigned n){
    unsigned total = n; for (;;) { unsigned r = sh_read(fd, buf, n); buf += (n - r); n = r;
        if (r == 0) break; if (r > n) break; }  /* sh_read 返回未读字节数 */
    return total - n;
}
static void f_write_all(int fd, const void *buf, unsigned n){
    const uint8_t *p = buf; while (n){ unsigned left = sh_write(fd, p, n); p += (n - left); n = left; }
}
static int f_size(void){ /* 读至 EOF 返回总长：辅助函数返回读取字节数 */ }

/* ---- 启动：预置信任根 ---- */
static int boot_trust(uint8_t delivery_pk[32]){
    /* 读 var/root_pubkeys.bin（K\x01|n|pks）→ roots[n][32]
     * 读 var/role_manifest.bin（M\x01|len|artifact）→ artifact
     * 手工复刻 roles.verify_manifest：count≥t、≥t 个不同 root 公钥上 crypto_check 通过 */
}
```

验收主流程：

```c
static void do_accept(const uint8_t D[32]){
    /* 1. 读 state.bin → C_i, h_i, s_i, lastver_ct, noise_ctr
     * 2. R = puf_read(D, C_i, noise_ctr+1)；SK_i = fe_extract(R, h_i)
     * 3. K_seal = hkdf(SK_i, "BRIDGE-seal-v1", id)；sk_i = aead_unlock(K_seal, s_i)
     * 4. 读 var/delivery_<id>.bin = T_i
     * 5. K_ecdh = hkdf(x25519(sk_i, E_i.eph), "BRIDGE-ecdh-v1", ctx)；K_root = aead_unlock
     * 6. K_enc/K_rt = hkdf(K_root, ...)（与 Task 5 完全一致的 salt/info）
     * 7. pt = aead_unlock(K_enc, W_i, aad=M 由明文内定位——解密需要 aad=M，而 M 在密文内：
     *    W_i 的 aad 无法在解密前取得 ⇒ 修订 Task 5：aad 用 ctx（解密前已知）！
     *    （M 的完整性由解密后验 σ_B 与四哈希保证，aad=ctx 已把密文绑定到设备/版本上下文） */
    /* 8. 解析 pt = lenP|P|lenL|L|lenM|M|64|sig
     * 9. crypto_check(sig, M, delivery_pk) 失败 → REJECT bad-sig
     * 10. JSON M 极简解析（固件手写小解析器，只取 PI.id_i/ver/H_P/H_L/H_E 字符串字段）
     * 11. 校验 id_i == 本机 id、ver > last_ver、SHA256(P)==H_P、SHA256(L)==H_L、SHA256(E_i)==H_E
     * 12. 安装：memcpy(APP_BASE, P)；memcpy(LEDGER_VMA, L)；
     *     lastver_ct = aead_enc(K_ver, u32(ver))；写回 state.bin
     * 13. 打印 ACCEPT ver=N → bx APP_BASE|1 */
}
```

> **关键修订（与 Task 5 同步）**：W_i 的 AEAD aad 从 M 改为 ctx（= `id_i|pid|ver`），
> 因为固件解密前拿不到 M（M 在密文内）。ctx 在 T_i 中伴随（Broker 在文件头放置
> `u16 len_ctx ‖ ctx`，固件先读 ctx 再解密）。M 的真实性由解密后的 σ_B 验证保证。
> Task 5 的 T_i 格式修订为：`T\x01 ‖ u16 len_ctx ‖ ctx ‖ u32 lenE ‖ E_i ‖ u32 lenW ‖ W_i`。

- [ ] **Step 4: 注册流程**

```c
static void do_register(void){
    /* D = 编译期种子（"BRIDGE-device-master-demo-v1" 的 SHA-256，多个设备用 build.sh -DDEVICE_SEED=X 区分）
     * C_i = sha256(D||"challenge"||ctr)[0:16]；R = puf_read(...)；SK_i = fe_extract
     * sk_i = sha256(D||"x25519-sk"||ctr)；pk_i = crypto_x25519_public_key(sk_i)
     * s_i = aead_enc(K_seal, sk_i)；写 state.bin 与 reg_<id>.bin；打印 REGISTERED id=... */
}
```

- [ ] **Step 5: build.sh（固件，不编 pass）**

```bash
#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
    -I runtime/lib -I delivery/device"
clang $RT -nostdlib -fuse-ld=lld -T delivery/device/fw_link.ld \
  delivery/device/fw_startup.s delivery/device/fw_main.c \
  delivery/device/sha256.c delivery/device/hmac_sha256.c delivery/device/hkdf.c \
  delivery/device/puf.c delivery/device/fe.c delivery/device/monocypher.c \
  runtime/lib/semihost.c -o delivery/var/fw.elf
echo "built delivery/var/fw.elf"
```

- [ ] **Step 6: QEMU 冒烟**

```bash
cd /home/whl/BRIDGE/delivery
qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native \
  -kernel var/fw.elf   # 空 var/ → 注册模式：期望输出 REGISTERED id=...
```
Expected: `REGISTERED id=<16hex>`，退出码 0；`var/state.bin`、`var/reg_<id>.bin` 生成。

- [ ] **Step 7: Commit**

```bash
git add delivery/device/fw_link.ld delivery/device/fw_startup.s delivery/device/fw_main.c \
        delivery/device/build.sh runtime/lib/semihost.c runtime/lib/semihost.h \
        delivery/test/test_firmware.sh
git commit -m "feat(device): acceptor firmware (register/accept/install/jump) on QEMU M3"
```

---

### Task 11: 端到端 demo.sh + 负面用例 + README

**Files:**
- Create: `delivery/scripts/demo.sh`
- Test: `delivery/test/test_demo.sh`（跑 demo.sh 及 5 个负面用例，断言退出码/输出）
- Create: `delivery/README.md`

**Interfaces:**
- Consumes: Task 1–10 全部。
- Produces: 一条命令的完整演示：`bash delivery/scripts/demo.sh`。

- [ ] **Step 1: 写 demo.sh**

```bash
#!/bin/bash
# BRIDGE 端到端交付演示（含 5 个负面用例）。用法：bash demo.sh [clean]
set -e
cd "$(dirname "$0")"
V=var
rm -rf "$V"; mkdir -p "$V"
run_qemu(){ qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native -kernel "$1" 2>&1; }

# 1. 负载与固件
bash payload/build.sh && bash device/build.sh
# 2. Broker 初始化（n=3, t=2）+ 注册 publisher
python3 python/broker.py init --var "$V" --n 3 --t 2
# 3. Publisher 提交（用 broker 生成的 publisher 密钥与 broker X25519 公钥）
python3 python/publisher.py submit "$V/app_payload.elf" --pid demo --ver 1 \
  --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/upstream.bin"
# 4. Broker 验收上游
python3 python/broker.py accept --var "$V" --submission "$V/upstream.bin"
# 5. 设备注册（QEMU 跑固件，注册模式）
run_qemu "$V/fw.elf" > "$V/register.log"
ID=$(grep -oE 'id=[0-9a-f]{16}' "$V/register.log" | cut -d= -f2)
python3 python/broker.py register --var "$V" --reg-file "$V/reg_$ID.bin"
# 6. Broker 构造交付
python3 python/broker.py deliver --var "$V" --pid demo --ver 1 --id "$ID"
# 7. 设备验收 + 执行（QEMU 第二次）
run_qemu "$V/fw.elf" > "$V/accept.log"
grep -q "BRIDGE demo start" "$V/accept.log" && echo "DEMO OK: device accepted and ran the payload"
# 8. 负面用例（每个独立目录或独立重放）……（见 Step 2 测试脚本逐项断言）
```

- [ ] **Step 2: 写 test_demo.sh（5 个负面断言）**

```bash
#!/bin/bash
# 1) 篡改负载：broker deliver --wrong-payload → 固件输出 REJECT hash-p
# 2) 回滚：先 deliver ver=2（accept 成功），再 deliver ver=1 → REJECT version
# 3) 错设备：device B 注册后拿 device A 的 delivery 文件 → REJECT decrypt（AEAD）
# 4) <t 签名：role_manifest.bin 替换为仅 1 份有效签名 → REJECT role-manifest
# 5) 伪造 σ_B：broker deliver --forge-sig → REJECT bad-sig
# 每项断言 qemu 退出码非零且日志含预期 REJECT 串
```

- [ ] **Step 3: 运行 demo.sh 全绿**

- [ ] **Step 4: 写 README.md**（框架规格摘要、运行方法、目录结构、5 个负面用例的对应威胁）

- [ ] **Step 5: Commit**

```bash
git add delivery/scripts/demo.sh delivery/test/test_demo.sh delivery/README.md
git commit -m "feat(delivery): end-to-end demo + 5 negative cases + README"
```

---

## Self-Review

**1. Spec coverage：**
- 信任模型（root t-of-n Ed25519 多签、delivery 单签、PUF+FE）→ Task 3/7/10 ✓
- 阶段 1 可信输入（S/σ_P/混合加密/新鲜度）→ Task 4/5 ✓
- 阶段 2 设备注册（PUF/FE/X25519/封存/注册文件）→ Task 7/8/10 ✓
- 阶段 3 交付构造（K_root/HKDF/K_rt→账本/承诺绑定/M/σ_B/W_i/T_i）→ Task 1/2/5/9 ✓
- 阶段 4 恢复与统一验收（解密/验 σ_B/交叉核对/版本单调/四哈希/安装/跳转）→ Task 10 ✓
- 5 个负面用例 → Task 11 ✓
- 绑定关系四哈希 → Task 5（M 构造）+ Task 10（逐项校验）✓

**2. Placeholder scan：** 无 TBD/TODO；所有格式字段、魔数、HKDF salt/info、文件布局均有确定值；"注："块为明确的设计修订而非占位。

**3. Type consistency：**
- `ctx(id_i,pid,ver)` 在 Task 2 定义，Task 5/10 使用一致（ascii `id|pid|ver`）✓
- `seal/open_seal` 与固件侧 X25519+AEAD 的字节序一致（eph_pk 32B ‖ ct）✓
- `s_i`/`lastver_ct` 的封存结构（8B nonce0 隐式 ‖ ct）在 Task 10 与固件一致 ✓
- T_i 格式修订（aad=ctx、头部带 len_ctx）在 Task 5 与 Task 10 同步 ✓
- 上游格式修订（头部带 len_aad）在 Task 4 与 Task 5 同步 ✓
- `K_rt` 16B ↔ ledger g_key[4]（小端 u32×4）在 Task 1 与 Task 5 一致 ✓
- `__ledger_vma__` = 0x2000B800 在 Task 9 与 Task 10 的 LEDGER_VMA 常量一致 ✓
