# BRIDGE 交付框架（端到端安全软件交付）

BRIDGE 的核心增量：**运行时保护策略（账本 L_i）不是构建期静态产物，而是交付
语义的一部分**——由交付绑定密钥派生并提交进签名清单，使溯源、设备绑定、运行时
策略三者共同约束同一个最终执行对象。三实体：Publisher（发布方）、Broker
（交付代理）、Device（设备，QEMU lm3s6965evb 裸机固件）。

设计规格：`docs/superpowers/specs/2026-08-20-bridge-delivery-framework-design.md`

## 运行

```bash
bash delivery/scripts/demo.sh            # 正向链路（发布→交付→设备验收→执行）
bash delivery/scripts/demo.sh negative   # + 5 个负面用例（全部预期 REJECT）
```

设备固件经 semihosting 文件 I/O 与 Broker 交互（`delivery/var/` 即交付通道），
QEMU 在 `delivery/` 目录下运行。

## 四阶段

1. **可信输入**：Publisher 对制品 A 签溯源声明 σ_P，混合加密上传（一次性
   k_u + Broker X25519 公钥封装 + ChaCha20-Poly1305）；Broker 验身份/签名/
   摘要/新鲜度（版本严格递增）→ 唯一溯源锚点 U。
2. **设备注册**：固件内完成——软件模拟 PUF（HMAC + 有界噪声）→ 3× 重复码
   模糊提取器 → SK_i；X25519 密钥对；私钥 sk_i 用 SK_i 封存；注册
   (id_i, pk_i, C_i) 写 `var/reg_<id>.bin`，本地状态写 `var/state.bin`。
3. **交付构造**：Broker 生成 K_root → HKDF 派生 K_rt（账本 PRF 密钥，16B）与
   K_enc（负载加密，32B）；`gen_ledger.py --key K_rt --out` 生成设备专属账本
   L_i；E_i = X25519 封装 K_root；**承诺式绑定**：M 提交 H(U)/H(P)/H(L_i)/
   H(E_i) 四哈希，σ_B = delivery 角色 Ed25519 签名；(P, L_i, M, σ_B) 用 K_enc
   加密为 W_i → 交付对象 T_i = (E_i, W_i)。
4. **设备恢复与统一验收**（固件内）：PUF 恢复 SK_i → 解封 sk_i → 解 K_root →
   解密 W_i → 验 σ_B、header/Π 交叉核对、**版本单调**（last_ver 与 sk_i 同用
   SK_i 封存 → 真防回滚）、逐项验 H(P)/H(E_i)/H(L_i) 及账本元数据 → 安装
   （P→0x20000000、L_i→M.L_VMA，先搬 P 跳过账本区、后写账本）→
   `bx 0x20000001` 跳转执行 P。

## 信任模型

- root 角色：**t-of-n Ed25519 多签**（n=3, t=2）。RoleManifest 由任意 t 把
  root 私钥独立签名，设备预置 n 把 root 公钥并亲自验证 ≥t 个有效签名后信任
  delivery 公钥。术语诚实称为"多签"而非"阈值签名"。
- delivery 角色：Ed25519 单签 σ_B。
- 设备绑定：软件模拟 PUF + 模糊提取器（部署时为物理 PUF）。
- targets/snapshot/timestamp 三角色为架构占位（论文说明）。

## 密码学（Python cryptography ↔ 设备侧 C 逐字节互操作）

| 用途 | Python | 设备侧 |
|---|---|---|
| 签名/验签 | Ed25519（RFC 8032） | Monocypher `crypto_eddsa_check_equation` + 自写 SHA-512 + mod-L 挑战（`ed_rfc8032.c`） |
| 密钥封装 | X25519 + HKDF + AEAD | Monocypher `crypto_x25519` + 自写 HKDF-SHA256 |
| 对称加密 | ChaCha20-Poly1305（IETF 96-bit） | Monocypher `crypto_aead_init_ietf` 封装（`aead_ietf.c`） |
| 摘要/HKDF | hashlib / HKDF | 自写 SHA-256/HMAC-SHA256/HKDF-SHA256（RFC KAT 验证） |
| 模糊提取器 | — | 3× 位级重复码 + HKDF（`puf.c`/`fe.c`，宿主噪声容错测试） |

## 目录

```
delivery/
  framework/ bridge_crypto.py  roles.py  publisher.py  broker.py  registry.py
  device/    固件（fw_main.c 验收流 + crypto/ 通用密码学 + identity/ PUF-FE）
  payload/   交付负载 P 构建（入口 stub + 固定布局 + 平坦镜像）
  test/      Python 侧单测 + 设备侧 C 宿主 KAT/互操作测试
  scripts/   demo.sh
  var/       演示产物（key/清单/交付对象/设备状态）
```

## 测试

```bash
python3 delivery/test/test_gen_ledger_key.py    # gen_ledger --key/--out
python3 delivery/test/test_bridge_crypto.py     # HKDF/X25519/Ed25519/AEAD KAT
python3 delivery/test/test_roles.py             # 多签 RoleManifest
python3 delivery/test/test_publisher.py         # 上游提交往返
python3 delivery/test/test_broker.py            # Broker 全链路（Python 侧设备模拟）
clang -O2 -o /tmp/tc delivery/device/test/test_crypto.c delivery/device/crypto/sha256.c \
  delivery/device/crypto/hmac_sha256.c delivery/device/crypto/hkdf.c && /tmp/tc     # SHA-256/HMAC/HKDF KAT
clang -O2 -o /tmp/tf delivery/device/test/test_fe.c delivery/device/identity/puf.c \
  delivery/device/identity/fe.c delivery/device/crypto/sha256.c delivery/device/crypto/hmac_sha256.c \
  delivery/device/crypto/hkdf.c && /tmp/tf                                    # PUF+FE 噪声容错
python3 delivery/device/test/gen_mc_vectors.py && clang -O2 -o /tmp/tm \
  delivery/device/test/test_mc.c delivery/device/crypto/aead_ietf.c delivery/device/crypto/ed_rfc8032.c \
  delivery/device/crypto/sha512.c delivery/device/crypto/monocypher.c && /tmp/tm     # 跨实现互操作
```

## 负面用例（demo.sh negative）

| 用例 | 攻击 | 检测点 |
|---|---|---|
| N1 | 交付对象中 P 被篡改 | H(P) 校验 → REJECT hash-p |
| N2 | 重放旧版本交付对象 | 版本单调 → REJECT version |
| N3 | 交付对象交给错误设备 | K_root 解不开 → REJECT kroot |
| N4 | RoleManifest 仅 t-1 份有效签名 | 启动多签验证 → REJECT role-manifest-sigs |
| N5 | 伪造 σ_B | Ed25519 验签 → REJECT bad-sig |

## 原型假设与范围外

- 设备状态经 semihosting 文件持久化（QEMU RAM 不跨运行）；真实部署在 flash/OTP。
- D（器件主秘密）由编译期种子派生（无 RNG 的演示用）；部署时来自物理 PUF 注册。
- targets/snapshot/timestamp 元数据链、密钥轮换演示、网络通道、多设备并发为
  范围外（架构占位，论文说明）。
- 设备固件为可信验收器（不编译 BridgePass）；交付负载 P 编译 BridgePass。
