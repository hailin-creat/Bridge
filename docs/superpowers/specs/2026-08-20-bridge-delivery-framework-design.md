# BRIDGE 端到端安全软件交付框架 — 设计规格

日期：2026-08-20。本文档是与用户多轮确认后的最终设计；实施计划见
`docs/superpowers/plans/2026-08-20-bridge-delivery-framework.md`。

## 1. 定位与核心主张

BRIDGE 是面向 IoT 设备的端到端安全软件交付框架。核心增量：**运行时保护策略
（账本 L_i）不是构建期静态产物，而是交付语义的一部分**——由交付绑定密钥派生
并提交进签名清单，使溯源、设备绑定、运行时策略三者共同约束同一个最终执行对象。

三实体：Publisher（发布方）、Broker（交付代理）、Device（设备），由一条
"交付绑定"关系贯穿。

## 2. 信任模型（原型范围：root + delivery 两角色）

- root 角色：**t-of-n Ed25519 多签**。n 把 root 公钥离线预置设备；
  RoleManifest（承载各角色公钥，含 delivery）由任意 t 把 root 私钥各自独立
  签名；设备验证 ≥t 个不同 root 公钥的有效签名（Ed25519 验签在 Cortex-M3 上
  轻量）。<t 份密钥泄露无法伪造 RoleManifest；支持密钥轮换。术语诚实称为
  "多签"而非"阈值签名"。
- delivery 角色：Ed25519 单签 σ_B 签署每份交付清单 M。
- 设备侧绑定秘密：PUF（软件模拟，原型）+ 模糊提取器（正式部署为物理 PUF）。
- targets/snapshot/timestamp 三角色在原型中为架构占位（论文中说明）。

## 3. 密码学选型（用户确认，替代 RSA-2048/AES/BLS）

| 用途 | 原语 |
|---|---|
| 身份与签名（root 多签、delivery σ_B、Publisher σ_P） | Ed25519 |
| 密钥封装（K_root、上游会话密钥 k_u） | X25519 临时密钥 ECDH + HKDF + AEAD |
| 对称加密（负载 W_i、上游提交 C_u、私钥封存 s_i、版本状态） | ChaCha20-Poly1305 (IETF, 12B nonce) |
| 密钥派生 | HKDF-SHA256 |
| 摘要 | SHA-256 |
| 账本 PRF | 现有 Half-SipHash，key = K_rt |

实现：Python 侧用 `cryptography`（已装，41.0.7）；设备侧 C 用
[Monocypher](https://monocypher.org)（X25519/Ed25519/ChaCha20-Poly1305，单文件
public domain）+ 自写 SHA-256/HMAC/HKDF（约 150 行，宿主 KAT 验证）。

## 4. 四阶段流程

### 阶段 1：可信输入建立（Publisher → Broker）

1. Publisher 取程序制品 A（本原型 = 插桩后的应用 ELF），算 h_A = SHA256(A)，
   构造溯源声明 S = {pid, H_A, alg:"sha256", t, ver}，σ_P = Ed25519_Sign_P(S)。
2. 混合加密上传：一次性会话密钥 k_u（32B 随机）；E_u = X25519 临时封装
   （eph_pub ‖ AEAD_{K_ecdh}(k_u)，K_ecdh = HKDF(X25519(eph_sk, pk_broker))）；
   C_u = AEAD_{k_u}(S ‖ σ_P ‖ A)。
3. Broker 解密得 U_0 = (A, S, σ_P)，验证：发布方公钥已注册、σ_P 有效、
   SHA256(A) == H_A、新鲜度（ver 严格大于该 pid 的已见最大版本，t 在窗口内）。
   通过后接受为可信输入 U（唯一溯源锚点）。

### 阶段 2：设备注册（Device → Broker）

1. 固件生成挑战 C_i（16B），读软件模拟 PUF 得响应 R_i = PUF(C_i)。
2. 模糊提取器 Gen(R_i) → (SK_i, h_i)：R_i 经 3× 重复码纠错（注入噪声 ≤2 位），
   SK_i = HKDF-SHA256(纠正后 R_i, salt=h_i, info="BRIDGE-fe-v1")。
3. 生成 X25519 密钥对 (sk_i, pk_i)；私钥封存 s_i = AEAD_{HKDF(SK_i,"seal")}(sk_i)。
4. 注册 (id_i, pk_i, C_i) 写入宿主机文件（semihosting）；本地状态文件保存
   (D, C_i, h_i, s_i, last_ver, noise_counter)。

### 阶段 3：交付构造（Broker → Device）

1. Broker 为交付实例生成 K_root（32B 随机）。
2. HKDF 派生功能密钥：
   - K_rt = HKDF(K_root, salt="BRIDGE-rt-v1",  info=id_i‖pid‖ver‖"rt")（16B → 账本 key）
   - K_enc = HKDF(K_root, salt="BRIDGE-enc-v1", info=id_i‖pid‖ver‖"enc")（32B）
3. 用 K_rt 生成运行时保护材料 L_i：`gen_ledger.py <A> --key K_rt --out L_i`。
4. E_i = Enc_{pk_i}(K_root)：X25519 临时 ECDH + AEAD（K_root 用设备公钥封装）。
5. **承诺式绑定**（不做负载变换）：P = A 的平坦镜像（不含账本，账本区为占位）；
   M = {decl, PI:{id_P, ver, id_i, H_U, H(P), t}, H_L:H(L_i), H_P:H(P),
   H_E:H(E_i)}（canonical JSON），σ_B = Ed25519_Sign_delivery(M)。
6. (P, L_i, M, σ_B) 用 K_enc AEAD 加密为 W_i；交付对象 T_i = (E_i, W_i)。
   设备只能成对接受 (P, L_i)。

### 阶段 4：设备恢复与统一验收（固件内）

1. 重算 R_i' = PUF(C_i)（含噪声），Rep(R_i', h_i) → SK_i；解 s_i → sk_i。
2. 解 E_i：X25519(sk_i, eph_pub) → K_ecdh → K_root；HKDF → K_enc, K_rt。
3. 解密 W_i → (P, L_i, M, σ_B)。
4. 统一验收：验 σ_B（delivery 公钥，来自已验签的 RoleManifest）；header 与
   Π 交叉核对（id_i 匹配、pid/ver 与清单一致）；**版本单调**（last_ver 与
   sk_i 一样用 SK_i 封存，攻击者改不了 → 真防回滚）；逐项校验 H(P)、H(E_i)、
   H(L_i) 及 L_i 元数据（magic/nblocks）。
5. 全部通过：把 P 写入 0x20000000（固定应用区）、L_i 写入账本区、更新封存
   last_ver，**跳转执行 P**（P 自带入口 stub：置栈、清 bss、bridge_init、
   main；应用内 semihost 输出，QEMU 退出即演示结束）。

## 5. 绑定关系（设计要义）

清单 M 同时提交 H(U)、H(P)、H(L_i)、H(E_i) 四个哈希：上游溯源、负载、运行时
策略、设备绑定密钥一次性绑死。L_i 由 K_rt 派生、K_rt 只能经目标设备 PUF 链路
恢复 ⇒ 运行时策略**设备专属、交付新鲜、溯源提交**。

## 6. 序列化约定（全局）

- 整数一律小端；所有变长字段用 `u32 len ‖ bytes` 前缀。
- canonical JSON = `json.dumps(obj, sort_keys=True, separators=(",",":")).encode()`。
- 文件魔数：注册请求 "R\x01"、设备状态 "S\x01"、上游提交 "U\x01"、交付对象
  "T\x01"、RoleManifest "M\x01"、root 公钥集 "K\x01"。
- AEAD：ChaCha20-Poly1305，nonce=12B 全零（每个 AEAD 用途的 key 都经 HKDF
  唯一化，nonce 复用安全），AAD 按各用途定义。
- 哈希值一律 hex 字符串存 JSON。

## 7. QEMU 内存布局（设备侧）

| 区域 | 地址 | 内容 |
|---|---|---|
| FLASH 256K | 0x00000000–0x0003FFFF | 固件（vectors + 验收/注册逻辑 + Monocypher） |
| 应用区 48K | 0x20000000–0x2000BFFF | P（.text 入口在 0x20000000、.rodata/.data/.ledger 占位、.bss），_estack=0x2000C000 |
| 固件 RAM | 0x2000C000–0x2000EFFF | 固件 .data/.bss（semihosting 缓冲） |
| 固件栈 | 0x2000F000（MSP 初值 0x2000F000） | 跳转前使用 |
| 设备状态 | 0x2000F000–0x2000FFFF | 状态文件的内存镜像（写回宿主机实现持久化） |

持久化：QEMU RAM 不跨运行保留，固件经 semihosting 把状态写回 `var/state.bin`。

## 8. 威胁模型（原型演示的负面用例）

1. 篡改 P（交付后翻一个字节）→ H(P) 校验失败 → 拒绝。
2. 回滚旧版本（先交付 ver=2 再交付 ver=1）→ 版本单调失败 → 拒绝。
3. 错设备（T_i 交给另一台设备）→ 解 K_root 失败（AEAD）→ 拒绝。
4. RoleManifest 只有 t-1 个有效 root 签名 → 启动时拒绝。
5. 伪造 σ_B（翻一个字节）→ Ed25519 验签失败 → 拒绝。

## 9. 范围外（原型）

targets/snapshot/timestamp 元数据链、密钥轮换演示、真实物理 PUF、网络通道
（semihosting 文件 I/O 替代）、多设备并发、Publisher 身份凭证体系
（cred_P = 预注册 Ed25519 公钥）。
