#!/bin/bash
# BRIDGE 端到端安全软件交付演示。
#   bash delivery/scripts/demo.sh            # 正向链路：发布→交付→设备验收→执行
#   bash delivery/scripts/demo.sh negative   # 附加 5 个负面用例（预期全部 REJECT）
# 从仓库根或任意目录运行均可；QEMU 在 delivery/ 下执行（semihosting 相对路径）。
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEL=$ROOT/delivery
V=$DEL/var
cd "$DEL"

run_qemu(){  # $1=固件 ELF；输出到 $2
  timeout 60 qemu-system-arm -M lm3s6965evb -nographic \
    -semihosting-config enable=on,target=native -kernel "$1" 2>&1 | tee "$2"
}

reset_all(){
  rm -rf "$V"
  mkdir -p "$V"
  bash payload/build.sh >/dev/null
  bash device/build.sh >/dev/null
  python3 framework/broker.py --var "$V" init --n 3 --t 2 >/dev/null
}

device_register(){  # 运行注册模式；echo id
  run_qemu "$V/fw.elf" "$V/register.log" >/dev/null
  ls "$V"/reg_*.bin | head -1 | sed 's|.*reg_||; s|\.bin||'
}

broker_deliver(){    # $1=id $2=ver；可选测试钩子 $3
  python3 framework/broker.py --var "$V" deliver --pid demo --ver "$2" --id "$1" ${3:+--$3} >/dev/null
}

# ---------- 正向链路 ----------
echo "=== 1. 构建与 Broker 初始化（root n=3, t=2 多签） ==="
reset_all

echo "=== 2. Publisher 发布（溯源声明 + Ed25519 签名 + 混合加密） ==="
python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 1 \
  --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/upstream.bin"

echo "=== 3. Broker 验收上游（身份/签名/摘要/新鲜度） ==="
python3 framework/broker.py --var "$V" accept --submission "$V/upstream.bin"

echo "=== 4. 设备注册（PUF + 模糊提取器 + X25519，固件内完成） ==="
ID=$(device_register)
echo "device id = $ID"
python3 framework/broker.py --var "$V" register --reg-file "$V/reg_$ID.bin"

echo "=== 5. Broker 构造交付（K_root → K_rt 账本 / K_enc 负载，承诺式绑定） ==="
broker_deliver "$ID" 1

echo "=== 6. 设备恢复与统一验收 + 执行交付负载 ==="
run_qemu "$V/fw.elf" "$V/accept.log"
grep -q "BRIDGE demo start" "$V/accept.log" && grep -q "^ok" "$V/accept.log" \
  && echo "DEMO OK: 设备验收通过并执行了交付负载" \
  || { echo "DEMO FAILED"; exit 1; }

# ---------- 负面用例 ----------
if [ "${1:-}" = "negative" ]; then
  expect_reject(){  # $1=用例名 $2=期望 REJECT 串
    if grep -q "REJECT $2" "$V/accept.log"; then echo "NEG OK  : $1 (REJECT $2)"
    else echo "NEG FAIL: $1"; exit 1; fi
  }

  echo "=== N1: 篡改负载（哈希后翻字节）→ H(P) 不匹配 ==="
  python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 2 \
    --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/up2.bin" >/dev/null
  python3 framework/broker.py --var "$V" accept --submission "$V/up2.bin" >/dev/null
  broker_deliver "$ID" 2 wrong-payload
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "tampered payload" "hash-p"

  echo "=== N2: 回滚旧版本（先接受 ver=3，再重放 ver=2 的旧交付对象）→ 版本单调 ==="
  # ver=2 上游 N1 已建立；此处幂等提交（陈旧则容忍）
  python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 2 \
    --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/up2.bin" >/dev/null
  python3 framework/broker.py --var "$V" accept --submission "$V/up2.bin" >/dev/null || true
  python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 3 \
    --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/up3.bin" >/dev/null
  python3 framework/broker.py --var "$V" accept --submission "$V/up3.bin" >/dev/null
  broker_deliver "$ID" 2
  cp "$V/delivery_$ID.bin" "$V/replay_v2.bin"        # 攻击者截获的旧交付对象
  broker_deliver "$ID" 3
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  grep -q "ACCEPT.*ver=3" "$V/accept.log" || { echo "NEG FAIL: ver=3 未接受"; exit 1; }
  cp "$V/replay_v2.bin" "$V/delivery_$ID.bin"        # 重放旧对象
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "rollback" "version"

  echo "=== N3: 错设备（B 收到 A 的交付对象）→ K_root 解不开 ==="
  DEVICE_ID=1 bash device/build.sh >/dev/null
  mv "$V/fw.elf" "$V/fw_b.elf"
  bash device/build.sh >/dev/null            # 恢复 A 固件
  rm -f "$V/state.bin" "$V/reg_"*.bin
  # B 用 B 固件注册
  run_qemu "$V/fw_b.elf" "$V/register_b.log" >/dev/null
  IDB=$(ls "$V"/reg_*.bin | head -1 | sed 's|.*reg_||; s|\.bin||')
  python3 framework/broker.py --var "$V" register --reg-file "$V/reg_$IDB.bin" >/dev/null
  broker_deliver "$IDB" 3
  cp "$V/delivery_$ID.bin" "$V/delivery_$IDB.bin"   # 把 A 的交付对象塞给 B
  run_qemu "$V/fw_b.elf" "$V/accept.log" >/dev/null || true
  expect_reject "wrong device" "kroot"

  echo "=== N4: RoleManifest 只有 t-1 个有效签名 → 启动拒绝 ==="
  python3 - "$V" <<'EOF'
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(sys.argv[1]), "framework"))
from roles import role_manifest_bytes, sign_manifest
v = sys.argv[1]
dpk = open(os.path.join(v, "keys", "delivery.pk"), "rb").read()
sk0 = open(os.path.join(v, "keys", "root-0.sk"), "rb").read()
m = role_manifest_bytes(dpk)
open(os.path.join(v, "role_manifest.bin"), "wb").write(sign_manifest(m, [sk0], 1))
EOF
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "<t signatures" "role-manifest-sigs"
  # 恢复正确清单
  python3 - "$V" <<'EOF'
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(sys.argv[1]), "framework"))
from roles import role_manifest_bytes, sign_manifest
v = sys.argv[1]
dpk = open(os.path.join(v, "keys", "delivery.pk"), "rb").read()
sks = [open(os.path.join(v, "keys", "root-%d.sk" % i), "rb").read() for i in range(2)]
open(os.path.join(v, "role_manifest.bin"), "wb").write(sign_manifest(role_manifest_bytes(dpk), sks, 2))
EOF

  echo "=== N5: 伪造 σ_B → 验签失败 ==="
  broker_deliver "$ID" 3 forge-sig
  rm -f "$V/state.bin"
  ID=$(device_register)
  python3 framework/broker.py --var "$V" register --reg-file "$V/reg_$ID.bin" >/dev/null
  broker_deliver "$ID" 3 forge-sig
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "forged signature" "bad-sig"

  echo "=== 全部负面用例通过 ==="
fi
