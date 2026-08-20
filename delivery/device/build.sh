#!/bin/bash
# 构建设备验收固件（不编 BridgePass —— 固件是可信验收器）。
# DEVICE_ID=1 bash build.sh   （多设备演示：不同 ID → 不同器件主秘密 D）
#
set -e
cd "$(dirname "$0")/../.."                      # -> BRIDGE/
OUT=delivery/var
mkdir -p "$OUT"
DEVICE_ID=${DEVICE_ID:-0}
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
    -I runtime/lib -I delivery/device -I delivery/device/include -DT_MULTISIG=2 -DDEVICE_ID=$DEVICE_ID"
clang $RT -nostdlib -fuse-ld=lld -T delivery/device/fw_link.ld \
  delivery/device/fw_startup.s delivery/device/fw_main.c \
  delivery/device/sha256.c delivery/device/sha512.c \
  delivery/device/hmac_sha256.c delivery/device/hkdf.c \
  delivery/device/puf.c delivery/device/fe.c \
  delivery/device/aead_ietf.c delivery/device/ed_rfc8032.c \
  delivery/device/monocypher.c delivery/device/libc_stubs.c runtime/lib/semihost.c \
  runtime/lib/aeabi_helpers.s \
  -o "$OUT/fw.elf"
echo "built $OUT/fw.elf (DEVICE_ID=$DEVICE_ID)"
