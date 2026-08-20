#!/bin/bash
# 构建受保护交付负载 P：runtime/app/main.c + 运行时 + BridgePass → payload ELF
# （账本不 patch —— Broker 在交付构造时用 --key K_rt 生成设备专属 L_i）。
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
  delivery/payload/entry.s runtime/app/main.c runtime/lib/semihost.c \
  runtime/lib/hsiphash.c runtime/lib/ledger.c runtime/lib/fault.c \
  runtime/lib/shadow_restore.s \
  -o "$OUT/app_payload.elf"
echo "built $OUT/app_payload.elf (ledger UNPATCHED, TABLE=256)"
