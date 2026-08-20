#!/bin/bash
# usage: bash runtime/scripts/run.sh [clean|attack]
set -e
cd "$(dirname "$0")/../.."   # -> BRIDGE/
mkdir -p build build/pass
MODE="${1:-clean}"
RT_CFLAGS="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti -I runtime/lib"
if [ "$MODE" = "attack" ]; then RT_CFLAGS="$RT_CFLAGS -DATTACK"; fi
if [ "$MODE" = "attack-shadow" ]; then RT_CFLAGS="$RT_CFLAGS -DATTACK_SHADOW"; fi
# pass plugin
cmake -S runtime/pass -B build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build/pass >/dev/null
# runtime (not instrumented)
for f in semihost hsiphash ledger fault; do clang $RT_CFLAGS -c runtime/lib/$f.c -o build/$f.o; done
clang $RT_CFLAGS -c runtime/lib/shadow_restore.s -o build/shadow_restore.o
# app + link WITH the pass
clang $RT_CFLAGS -nostdlib -fuse-ld=lld -T runtime/app/link.ld \
  -fpass-plugin=build/pass/BridgePass.so \
  runtime/app/startup.s runtime/app/main.c build/semihost.o build/hsiphash.o build/ledger.o build/fault.o build/shadow_restore.o \
  -o build/app.elf
# ledger for this exact variant
python3 runtime/gen/gen_ledger.py build/app.elf --bit 32 >/dev/null
echo "=== running $MODE ==="
timeout 10 qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native \
  -kernel build/app.elf 2>&1
echo "=== qemu rc=$? (clean expect 0; attack/attack-shadow expect 1) ==="
