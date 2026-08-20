#!/bin/bash
set -e
cd "$(dirname "$0")/../.."   # -> BRIDGE/
mkdir -p build build/pass
# 1. pass plugin (host)
cmake -S runtime/pass -B build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build/pass >/dev/null
# 2. runtime objects (Cortex-M) -- NOT instrumented
RT_CFLAGS="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti -I runtime/lib"
for f in semihost hsiphash ledger fault; do
  clang $RT_CFLAGS -c runtime/lib/$f.c -o build/$f.o
done
clang $RT_CFLAGS -c runtime/lib/shadow_restore.s -o build/shadow_restore.o
# 3. app + link, WITH the pass
clang $RT_CFLAGS -nostdlib -fuse-ld=lld -T runtime/app/link.ld \
  -fpass-plugin=build/pass/BridgePass.so \
  runtime/app/startup.s runtime/app/main.c build/semihost.o build/hsiphash.o build/ledger.o build/fault.o build/shadow_restore.o \
  -o build/app.elf
# 4. ledger: patch the reserved .ledger section in app.elf (embedded, no txt files)
python3 runtime/gen/gen_ledger.py build/app.elf --bit 32
echo "built build/app.elf (ledger embedded in .ledger section)"
