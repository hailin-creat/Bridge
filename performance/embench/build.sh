#!/bin/bash
# Build Embench-IoT baseline + BRIDGE-instrumented ELFs.
# usage: bash build.sh [bench-src-dir ...]   (default: all benches)
#   TABLE=2048 bash build.sh ...             (bigger hash table if blocks exceed it)
#   GSF=20 bash build.sh ...                 (global scale factor: makes the bench
#                                             bodies dominate QEMU startup ~25ms,
#                                             so wall-clock ratios are meaningful)
set -e
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
EM=embench-iot
OUT=$ROOT/build/embench
PASS=$ROOT/build/pass/BridgePass.so
TABLE=${TABLE:-2048}
GSF=${GSF:-1}
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
  -DGLOBAL_SCALE_FACTOR=$GSF \
  -I $ROOT/performance/embench/include -I $ROOT/runtime/lib -I $EM/support \
  -I $ROOT/performance/embench"
mkdir -p "$OUT"

# pass plugin (host)
cmake -S "$ROOT/runtime/pass" -B "$ROOT/build/pass" -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$ROOT/build/pass" >/dev/null

benches=("$@")
[ ${#benches[@]} -eq 0 ] && benches=( $EM/src/*/ )
for b in "${benches[@]}"; do
  b=$(realpath "${b%/}")   # resolve relative to the caller's cwd, not this script's
  name=$(basename "$b")
  srcs=$(ls "$b"/*.c 2>/dev/null | tr '\n' ' ')
  echo "=== $name ==="
  # baseline (no pass; empty bridge_init via stub.c)
  clang $RT -nostdlib -fuse-ld=lld -T link.ld startup.s $srcs \
    "$EM/support/beebsc.c" shim.c "$ROOT/runtime/lib/semihost.c" \
    "$ROOT/performance/benchmarks/stub.c" "$ROOT/runtime/lib/aeabi_helpers.s" \
    -o "$OUT/${name}_base.elf"
  # instrumented (pass + ledger runtime + shadow stub + aeabi helpers)
  clang $RT -nostdlib -fuse-ld=lld -T link.ld -fpass-plugin=$PASS \
    startup.s $srcs "$EM/support/beebsc.c" shim.c "$ROOT/runtime/lib/semihost.c" \
    "$ROOT/runtime/lib/hsiphash.c" "$ROOT/runtime/lib/ledger.c" \
    "$ROOT/runtime/lib/fault.c" "$ROOT/runtime/lib/shadow_restore.s" \
    "$ROOT/runtime/lib/aeabi_helpers.s" \
    -DBRIDGE_TABLE_SIZE=$TABLE \
    -o "$OUT/${name}_inst.elf"
  out=$(python3 "$ROOT/runtime/gen/gen_ledger.py" "$OUT/${name}_inst.elf" --bit 32 --table $TABLE)
  echo "$out"
  echo "$out" | grep -oE 'patched [0-9]+ blocks' > "$OUT/${name}.blocks" || true
done
echo "built all into $OUT"
