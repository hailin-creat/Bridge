#!/bin/bash
# Measure BRIDGE overhead: baseline (no pass) vs instrumented (pass + ledger).
# QEMU is NOT cycle-accurate (TCG) -- the wall-clock RATIO is meaningful only
# as a rough relative measure, and is noisy for high-overhead benches where
# baseline << QEMU startup. The faithful, QEMU-independent metric is the static
# per-verify instruction cost from static_cost.py.
set -e
cd "$(dirname "$0")/../.."   # -> BRIDGE/
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti -I runtime/lib -I performance/benchmarks"
N=${N:-3}
PASS=build/pass/BridgePass.so
cmake -S runtime/pass -B build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build/pass >/dev/null
QEMU="qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native -kernel"

txt(){ local h=$(llvm-readelf -S -W "$1" | awk '/\.text[[:space:]]+PROGBITS/{print $7}'); echo $((16#$h)); }

printf "%-12s %8s %8s %9s %10s %10s %s\n" bench base_ms inst_ms slowdown base_text inst_text crc
for b in block_heavy call_heavy crc32 matmul filter; do
  src=performance/benchmarks/$b.c
  clang $RT -nostdlib -fuse-ld=lld -T runtime/app/link.ld runtime/app/startup.s $src performance/benchmarks/stub.c runtime/lib/semihost.c -o build/${b}_base.elf 2>/dev/null
  clang $RT -nostdlib -fuse-ld=lld -T runtime/app/link.ld -fpass-plugin=$PASS runtime/app/startup.s $src runtime/lib/semihost.c runtime/lib/hsiphash.c runtime/lib/ledger.c runtime/lib/fault.c runtime/lib/shadow_restore.s -o build/${b}_inst.elf 2>/dev/null
  python3 runtime/gen/gen_ledger.py build/${b}_inst.elf --bit 32 >/dev/null

  best_b=9999999; best_i=9999999
  for r in $(seq $N); do
    t0=$(date +%s%N); timeout 180 $QEMU build/${b}_base.elf >/tmp/perf_b 2>/dev/null; t1=$(date +%s%N)
    ms=$(( (t1-t0)/1000000 )); [ $ms -lt $best_b ] && best_b=$ms
    t0=$(date +%s%N); timeout 180 $QEMU build/${b}_inst.elf >/tmp/perf_i 2>/dev/null; t1=$(date +%s%N)
    ms=$(( (t1-t0)/1000000 )); [ $ms -lt $best_i ] && best_i=$ms
  done
  bcs=$(grep -o 'cs=[0-9a-f]*' /tmp/perf_b | head -1); ics=$(grep -o 'cs=[0-9a-f]*' /tmp/perf_i | head -1)
  [ "$bcs" = "$ics" ] && ck=OK || ck="MISMATCH($bcs/$ics)"
  ratio=$(awk "BEGIN{printf \"%.1f\", $best_i/$best_b}")
  printf "%-12s %8s %8s %8sx %10s %10s %s\n" "$b" "$best_b" "$best_i" "$ratio" "$(txt build/${b}_base.elf)" "$(txt build/${b}_inst.elf)" "$ck"
done