#!/bin/bash
# BRIDGE Embench overhead measurement (wall-clock, min-of-N -- the same
# methodology as CoreMark/run_perf.sh).
#
# Caveat (read first): QEMU is NOT cycle-accurate. The wall-clock ratio is a
# rough relative measure and is UNDERSTATED for short benchmarks (QEMU
# startup ~20-30 ms inflates the baseline denominator). For faithful numbers
# use static per-verify instruction counts (static_cost.py) or real hardware.
#
# Correctness: RES= printed by the shim must match baseline vs instrumented;
# VERIFY= is the bench's own verify_benchmark() verdict (1 = correct,
# 0 = wrong, 0xffffffff = no check).
#
# usage: N=3 TMO=2400 bash measure.sh [bench-name ...]   (default: all built)
set -e
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
OUT=$ROOT/build/embench
QEMU="qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native"
N=${N:-3}
TMO=${TMO:-2400}          # per-run timeout (seconds)

time_run(){  # $1=elf -> sets MS RES VERIFY
  local elf=$1 best=999999999 i
  for i in $(seq $N); do
    local t0=$(date +%s%N)
    timeout $TMO $QEMU -kernel "$elf" >/tmp/em_out.txt 2>&1 || true
    local t1=$(date +%s%N)
    local ms=$(( (t1-t0)/1000000 ))
    [ $ms -lt $best ] && best=$ms
  done
  MS=$best
  RES=$(grep -oE 'RES=0x[0-9a-f]+' /tmp/em_out.txt | head -1)
  VERIFY=$(grep -oE 'VERIFY=0x[0-9a-f]+' /tmp/em_out.txt | head -1)
}

benches=("$@")
if [ ${#benches[@]} -eq 0 ]; then
  for f in "$OUT"/*_base.elf; do [ -e "$f" ] || continue; benches+=( "$(basename "$f" _base.elf)" ); done
fi
[ ${#benches[@]} -eq 0 ] && { echo "nothing built -- run build.sh first"; exit 1; }

mkdir -p results
CSV=results/embench_results.csv
printf "bench,base_ms,inst_ms,ratio,RES_eq,VERIFY_b,VERIFY_i,blocks\n" > "$CSV"
printf "%-14s %8s %8s %8s %-8s %-10s %-10s %s\n" \
       bench base_ms inst_ms ratio RES_eq VERIFY_b VERIFY_i blocks

for name in "${benches[@]}"; do
  belf="$OUT/${name}_base.elf"; ielf="$OUT/${name}_inst.elf"
  [ -e "$belf" ] && [ -e "$ielf" ] || { echo "skip $name (not built)"; continue; }
  echo "--- $name (base) ---"
  time_run "$belf"; b_ms=$MS; b_res=$RES; b_v=$VERIFY
  echo "--- $name (inst) ---"
  time_run "$ielf"; i_ms=$MS; i_res=$RES; i_v=$VERIFY
  if [ -z "$b_res" ] || [ -z "$i_res" ]; then
    echo "TIMEOUT/FAIL for $name (missing RES)"; continue
  fi
  ratio=$(awk "BEGIN{printf \"%.2f\", $i_ms/$b_ms}")
  [ "$b_res" = "$i_res" ] && eq=OK || eq="MISMATCH"
  blocks=$(cat "$OUT/${name}.blocks" 2>/dev/null || echo '?')
  printf "%-14s %8s %8s %8sx %-8s %-10s %-10s %s\n" \
         "$name" "$b_ms" "$i_ms" "$ratio" "$eq" "$b_v" "$i_v" "$blocks"
  printf "%s,%s,%s,%s,%s,%s,%s,%s\n" \
         "$name" "$b_ms" "$i_ms" "$ratio" "$eq" "$b_v" "$i_v" "$blocks" >> "$CSV"
done
echo "CSV: $CSV"
