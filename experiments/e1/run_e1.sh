#!/bin/bash
# E1 security-effectiveness harness (against BRIDGE): inject A1/A2/A4 + the
# delivery-channel parity set, tabulate detection (FAULT/REJECT = caught by BRIDGE).
# Spec: docs/superpowers/specs/2026-08-21-bridge-e1-security-effectiveness-design.md
# Run:   bash experiments/e1/run_e1.sh   -> experiments/e1/results/e1_results.csv
ROOT=$(cd "$(dirname "$0")/../.." && pwd)   # BRIDGE/
RES="$ROOT/experiments/e1/results"; mkdir -p "$RES"
CSV="$RES/e1_results.csv"
QEMU="qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native"
DEL="$ROOT/delivery"
printf "attack,surface,goal,outcome,evidence\n" > "$CSV"
record(){ printf '"%s","%s","%s","%s","%s"\n' "$1" "$2" "$3" "$4" "$5" >> "$CSV"; }

# ---- A1 / A2: build device fw with the attack flag, run demo, expect BRIDGE FAULT ----
run_demo_attack(){
  local def=$1 label=$2 surf=$3 goal=$4 log
  log=$(cd "$DEL" && ATTACK_DEFS="-D$def" timeout 200 bash scripts/demo.sh 2>&1 || true)
  if echo "$log" | grep -q "BRIDGE FAULT"; then
    record "$label" "$surf" "$goal" "FAULT(caught)" "$(echo "$log" | grep 'BRIDGE FAULT' | tail -1)"
  else
    record "$label" "$surf" "$goal" "MISS" "$(echo "$log" | grep -E 'ATTACK|^ok' | tail -1)"
  fi
}
run_demo_attack ATTACK_A1 "A1 decompress-output divergence" "Local" "G3"
run_demo_attack ATTACK_A2 "A2 verify->exec TOCTOU" "Local" "G3"

# ---- A4: custom flow (demo.sh wipes var/ in reset_all, so inject make_a4_pair after) ----
A4_LOG=""
cd "$DEL"
rm -rf var; mkdir var
bash payload/build.sh >/dev/null
ATTACK_DEFS="-DATTACK_A4" bash device/build.sh >/dev/null
python3 framework/broker.py --var var init --n 3 --t 2 >/dev/null
python3 framework/publisher.py submit var/app_payload.elf --pid demo --ver 1 \
  --sk var/keys/publisher.sk --broker-pk var/keys/broker_x25519.pk --out var/upstream.bin >/dev/null
python3 framework/broker.py --var var accept --submission var/upstream.bin >/dev/null
timeout 60 $QEMU -kernel var/fw.elf > var/register.log 2>&1 || true
ID=$(ls var/reg_*.bin 2>/dev/null | head -1 | sed 's|.*reg_||; s|\.bin||')
python3 framework/broker.py --var var register --reg-file "var/reg_$ID.bin" >/dev/null
python3 "$ROOT/experiments/e1/attacks/make_a4_pair.py" var/app_payload.elf >/dev/null
python3 framework/broker.py --var var deliver --pid demo --ver 1 --id "$ID" >/dev/null
A4_LOG=$(timeout 60 $QEMU -kernel var/fw.elf 2>&1 || true)
cd "$ROOT"
if echo "$A4_LOG" | grep -q "BRIDGE FAULT"; then
  record "A4 runtime-policy forgery (self-consistent swap)" "Local" "G3/G4" "FAULT(caught)" "$(echo "$A4_LOG" | grep 'BRIDGE FAULT' | tail -1)"
else
  record "A4 runtime-policy forgery (self-consistent swap)" "Local" "G3/G4" "MISS" "$(echo "$A4_LOG" | grep -E 'ATTACK|^ok' | tail -1)"
fi

# ---- parity set (delivery-channel): make negative -> all REJECT ----
NLOG=$(timeout 280 make negative 2>&1 || true)
for c in "tampered-payload:hash-p" "rollback:version" "wrong-device:kroot" "insufficient-multisig:role-manifest-sigs" "forged-sig:bad-sig"; do
  label=${c%%:*}; reason=${c##*:}
  if echo "$NLOG" | grep -q "REJECT $reason"; then
    record "parity:$label" "Network" "G1/G2" "REJECT(caught)" "REJECT $reason"
  else
    record "parity:$label" "Network" "G1/G2" "MISS" "?"
  fi
done

# ---- parity: freeze (stale timestamp) -- broker freshness window (Network, G1) ----
cd "$DEL"; rm -rf var; mkdir var
python3 framework/broker.py --var var init --n 3 --t 2 >/dev/null
bash payload/build.sh >/dev/null
python3 framework/publisher.py submit var/app_payload.elf --pid demo --ver 1 --t $(( $(date +%s) - 7200 )) \
  --sk var/keys/publisher.sk --broker-pk var/keys/broker_x25519.pk --out var/upstream.bin >/dev/null
FLOG=$(python3 framework/broker.py --var var accept --submission var/upstream.bin 2>&1 || true)
cd "$ROOT"
if echo "$FLOG" | grep -qi "timestamp"; then
  record "parity:freeze(stale-timestamp)" "Network" "G1" "REJECT(caught)" "REJECT timestamp window"
else
  record "parity:freeze(stale-timestamp)" "Network" "G1" "MISS" "?"
fi

# ---- A3: persistent-image tamper (cross-boot). The accepting boot persists
# installed.bin + sealed E_i + ctx; a later boot (BOOT_INSTALLED) loads it, re-derives
# K_rt from E_i via PUF, and executes. A local attacker tampers installed.bin between
# boots -> the ledger recomputes the tampered bytes under K_rt at __bb_verify -> FAULT.
# (Now a real run: the latent clang-18/armv7m/-O2 reg-alloc bug -- clobbering do_accept's
# parsed locals across the noinline σ_B verify -- is fixed by re-parsing W after verify.) ----
A3_LOG=""
cd "$DEL"
rm -rf var; mkdir var
bash payload/build.sh >/dev/null
ATTACK_DEFS="-DBOOT_INSTALLED" bash device/build.sh >/dev/null && mv var/fw.elf var/fw_boot.elf
bash device/build.sh >/dev/null
python3 framework/broker.py --var var init --n 3 --t 2 >/dev/null
python3 framework/publisher.py submit var/app_payload.elf --pid demo --ver 1 \
  --sk var/keys/publisher.sk --broker-pk var/keys/broker_x25519.pk --out var/upstream.bin >/dev/null
python3 framework/broker.py --var var accept --submission var/upstream.bin >/dev/null
timeout 60 $QEMU -kernel var/fw.elf > var/register.log 2>&1 || true
ID=$(ls var/reg_*.bin 2>/dev/null | head -1 | sed 's|.*reg_||; s|\.bin||')
python3 framework/broker.py --var var register --reg-file "var/reg_$ID.bin" >/dev/null
python3 framework/broker.py --var var deliver --pid demo --ver 1 --id "$ID" >/dev/null
timeout 60 $QEMU -kernel var/fw.elf > var/accept.log 2>&1 || true   # boot B: accept+install+persist
python3 -c "b=bytearray(open('var/installed.bin','rb').read()); b[0x100]^=0xFF; open('var/installed.bin','wb').write(b)"   # A3 tamper
A3_LOG=$(timeout 60 $QEMU -kernel var/fw_boot.elf 2>&1 || true)      # boot C: boot-from-installed (tampered)
cd "$ROOT"
if echo "$A3_LOG" | grep -q "BRIDGE FAULT"; then
  record "A3 persistent-image tamper (cross-boot)" "Local" "G3" "FAULT(caught)" "$(echo "$A3_LOG" | grep 'BRIDGE FAULT' | tail -1)"
else
  record "A3 persistent-image tamper (cross-boot)" "Local" "G3" "MISS" "$(echo "$A3_LOG" | grep -E 'BOOT|^ok|REJECT' | tail -1)"
fi

# ---- A5: live-ROP (return-address overwrite, NEUTRALIZED by the shadow stack).
# Covers gaps 2 (backward-CFI through delivery) + 5 (live exploit). A vulnerable
# delivered payload overflows its stack buffer into the saved LR. Both builds use
# BridgePass (blocks + a deliverable .ledger); they differ ONLY in backward-CFI:
# stub_shadow.c returns via the corrupted LR -> crash (no "ok"); shadow_restore.s
# pops the shadow-saved legit LR -> neutralized ("ok"). ----
cd "$DEL"; rm -rf var; mkdir var
VRT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti -DBRIDGE_TABLE_SIZE=256 -I $ROOT/runtime/lib"
PASS=$ROOT/build/pass/BridgePass.so
cmake -S $ROOT/runtime/pass -B $ROOT/build/pass -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null 2>&1; cmake --build $ROOT/build/pass >/dev/null 2>&1
clang $VRT -nostdlib -fuse-ld=lld -T $ROOT/delivery/payload/payload_link.ld -fpass-plugin=$PASS \
  $ROOT/experiments/e1/attacks/vuln_payload.c $ROOT/runtime/lib/semihost.c $ROOT/runtime/lib/hsiphash.c \
  $ROOT/runtime/lib/ledger.c $ROOT/runtime/lib/fault.c $ROOT/experiments/e1/attacks/stub_shadow.c -o var/vuln_base.elf 2>/dev/null
clang $VRT -nostdlib -fuse-ld=lld -T $ROOT/delivery/payload/payload_link.ld -fpass-plugin=$PASS \
  $ROOT/experiments/e1/attacks/vuln_payload.c $ROOT/runtime/lib/semihost.c $ROOT/runtime/lib/hsiphash.c \
  $ROOT/runtime/lib/ledger.c $ROOT/runtime/lib/fault.c $ROOT/runtime/lib/shadow_restore.s -o var/vuln_inst.elf 2>/dev/null
bash device/build.sh >/dev/null 2>&1
python3 framework/broker.py --var var init --n 3 --t 2 >/dev/null
run_vuln(){  # $1=elf -> VULN_OUT (qemu stdout)
  rm -f var/state.bin var/reg_*.bin var/delivery_*.bin var/installed.bin var/inst_*.bin
  python3 framework/publisher.py submit "$1" --pid vuln --ver 1 --sk var/keys/publisher.sk \
    --broker-pk var/keys/broker_x25519.pk --out var/up.bin >/dev/null 2>&1
  python3 framework/broker.py --var var accept --submission var/up.bin >/dev/null 2>&1
  timeout 60 $QEMU -kernel var/fw.elf > var/reg.log 2>&1 || true
  ID=$(ls var/reg_*.bin 2>/dev/null | head -1 | sed 's|.*reg_||; s|\.bin||')
  python3 framework/broker.py --var var register --reg-file var/reg_$ID.bin >/dev/null 2>&1
  python3 framework/broker.py --var var deliver --pid vuln --ver 1 --id "$ID" >/dev/null 2>&1
  VULN_OUT=$(timeout 30 $QEMU -kernel var/fw.elf 2>&1 || true)
}
run_vuln var/vuln_base.elf; BASE_OK=$(echo "$VULN_OUT" | grep -c "^ok")
run_vuln var/vuln_inst.elf; INST_OK=$(echo "$VULN_OUT" | grep -c "^ok")
cd "$ROOT"
if [ "$INST_OK" -ge 1 ] && [ "$BASE_OK" -eq 0 ]; then
  record "A5 live-ROP (return-address overwrite)" "Runtime" "G4" "NEUTRALIZED" "with shadow: ok (returns to legit LR); without (stub): crash/hijack"
else
  record "A5 live-ROP (return-address overwrite)" "Runtime" "G4" "MISS" "base_ok=$BASE_OK inst_ok=$INST_OK"
fi

echo "===== E1 results ====="
cat "$CSV"
