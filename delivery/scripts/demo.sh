#!/bin/bash
# BRIDGE end-to-end secure software delivery demo.
#   bash delivery/scripts/demo.sh            # positive path: publish -> deliver -> device acceptance -> execute
#   bash delivery/scripts/demo.sh negative   # additionally run 5 negative cases (all expected to REJECT)
# Can be run from the repo root or any directory; QEMU runs under delivery/ (semihosting relative paths).
set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEL=$ROOT/delivery
V=$DEL/var
cd "$DEL"

run_qemu(){  # $1=firmware ELF; output to $2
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

device_register(){  # run registration mode; echo id
  run_qemu "$V/fw.elf" "$V/register.log" >/dev/null
  ls "$V"/reg_*.bin | head -1 | sed 's|.*reg_||; s|\.bin||'
}

broker_deliver(){    # $1=id $2=ver; optional test hook $3
  python3 framework/broker.py --var "$V" deliver --pid demo --ver "$2" --id "$1" ${3:+--$3} >/dev/null
}

# ---------- positive path ----------
echo "=== 1. Build and Broker initialization (root n=3, t=2 multi-sig) ==="
reset_all

echo "=== 2. Publisher publish (provenance statement + Ed25519 signature + hybrid encryption) ==="
python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 1 \
  --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/upstream.bin"

echo "=== 3. Broker accepts upstream (identity/signature/digest/freshness) ==="
python3 framework/broker.py --var "$V" accept --submission "$V/upstream.bin"

echo "=== 4. Device registration (PUF + fuzzy extractor + X25519, done inside firmware) ==="
ID=$(device_register)
echo "device id = $ID"
python3 framework/broker.py --var "$V" register --reg-file "$V/reg_$ID.bin"

echo "=== 5. Broker constructs delivery (K_root -> K_rt ledger / K_enc payload, commitment-style binding) ==="
broker_deliver "$ID" 1

echo "=== 6. Device recovery and unified acceptance + execute delivery payload ==="
run_qemu "$V/fw.elf" "$V/accept.log"
grep -q "BRIDGE demo start" "$V/accept.log" && grep -q "^ok" "$V/accept.log" \
  && echo "DEMO OK: device accepted and executed the delivery payload" \
  || { echo "DEMO FAILED"; exit 1; }

# ---------- negative cases ----------
if [ "${1:-}" = "negative" ]; then
  expect_reject(){  # $1=case name $2=expected REJECT string
    if grep -q "REJECT $2" "$V/accept.log"; then echo "NEG OK  : $1 (REJECT $2)"
    else echo "NEG FAIL: $1"; exit 1; fi
  }

  echo "=== N1: tampered payload (flip bytes after hashing) -> H(P) mismatch ==="
  python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 2 \
    --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/up2.bin" >/dev/null
  python3 framework/broker.py --var "$V" accept --submission "$V/up2.bin" >/dev/null
  broker_deliver "$ID" 2 wrong-payload
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "tampered payload" "hash-p"

  echo "=== N2: rollback old version (first accept ver=3, then replay ver=2's old delivery object) -> version monotonicity ==="
  # ver=2 upstream already established by N1; here idempotent submit (tolerate stale)
  python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 2 \
    --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/up2.bin" >/dev/null
  python3 framework/broker.py --var "$V" accept --submission "$V/up2.bin" >/dev/null || true
  python3 framework/publisher.py submit "$V/app_payload.elf" --pid demo --ver 3 \
    --sk "$V/keys/publisher.sk" --broker-pk "$V/keys/broker_x25519.pk" --out "$V/up3.bin" >/dev/null
  python3 framework/broker.py --var "$V" accept --submission "$V/up3.bin" >/dev/null
  broker_deliver "$ID" 2
  cp "$V/delivery_$ID.bin" "$V/replay_v2.bin"        # old delivery object intercepted by the attacker
  broker_deliver "$ID" 3
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  grep -q "ACCEPT.*ver=3" "$V/accept.log" || { echo "NEG FAIL: ver=3 not accepted"; exit 1; }
  cp "$V/replay_v2.bin" "$V/delivery_$ID.bin"        # replay the old object
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "rollback" "version"

  echo "=== N3: wrong device (B receives A's delivery object) -> K_root cannot be decrypted ==="
  DEVICE_ID=1 bash device/build.sh >/dev/null
  mv "$V/fw.elf" "$V/fw_b.elf"
  bash device/build.sh >/dev/null            # restore A firmware
  rm -f "$V/state.bin" "$V/reg_"*.bin
  # B registers with B firmware
  run_qemu "$V/fw_b.elf" "$V/register_b.log" >/dev/null
  IDB=$(ls "$V"/reg_*.bin | head -1 | sed 's|.*reg_||; s|\.bin||')
  python3 framework/broker.py --var "$V" register --reg-file "$V/reg_$IDB.bin" >/dev/null
  broker_deliver "$IDB" 3
  cp "$V/delivery_$ID.bin" "$V/delivery_$IDB.bin"   # feed A's delivery object to B
  run_qemu "$V/fw_b.elf" "$V/accept.log" >/dev/null || true
  expect_reject "wrong device" "kroot"

  echo "=== N4: RoleManifest has only t-1 valid signatures -> boot rejection ==="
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
  # restore the correct manifest
  python3 - "$V" <<'EOF'
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(sys.argv[1]), "framework"))
from roles import role_manifest_bytes, sign_manifest
v = sys.argv[1]
dpk = open(os.path.join(v, "keys", "delivery.pk"), "rb").read()
sks = [open(os.path.join(v, "keys", "root-%d.sk" % i), "rb").read() for i in range(2)]
open(os.path.join(v, "role_manifest.bin"), "wb").write(sign_manifest(role_manifest_bytes(dpk), sks, 2))
EOF

  echo "=== N5: forged σ_B -> signature verification fails ==="
  broker_deliver "$ID" 3 forge-sig
  rm -f "$V/state.bin"
  ID=$(device_register)
  python3 framework/broker.py --var "$V" register --reg-file "$V/reg_$ID.bin" >/dev/null
  broker_deliver "$ID" 3 forge-sig
  run_qemu "$V/fw.elf" "$V/accept.log" >/dev/null || true
  expect_reject "forged signature" "bad-sig"

  echo "=== all negative cases passed ==="
fi
