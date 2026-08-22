#!/bin/bash
# Build the device acceptance firmware (does not build BridgePass -- the firmware is the trusted verifier).
# DEVICE_ID=1 bash build.sh   (multi-device demo: different ID -> different device master secret D)
#
set -e
cd "$(dirname "$0")/../.."                      # -> BRIDGE/
OUT=delivery/var
mkdir -p "$OUT"
DEVICE_ID=${DEVICE_ID:-0}
ATTACK_DEFS=${ATTACK_DEFS:-}
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti \
    -I runtime/lib -I delivery/device -I delivery/device/include -I delivery/codec/lzss -DT_MULTISIG=2 -DDEVICE_ID=$DEVICE_ID ${ATTACK_DEFS}"
EXTRA_SRC=""
if echo "$ATTACK_DEFS" | grep -q "ATTACK_A4"; then
  RT="$RT -I experiments/e1/attacks"
  EXTRA_SRC="experiments/e1/attacks/a4_swap.c"
fi
clang $RT -nostdlib -fuse-ld=lld -T delivery/device/fw_link.ld \
  delivery/device/fw_startup.s delivery/device/fw_main.c \
  delivery/device/crypto/sha256.c delivery/device/crypto/sha512.c \
  delivery/device/crypto/hmac_sha256.c delivery/device/crypto/hkdf.c \
  delivery/device/identity/puf.c delivery/device/identity/fe.c \
  delivery/device/crypto/aead_ietf.c delivery/device/crypto/ed_rfc8032.c \
  delivery/codec/lzss/lzss.c \
  delivery/device/crypto/monocypher.c delivery/device/libc_stubs.c runtime/lib/semihost.c \
  runtime/lib/aeabi_helpers.s \
  $EXTRA_SRC \
  -o "$OUT/fw.elf"
echo "built $OUT/fw.elf (DEVICE_ID=$DEVICE_ID)"
