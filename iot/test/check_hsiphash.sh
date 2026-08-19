#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
clang -O2 -I iot/runtime iot/test/hsiphash_hosttest.c iot/runtime/hsiphash.c -o build/hsiphash_hosttest
./build/hsiphash_hosttest > build/hsip_c.txt
python3 iot/gen/hsiphash_ref.py > build/hsip_py.txt
if diff -u build/hsip_c.txt build/hsip_py.txt; then
  echo "HSIPHASH CROSS-CHECK OK"; exit 0
else
  echo "HSIPHASH CROSS-CHECK FAIL"; exit 1
fi
