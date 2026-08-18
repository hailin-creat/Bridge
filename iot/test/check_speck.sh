#!/bin/bash
set -e
cd "$(dirname "$0")/../.."
mkdir -p build
clang -O2 -I iot/runtime iot/test/speck_hosttest.c iot/runtime/speck.c -o build/speck_hosttest
./build/speck_hosttest > build/speck_c.txt
python3 iot/gen/speck_ref.py > build/speck_py.txt
if diff -u build/speck_c.txt build/speck_py.txt; then
  echo "SPECK CROSS-CHECK OK"
  exit 0
else
  echo "SPECK CROSS-CHECK FAIL"
  exit 1
fi
