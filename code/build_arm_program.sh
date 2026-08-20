#!/usr/bin/env bash
# Cross-compile + instrument + link a C program into an ARM Linux binary
# that carries BRIDGE runtime protection.
#
# Usage:
#   bash build_arm_program.sh <input.c> [output_path]
#
# Default output is /tmp/bridge_arm_program (or the path passed as 2nd arg).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTR_DIR="${ROOT}/bridge_instrument"

INPUT="${1:?usage: build_arm_program.sh <input.c> [output]}"
OUTPUT="${2:-/tmp/bridge_arm_program}"

# Toolchain
CLANG=clang-10
OPT=opt-10
ARM_GCC=aarch64-linux-gnu-gcc
ARM_OBJDUMP=aarch64-linux-gnu-objdump
SYSROOT=/usr/aarch64-linux-gnu

PASS_SO="${INSTR_DIR}/bridge_pass.so"
RUNTIME_C="${INSTR_DIR}/bridge_runtime.c"

# Ensure the pass .so is built.
if [[ ! -f "${PASS_SO}" ]]; then
    echo "[build] building bridge_pass.so"
    (cd "${INSTR_DIR}" && clang++ -shared -fno-rtti -fPIC \
        $(llvm-config-10 --cxxflags) \
        -o bridge_pass.so bridge_pass.cpp \
        $(llvm-config-10 --ldflags --libs core analysis ipo))
fi

# Ensure runtime.o is built.
RUNTIME_O="${INSTR_DIR}/bridge_runtime.o"
if [[ ! -f "${RUNTIME_O}" ]]; then
    echo "[build] building bridge_runtime.o"
    "${ARM_GCC}" -O0 -c "${RUNTIME_C}" -o "${RUNTIME_O}"
fi

TMP=$(mktemp -d)
trap "rm -rf ${TMP}" EXIT

BC="${TMP}/prog.bc"
BC_INSTR="${TMP}/prog_instr.bc"
OBJ_INSTR="${TMP}/prog_instr.o"

echo "[build] emit LLVM bitcode: ${BC}"
"${CLANG}" --target=aarch64-linux-gnu -march=armv8-a --sysroot="${SYSROOT}" -O0 -emit-llvm \
    -c "${INPUT}" -o "${BC}"

echo "[build] run bridge-instrument pass"
"${OPT}" -load "${PASS_SO}" -bridge-instrument "${BC}" -o "${BC_INSTR}"

echo "[build] compile instrumented bitcode to ARM object"
"${CLANG}" --target=aarch64-linux-gnu -march=armv8-a --sysroot="${SYSROOT}" -O0 -no-pie \
    -c "${BC_INSTR}" -o "${OBJ_INSTR}"

echo "[build] link with ARM gcc + bridge_runtime.o"
"${ARM_GCC}" -O2 -static "${OBJ_INSTR}" "${RUNTIME_O}" -o "${OUTPUT}"

echo "[build] done: ${OUTPUT}"
file "${OUTPUT}"
