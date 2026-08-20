#!/usr/bin/env bash
# BRIDGE OTA-platform end-to-end demo (ARM/QEMU).
#
# Builds the ARM test program, starts the broker server, then drives
# the publisher CLI and device agent CLI through the full OTA workflow:
# publish → enroll → list → pull → accept → run. The recovered program
# is launched under qemu-arm-static with the BRIDGE instrumented runtime
# and its output is shown inline.
#
# All artifacts go to /tmp/bridge_ota_demo so the demo is self-contained
# and re-runnable. Cleans up the broker server on exit.

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BROKER_WS="/tmp/bridge_ota_demo/broker"
PUB_WS="/tmp/bridge_ota_demo/publisher"
DEV_WS="/tmp/bridge_ota_demo/device-dev-001"
PORT="${BRIDGE_PORT:-8443}"
HOST="127.0.0.1"
BROKER_URL="http://${HOST}:${PORT}"
PID="arm-hello"
VER=1

PYTHON="python3"

cleanup() {
    if [[ -n "${BROKER_PID:-}" ]] && kill -0 "${BROKER_PID}" 2>/dev/null; then
        echo
        echo "=== stopping broker (pid ${BROKER_PID}) ==="
        kill "${BROKER_PID}" 2>/dev/null
        wait "${BROKER_PID}" 2>/dev/null
    fi
}
trap cleanup EXIT

rm -rf /tmp/bridge_ota_demo

echo "=========================================================================="
echo " BRIDGE OTA-platform end-to-end demo (ARM/QEMU)"
echo "=========================================================================="

echo
echo "=== 0. building ARM test program ==="
bash "${ROOT}/build_arm_program.sh" "${ROOT}/tests/benchmark/corpus/prog_tiny/prog_tiny.c" \
    /tmp/bridge_ota_demo/bridge_arm_cfi 2>&1 | tail -3
ARM_ELF="/tmp/bridge_ota_demo/bridge_arm_cfi"

echo
echo "=== 1. starting broker server ==="
mkdir -p "${BROKER_WS}"
"${PYTHON}" "${ROOT}/broker_server.py" \
    --host "${HOST}" --port "${PORT}" --workspace "${BROKER_WS}" \
    > /tmp/bridge_ota_demo/broker.log 2>&1 &
BROKER_PID=$!
for _ in $(seq 1 20); do
    if curl -sf "${BROKER_URL}/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done
if ! curl -sf "${BROKER_URL}/healthz" >/dev/null 2>&1; then
    echo "broker failed to start — see /tmp/bridge_ota_demo/broker.log" >&2
    exit 1
fi
echo "broker up at ${BROKER_URL}"

echo
echo "=== 2. publisher: init + upload ==="
"${PYTHON}" "${ROOT}/publisher_cli.py" --workspace "${PUB_WS}" \
    init --broker "${BROKER_URL}" --pid "${PID}" \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"
echo
"${PYTHON}" "${ROOT}/publisher_cli.py" --workspace "${PUB_WS}" \
    upload --broker "${BROKER_URL}" --pid "${PID}" --ver "${VER}" \
    --elf "${ARM_ELF}" \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"

echo
echo "=== 3. device: enroll ==="
"${PYTHON}" "${ROOT}/device_agent.py" --workspace "${DEV_WS}" \
    enroll --broker "${BROKER_URL}" --id dev-001 \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"

echo
echo "=== 4. device: list ==="
"${PYTHON}" "${ROOT}/device_agent.py" --workspace "${DEV_WS}" \
    list --broker "${BROKER_URL}" \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"

echo
echo "=== 5. device: pull ==="
"${PYTHON}" "${ROOT}/device_agent.py" --workspace "${DEV_WS}" \
    pull --broker "${BROKER_URL}" "${PID}" "${VER}" \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"

echo
echo "=== 6. device: accept ==="
"${PYTHON}" "${ROOT}/device_agent.py" --workspace "${DEV_WS}" \
    accept "${PID}" "${VER}" \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"

echo
echo "=== 7. device: run (under QEMU with instrumented runtime) ==="
"${PYTHON}" "${ROOT}/device_agent.py" --workspace "${DEV_WS}" \
    run "${PID}" "${VER}" \
    2>&1 | grep -v CryptographyDeprecation | grep -v "from cryptography"

echo
echo "=========================================================================="
echo " OTA-platform demo complete."
echo "=========================================================================="
echo " broker state:    ${BROKER_WS}"
echo " publisher state: ${PUB_WS}"
echo " device state:    ${DEV_WS}"
echo " broker log:      /tmp/bridge_ota_demo/broker.log"
