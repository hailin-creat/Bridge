# BRIDGE Performance Measurement

Overhead of the BRIDGE basic-block integrity + backward-CFI mechanism on a
Cortex-M3 (QEMU `lm3s6965evb`). **The LR-based `__bb_verify` (no id arg) is the
fixed design** — see the commit log; an earlier id-arg design was elided by the
backend on non-trivial control flow.

## Methodology & caveat (read first)

QEMU is **not cycle-accurate** (TCG translation). DWT CYCCNT is not modeled
(returns 0) and QEMU's semihosting timers don't advance. So:

- **Faithful metric = static per-verify instruction count** (`static_cost.py`),
  QEMU-independent. On an in-order Cortex-M3, instructions ≈ cycles for
  non-memory-stall code.
- **Wall-clock ratio** (`run_perf.sh`) is a *rough* relative measure only; it is
  **understated** when the baseline is short (QEMU startup ~20-30 ms inflates
  the denominator). CoreMark's baseline (200 ms) is the most reliable wall-clock
  ratio; the self-written benchmarks' baselines are startup-inflated.
- For real cycle numbers: run on actual Cortex-M3 hardware (DWT CYCCNT) or a
  cycle-accurate simulator (gem5).

## Results (this machine, LLVM 18 / QEMU 8.2)

### Static per-verify cost (faithful) — `static_cost.py build/app.elf`
| component | instrs |
|---|---|
| `__bb_verify` (entry: read LR → off → bsearch call) | 11 |
| `ledger_bsearch` (binary search by off, ~log N) | 29 |
| `verify_entry` (integrity: FNV + Speck call + fold + compare) | 125 |
| `speck_encrypt` (27-round, called from verify_entry) | 49 |
| **per `__bb_verify` (entry + bsearch + verify_entry + speck)** | **~214 instrs** |
| per call (`__cfi_call` + `__bb_verify_ret`) | 93 instrs |

→ Per-block overhead is dominated by **Speck (49) + FNV (in verify_entry) + the
binary search (29)**. `__cfi_call` is a memory read (no Speck); `__bb_verify_ret`
reuses the integrity `prf` (no 2nd Speck).

### CoreMark (EEMBC, 1000 iterations, 990 blocks, 55 calls)
- baseline **200 ms** → instrumented **9.95 s** → **~50× slowdown** (wall-clock).
- `crcfinal` matches baseline and `known_crc[3]` (0xd340) → semantics preserved.
- `.text`: 18576 → 25480 bytes (**+6.9 KB**) instrumented.

### Self-written benchmarks (wall-clock, min of 3; baselines startup-inflated → understated)
| bench | base_ms | inst_ms | slowdown | note |
|---|---|---|---|---|
| matmul | 24 | 58 | 2.4× | compute-heavy, few blocks/iter (most reliable) |
| block_heavy | 25 | 48 | 1.9× | many small blocks (understated) |
| call_heavy | 25 | 261 | 10.4× | call-heavy (CFI); understated |
| crc32 | 41 | 202 | 4.9× | understated |
| filter | 27 | 160 | 5.9× | understated |

All instrumented CRCs match their baselines (correctness).

## Run

```bash
bash iot/build.sh                              # build the demo app.elf + ledger
python3 performance/measure/static_cost.py build/app.elf   # per-verify instr cost
bash performance/measure/run_perf.sh           # wall-clock ratio + sizes (self-written benches)

# CoreMark (separately):
cm=performance/benchmarks/coremark
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti -I iot/runtime -I $cm -I $cm/qemu_port -DITERATIONS=1000"
clang $RT -nostdlib -fuse-ld=lld -T iot/app/link.ld iot/app/startup.s \
  $cm/core_main.c $cm/core_list_join.c $cm/core_matrix.c $cm/core_state.c $cm/core_util.c \
  $cm/qemu_port/core_portme.c $cm/qemu_port/ee_printf.c iot/runtime/semihost.c performance/benchmarks/stub.c -o build/cm_base.elf
clang $RT -nostdlib -fuse-ld=lld -T iot/app/link.ld -fpass-plugin=build/pass/BridgePass.so iot/app/startup.s \
  $cm/core_main.c $cm/core_list_join.c $cm/core_matrix.c $cm/core_state.c $cm/core_util.c \
  $cm/qemu_port/core_portme.c $cm/qemu_port/ee_printf.c iot/runtime/semihost.c iot/runtime/speck.c iot/runtime/ledger.c iot/runtime/fault.c -o build/cm_inst.elf
python3 iot/gen/gen_ledger.py build/cm_inst.elf --bit 32
qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native -kernel build/cm_base.elf  # baseline
qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native -kernel build/cm_inst.elf  # instrumented
```

## What was found (and fixed) building this

The perf effort exposed a **real instrumentation bug**: the id-arg
`mov r0,#id` was elided by the backend at join/loop-header blocks, leaving
`__bb_verify` with a stale `r0`. The simple demo masked it (its control flow
didn't trigger elision). **Fix**: `__bb_verify` is now LR-based (no id arg) — it
derives the block offset from its own `LR` (`off = (lr & ~1) - text_base - 4`,
the `& ~1` clears the Cortex-M Thumb bit) and binary-searches `entries` (sorted
by off). All runtime helpers moved to `.cfi` so the pass doesn't instrument them
(was causing `__bb_verify ↔ verify_entry` infinite recursion). Verified: demo +
CoreMark + all benchmarks produce identical CRCs to baseline.
