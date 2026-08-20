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

**Tag = Half-SipHash** (32-bit-native keyed PRF over `off‖content`, replaces the
earlier `Speck(position) ⊕ FNV(content) ⊕ fold`). Numbers below are hsiphash;
the earlier Speck+FNV numbers are in parens for comparison.

### Static per-verify cost — `static_cost.py build/app.elf`
*(static counts are misleading for loop-based funcs; hsiphash_block's 172 is a
loop body executed ~(1+clen/4+4) times — the wall-clock/dynamic is the real
measure, see CoreMark below.)*
| component | instrs (hsiphash) | (was Speck+FNV) |
|---|---|---|
| `__bb_verify` (entry: LR→off→bsearch) | 11 | 11 |
| `ledger_bsearch` (~log N) | 29 | 29 |
| `verify_entry` (hsiphash call + compare) | 42 | 125 (incl FNV loop) |
| PRF (`hsiphash_block` / `speck_encrypt`) | 172 | 49 |
| **per verify (static, misleading)** | **254** | **214** |
| per call (`__cfi_call`+`__bb_verify_ret`) | 93 | 93 |

→ The PRF (`hsiphash_block`) is the dominant per-verify cost; it scales with
`clen` (~1 round per 4 content bytes + 4 finalization rounds). `__cfi_call` is a
memory read; `__bb_verify_ret` reuses the integrity tag (no 2nd PRF).

### CoreMark (EEMBC, 1000 iterations, 990 blocks, 55 calls)
- baseline **203 ms** → instrumented **7.88 s** → **~39× slowdown** (was ~50×).
- `crcfinal` 0xd340 matches baseline + `known_crc[3]` → semantics preserved.
- **~21% faster** than the Speck+FNV tag (9.95 s → 7.88 s). Less than the
  theoretical ~36% because the PRF is only part of per-verify (bsearch/entry are
  fixed overhead).

### Self-written benchmarks (wall-clock, min of 3; baselines startup-inflated → understated)
| bench | base_ms | inst_ms | slowdown | (was) |
|---|---|---|---|---|
| matmul | 25 | 50 | 2.0× | 2.4× |
| block_heavy | 25 | 56 | 2.2× | 1.9× |
| call_heavy | 25 | 89 | 3.6× | 10.4× (instrumented 261→89 ms, ~3× faster) |
| crc32 | 40 | 151 | 3.8× | 4.9× |
| filter | 28 | 211 | 7.5× | 5.9× |

All instrumented CRCs match baselines (correctness). The clearest hsiphash win is
**call_heavy** (instrumented 261→89 ms, ~3× faster) — its per-iter cost is
dominated by the PRF, so the hsiphash speedup shows directly.

## Run

```bash
bash runtime/scripts/build.sh                              # build the demo app.elf + ledger
python3 performance/measure/static_cost.py build/app.elf   # per-verify instr cost
bash performance/measure/run_perf.sh           # wall-clock ratio + sizes (self-written benches)

# CoreMark (separately):
cm=performance/benchmarks/coremark
RT="--target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -fno-exceptions -fno-rtti -I runtime/lib -I $cm -I $cm/qemu_port -DITERATIONS=1000"
clang $RT -nostdlib -fuse-ld=lld -T runtime/app/link.ld runtime/app/startup.s \
  $cm/core_main.c $cm/core_list_join.c $cm/core_matrix.c $cm/core_state.c $cm/core_util.c \
  $cm/qemu_port/core_portme.c $cm/qemu_port/ee_printf.c runtime/lib/semihost.c performance/benchmarks/stub.c -o build/cm_base.elf
clang $RT -nostdlib -fuse-ld=lld -T runtime/app/link.ld -fpass-plugin=build/pass/BridgePass.so runtime/app/startup.s \
  $cm/core_main.c $cm/core_list_join.c $cm/core_matrix.c $cm/core_state.c $cm/core_util.c \
  $cm/qemu_port/core_portme.c $cm/qemu_port/ee_printf.c runtime/lib/semihost.c runtime/lib/speck.c runtime/lib/ledger.c runtime/lib/fault.c -o build/cm_inst.elf
python3 runtime/gen/gen_ledger.py build/cm_inst.elf --bit 32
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
