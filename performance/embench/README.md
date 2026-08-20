# BRIDGE × Embench-IoT Overhead

Overhead of the BRIDGE basic-block integrity + musttail keyed-shadow backward
CFI on 19 Embench-IoT benchmarks (Cortex-M3, QEMU `lm3s6965evb`, LLVM 18,
`-O2`). Instrumented = BridgePass + hash-table ledger + hsiphash(off‖content)
forward verify + `__shadow_push`/musttail `__shadow_restore_*` backward CFI.

## How to reproduce

```bash
GSF=100 bash build.sh          # build 19 × {base, inst} ELFs (build/embench/)
N=3 bash measure.sh            # wall-clock, min of 3, → results/embench_results.csv
```

Layout: each Embench bench is compiled as-is (no source changes) with
`support/beebsc.c` + this port's `shim.c` (main driver + freestanding libc
string/stdio/ctype/stdlib shims + integer-only `sqrt`/`__aeabi_i2d`/
`__aeabi_d2iz` soft-float corner) + `aeabi_helpers.s` (`__aeabi_lmul`/
`uldivmod`/`ldivmod`/`mem*`, no armv7m compiler-rt on this host) +
`pgmspace.h` stub (qrduino) + a local `link.ld` (FLASH = real 256K; `.rodata`
+ `.ledger` in FLASH so 64K RAM fits benchmark data).

`shim.c` main() calls `initialise_benchmark → benchmark → verify_benchmark`,
prints `RES=`/`VERIFY=` via semihosting, then `sh_exit(0)` (wall-clock timing
= launch-to-exit, like CoreMark). `warm_caches()` is skipped (no cache in
QEMU).

## Methodology (read first)

- **QEMU wall-clock is not cycle-accurate** (TCG). The ratio is a rough
  relative measure.
- **GSF=100**: Embench's `GLOBAL_SCALE_FACTOR` scales each bench's workload
  (LSF×GSF iterations). At gsf=1 the bodies are 1–100 ms and get swamped by
  the ~24 ms QEMU startup; gsf=100 makes bodies dominate. The ratio is
  scale-invariant; gsf is Embench's own equalization knob.
- **Startup correction S = 24 ms** (measured: GSF=0 probe of crc32, base and
  inst both min-of-5 = 24 ms). `corrected = (inst−S)/(base−S)`; `raw` is the
  uncorrected ratio. Corrected matters for small-body benches (e.g.
  matmult-int: raw 11.09× → corrected 18.90×); for large bodies both agree
  (statemate 1.68× = 1.68×).
- **Correctness**: every bench passes `verify_benchmark` (VERIFY=1) and
  prints the same RES as its baseline — instrumentation preserves semantics,
  no false faults.

## Results (N=3 min, GSF=100, sorted by corrected ratio)

| bench | base_ms | inst_ms | raw | corrected | blocks |
|---|---|---|---|---|---|
| sglib-combined | 161 | 7119 | 44.22× | **51.79×** | 1492 |
| slre | 218 | 9608 | 44.07× | **49.40×** | 569 |
| wikisort | 69 | 2227 | 32.28× | **48.96×** | 1018 |
| qrduino | 124 | 4796 | 38.68× | **47.72×** | 788 |
| xgboost | 169 | 6503 | 38.48× | **44.68×** | 370 |
| ud | 155 | 5576 | 35.97× | **42.38×** | 448 |
| huffbench | 132 | 4107 | 31.11× | **37.81×** | 578 |
| nsichneu | 284 | 9577 | 33.72× | **36.74×** | 1122 |
| tarfind | 183 | 4105 | 22.43× | **25.67×** | 584 |
| aha-mont64 | 147 | 2449 | 16.66× | **19.72×** | 386 |
| matmult-int | 55 | 610 | 11.09× | **18.90×** | 383 |
| nettle-aes | 105 | 1413 | 13.46× | **17.15×** | 440 |
| edn | 129 | 1587 | 12.30× | **14.89×** | 408 |
| crc32 | 1852 | 19528 | 10.54× | **10.67×** | 365 |
| picojpeg | 470 | 4104 | 8.73× | **9.15×** | 1057 |
| md5sum | 428 | 3244 | 7.58× | **7.97×** | 380 |
| nettle-sha256 | 468 | 2302 | 4.92× | **5.13×** | 420 |
| depthconv | 591 | 1945 | 3.29× | **3.39×** | 379 |
| statemate | 9045 | 15224 | 1.68× | **1.68×** | 521 |

**Geometric mean: 18.2× (range 1.7× – 51.8×).** All 19 pass verify, all RES
match baseline.

### Reading the spread

Overhead is dominated by the per-block-entry hsiphash verify, which executes
once per *entering* of a block (so loop bodies pay per iteration) and scales
with block content length; the per-call shadow push/restore adds 2 MACs per
call.

- **Worst (~40–52×)**: tiny blocks + heavy calls/iteration-count —
  sglib-combined (AVL/list ops, 1492 blocks), slre (regex VM), wikisort
  (merge loops), qrduino, xgboost (tree predict), ud, huffbench, nsichneu.
- **Middle (~8–20×)**: crc32, md5sum, picojpeg, tarfind, matmult-int,
  nettle-aes, aha-mont64, edn.
- **Best (1.7–5×)**: statemate (giant code-motion state machine — few, large
  blocks; per-iteration verify amortizes), depthconv, nettle-sha256.

## Notes / port gotchas

- `GLOBAL_SCALE_FACTOR` must be defined (sconstruct injects it; default 1).
- Clang's resource dir has no libc headers on this host → stub headers in
  `include/` (string/stdlib/stdio/ctype/math/assert) + definitions in shim.c.
- No armv7m compiler-rt → `aeabi_helpers.s` (64-bit mul/div) + integer
  sqrt/i2d/d2iz for wikisort (statemate `#define float int`, ud is int-only,
  depthconv's float fields are unused).
- `.ledger` + `.rodata` moved to FLASH in the local link.ld to fit 64K RAM
  (picojpeg's .bss overflowed with an in-RAM ledger).
- Ledger hash table: 2048 slots suffices (max 1492 blocks); gen_ledger.py now
  errors instead of looping forever when exceeded (`--table` + 
  `-DBRIDGE_TABLE_SIZE` to raise).
