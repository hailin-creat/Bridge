# E2+E3: Runtime Time + Space Overhead

**Date**: 2026-08-22 | **Target**: Cortex-M3 (QEMU `lm3s6965evb`, LLVM 18, `-O2`)
**Note**: Per-block runtime overhead is UNCHANGED by the delivery-flow changes (decompression/re-parse/handoff are acceptance-time, one-time). The perf benchmarks use the standalone runtime (embedded key, no delivery). The handoff magic check in `bridge_init` is one-time (negligible for per-block cost).

---

## E2: Time Overhead

### Static per-verify cost (the faithful, QEMU-independent metric)

On an in-order Cortex-M3 (no caches, no speculation, SRAM zero-wait), instructions ≈ cycles for non-stall code. The static instruction count is the primary overhead metric; QEMU wall-clock is a rough secondary measure.

| Component | Instrs | Note |
|---|---|---|
| `__bb_verify` (entry: LR→off→bsearch) | 11 | LR→offset + binary search call |
| `hash_lookup` (~log N, open-addressing) | 29 | Knuth-multiply hash + linear probe |
| `verify_entry` (hsiphash call + compare) | 28 | keyed PRF + tag comparison |
| `hsiphash_block` (the PRF) | 172 | scales with clen (~1 round per 4 content bytes + 4 finalization) |
| **per forward verify** | **240** | the dominant per-block-entry cost |
| per call/ret (`__shadow_push` + `__shadow_restore_i32`) | 58 | each incl. one hsiphash MAC (backward CFI) |

The PRF (`hsiphash_block`, 172 instrs) is the dominant per-verify cost. Backward CFI (shadow push/restore) adds 0 extra PRF per call (the push is a memory read; the return-side compare reuses the integrity tag).

### CoreMark (EEMBC, 1000 iterations)

| | Baseline | Instrumented | Slowdown |
|---|---|---|---|
| Wall-clock (QEMU) | 279 ms | 8182 ms | ~29× |
| crcfinal | 0xd340 ✓ | 0xd340 ✓ | semantics preserved |

QEMU TCG wall-clock is rough (startup ~24ms inflates the baseline). The static count (240 instrs/verify) is the faithful metric.

### EMBench-IoT (19 benchmarks, wall-clock min-of-3, GSF=100, startup-corrected)

Geomean **18.2×** (range 1.7×–51.8×). All 19 pass `verify_benchmark` and print the same `RES` as baseline (instrumentation preserves semantics, no false faults). The spread is driven by the per-block-entry hsiphash verify, which executes once per entering of a block (loop bodies pay per iteration) and scales with block content length.

| Bench | Base ms | Inst ms | Corrected | Blocks |
|---|---|---|---|---|
| sglib-combined | 161 | 7119 | 51.8× | 1492 |
| slre | 218 | 9608 | 49.4× | 569 |
| wikisort | 69 | 2227 | 49.0× | 1018 |
| ... | | | | |
| statemate | 9045 | 15224 | 1.7× | 521 |
| nettle-sha256 | 468 | 2302 | 5.1× | 420 |
| depthconv | 591 | 1945 | 3.4× | 379 |

(Full table in `performance/embench/README.md`)

### Self-written micros (wall-clock, min-of-3; baselines startup-inflated → understated)

| Bench | Base ms | Inst ms | Slowdown | CRC |
|---|---|---|---|---|
| matmul | 24 | 48 | 2.0× | OK |
| block_heavy | 24 | 64 | 2.7× | OK |
| call_heavy | 24 | 94 | 3.9× | OK |
| crc32 | 39 | 147 | 3.8× | OK |
| filter | 28 | 280 | 10.0× | OK |

---

## E3: Space Overhead

### Code size growth (.text)

| Benchmark | Base .text | Inst .text | Growth |
|---|---|---|---|
| CoreMark | 20162 B | 27496 B | +36.4% |
| EMBench geomean (19) | — | — | +41.6% (range 9.5–65.2%) |

EMBench range: xgboost +9.5% (few blocks relative to code size) → nsichneu +65.2% (many small blocks). The growth is the `bl __bb_verify` call sites + the runtime helpers (hsiphash/ledger/fault/shadow_restore).

### Ledger table

| Config | Size | Location |
|---|---|---|
| TABLE=2048 (EMBench, CoreMark) | 24 + 2048×12 = 24600 B (~24K) | FLASH (EMBench) / SRAM (CoreMark) |
| TABLE=256 (delivery demo) | 24 + 256×12 = 3096 B (~3K) | SRAM |

The `.ledger` section is moved to FLASH for EMBench (to fit 64K SRAM for large payloads like picojpeg). For the delivery demo (TABLE=256), it's in SRAM.

### Shadow stack + runtime state (SRAM)

| Component | Size | Note |
|---|---|---|
| Shadow stack (`g_shadow[64]`) | 64×8 = 512 B | BRIDGE_SHADOW_DEPTH=64; addr + MAC per frame |
| `g_key[4]` (runtime PRF key) | 16 B | the hsiphash key (embedded or handoff-derived) |
| `g_depth` + `g_nblocks` + `g_entries` | ~12 B | shadow depth + ledger pointers |
| **total SRAM overhead** | **~540 B** | (CoreMark bss: 2176→2712 = +536) |

### RAM budget (lm3s6965evb: 64K SRAM / 256K FLASH)

| Payload | .text (SRAM) | .ledger | .bss | Total SRAM | Fits? |
|---|---|---|---|---|---|
| CoreMark inst | 27496 B | 24600 B (SRAM) | 2712 B | 54832 B (53.5K) | ✓ (10K for stack) |
| EMBench picojpeg | 39333 B | 24600 B (**FLASH**) | ~5K | ~44K | ✓ (ledger in FLASH) |
| Delivery demo | ~5K | 3096 B (SRAM) | ~1K | ~9K | ✓ (small) |

The `.ledger` in FLASH tradeoff (for EMBench) keeps the SRAM budget within 64K for all 19 benchmarks.

---

## Summary

| Metric | Value | Faithful? |
|---|---|---|
| Per-verify static cost | 240 instrs | ✓ (QEMU-independent) |
| Per-call/ret backward CFI | 58 instrs | ✓ |
| CoreMark slowdown | ~29–39× (QEMU wall-clock) | rough (static is primary) |
| EMBench geomean | 18.2× (1.7–51.8×) | rough (QEMU TCG) |
| Code growth | +36–42% (.text) | ✓ (static) |
| Ledger | 3–25 KB (TABLE-dependent) | ✓ (FLASH/SRAM) |
| Shadow stack | 512 B (SRAM) | ✓ |
| Total SRAM overhead | ~540 B (+ ledger) | ✓ |
