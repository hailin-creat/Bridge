# BRIDGE — Basic-Block Runtime Protection for IoT (LLVM + QEMU Cortex-M)

A port of the BRIDGE security mechanism (instruction-level integrity ledger +
backward-edge CFI, originally GDB-driven) to **basic-block granularity** on a
bare-metal ARM Cortex-M3 target, instrumented by an **LLVM pass** and run on
**QEMU**. The lightweight cipher **PRESENT** is replaced by the
software-oriented **Speck64/128**, and the tag is **32-bit**.

Design spec: `docs/superpowers/specs/2026-08-18-bridge-basic-block-iot-design.md`
Implementation plan: `docs/superpowers/plans/2026-08-18-bridge-basic-block-iot.md`

The original mechanism (`Ledger_cfi.py`, `Ledger_generate.py`) is untouched.

## How it works (two pillars, methods unchanged from the original)

1. **Block integrity ledger.** Offline, `gen_ledger.py` computes one tag per
   basic block: `tag = XORfold_32( Speck(counter+off) ^ FNV1a64(content) )`,
   where `off` is the block's entry offset and `content` is the block's real
   instruction bytes. The LLVM pass inserts `__bb_verify(id)` at each block
   entry; the runtime recomputes the tag from **live SRAM** and faults on
   mismatch — detecting code tampering.
2. **Backward-edge CFI (shadow return stack).** Around each call the pass
   inserts `__cfi_call(cont_id)` before and `__bb_verify_ret(cont_id)` after.
   `__cfi_call` pushes `ledger[cont_id].tag` (the precomputed stored tag — a
   memory read, no Speck); `__bb_verify_ret` pops and compares against the
   **already-computed integrity `tag`** (no extra cipher, no `LR` read). At
   n=32 the chance a *different* block's tag collides is ~blocks/2³² ≈ 0.

Backward CFI costs 0 extra Speck per call (the push is a memory read; the
return-side compare reuses the integrity `tag`). The cipher still runs at
runtime for the *integrity* pillar (pre-computing/embedding the position-PRF
would expose it and let an attacker forge integrity tags).

**Provisioning:** the ledger (magic, nblocks, key, counter, per-block entries)
is patched post-link into a reserved `.ledger` section of `app.elf` by
`gen_ledger.py`; the runtime reads it straight from SRAM at startup — no
`Ledger.txt`/`parameter.txt`, no semihosting file I/O.

## Dependencies (Ubuntu 24.04 / noble — LLVM 18)

```bash
sudo apt update
sudo apt install -y clang llvm llvm-dev lld cmake ninja-build qemu-system-arm
```
No Python packages needed (the generator uses the stdlib + the LLVM tools).

## Build & run

```bash
bash runtime/test/check_speck.sh     # Speck C<->Python cross-check (correctness gate)
bash runtime/scripts/build.sh                # build pass + runtime + app.elf (ledger embedded in .ledger)
bash runtime/scripts/run.sh clean            # clean run  -> all blocks verify, exit 0
bash runtime/scripts/run.sh attack           # tamper run -> BRIDGE FAULT, exit 1
```

Expected outputs:
- **clean**: `BRIDGE ledger loaded (embedded)` / `BRIDGE demo start` / `....` / `ok`, exit 0.
- **attack**: `ATTACK: flipped a code byte` / `BRIDGE FAULT id=... got=... exp=...`, exit 1.

## Sample app (`runtime/app/main.c`)

A small IoT-style program: a sensor-index → temperature lookup with branches
and a `noinline` helper call inside a loop — so both the integrity ledger and
the shadow-return-stack CFI are exercised.

## File map

```
runtime/
  pass/      CMakeLists.txt  BridgePass.cpp     # LLVM new-PM plugin (host .so)
  lib/       ledger.[ch] hsiphash.[ch] fault.c semihost.[ch] shadow_restore.s   # Cortex-M runtime
  app/       main.c  startup.s  link.ld          # sample app + vectors + linker
  gen/       gen_ledger.py  hsiphash_ref.py      # Python PRF ref + ledger generator
  test/      hsiphash_hosttest.c check_hsiphash.sh tiny.c
  scripts/   build.sh  run.sh
```

## Threat model & limitations

- **In scope:** runtime software attacks (code-byte modification, return-address
  overwrite) by an attacker who does **not** extract the embedded key. Integrity
  detects any tampered instrumented block at the next `__bb_verify`; backward CFI
  detects a return to a non-expected block (shadow-stack mismatch or imbalance).
- **Out of scope:** physical key extraction (key resides in SRAM/flash), tail
  calls / `longjmp` / exceptions, and attacks on the runtime functions or the
  SRAM ledger table (trusted — protecting them needs a TEE/hardware root). The
  integrity pillar's per-block online forgery bound is `1/2^32` (the 32-bit
  tag); backward CFI reuses the 32-bit tag (a different block collides with prob ~blocks/2³² ≈ 0).
- Built at `-O2`; the pass hooks the optimizer-last extension point so blocks
  are final (no unroll-induced duplication). `.text` is linked into SRAM so the
  write-tamper demo works under QEMU.

## Notes / known build specifics

- The pass uses `registerOptimizerLastEPCallback` (the
  `registerFullPipelineOptimizationLevelEPCallback` from the plan does not exist
  in LLVM 18).
- Semihosting exit codes use `SYS_EXIT_EXTENDED` (0x20); plain `SYS_EXIT` (0x18)
  always returned 1 on this QEMU.
- The ledger is **embedded**: `gen_ledger.py` patches the binary
  `struct bridge_image` (header + entries) into `app.elf`'s reserved `.ledger`
  section in place; the runtime reads it from SRAM via `g_ledger_img` (no file
  load). The non-zero `magic` initializer keeps `.ledger` PROGBITS so it lands
  in the ELF file and is loaded to SRAM by `qemu -kernel`.
