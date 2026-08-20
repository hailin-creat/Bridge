# BRIDGE — Basic-Block-Level Runtime Protection for IoT (LLVM + QEMU Cortex-M)

**Date:** 2026-08-18
**Status:** Design (pending review)
**Scope:** Core — LLVM instrumentation pass + C runtime + sample IoT app + one code-tamper attack demo.

---

## 1. Background: the existing BRIDGE mechanism

The repository ships two Python files implementing an instruction-level runtime protection mechanism with two pillars:

1. **Instruction integrity ledger** (`Ledger_generate.py`): for each instruction at offset `o` (relative to `.text` base) with machine-code bytes `m`, compute
   `tag = XORfold_n( PRESENT(counter + o, key) ⊕ m )`
   using the PRESENT lightweight cipher (64-bit block, 31 rounds, 64-bit effective key). Tags are written to `Ledger.txt` (`tag (offset)` entries joined by `%`); key + counter go to `parameter.txt`.
2. **Runtime verification** (`Ledger_cfi.py`, GDB-driven): single-steps every instruction, recomputes the tag from *live memory at the PC*, and faults on mismatch (forward/integrity). Plus **backward-edge CFI**: on `call` push `PRESENT(return_addr)` onto a shadow stack; on `ret` compare the popped value against `PRESENT(actual return target)`.

## 2. Goals & non-goals

**Goals**
- Port the *ideas and methods* of BRIDGE to an IoT target, at **basic-block granularity** (instruction-level per-step overhead is too high for IoT).
- Instrumentation via an **LLVM pass** (replacing GDB single-stepping), run on **QEMU simulating an ARM Cortex-M MCU**.
- Keep the method identical: offline-generate → runtime-load → recompute-from-live-memory → compare; shadow return stack for backward CFI; `tag = XORfold_n(cipher(counter+offset) ⊕ content)`.
- Minimize runtime overhead → replace PRESENT with a software-optimized cipher.

**Non-goals (Core scope)**
- ROP attack demo and detailed performance measurement (deferred).
- Full system-mode Linux IoT gateway (deferred).
- Physical key-extraction resistance (out of scope — same threat-model boundary as the original).

## 3. Decisions (locked)

| Axis | Choice | Rationale |
|---|---|---|
| Target | ARM Cortex-M3 bare-metal, `qemu-system-arm -M lm3s6965evb` | Authentic IoT MCU; `-kernel` loads ELF, sets SP/PC from vector table; semihosting for I/O. |
| Toolchain | `clang --target=armv7m-none-eabi -mcpu=cortex-m3`, freestanding (`-nostdlib -ffreestanding`), `-fuse-ld=lld` | No newlib/sysroot dependency; fully clang+lld. |
| Pass plugin | LLVM new-PM out-of-tree plugin, loaded via `clang -fpass-plugin=BridgePass.so` | Builds against apt LLVM 18; runs in the clang pipeline. |
| **Cipher** | **Speck64/128** (replaces PRESENT) | Software-oriented ARX block cipher, 32-bit-word ops native on Cortex-M3, no S-box/tables, constant-time; 64-bit output keeps the XOR-fold pipeline identical; ~10× faster than PRESENT in software. |
| Provisioning | **Embedded** — `gen_ledger.py` post-link patches key/counter/entries into a reserved `.ledger` section of `app.elf`; runtime reads it from SRAM (zero startup file I/O, self-contained firmware) | Replaces the original's `parameter.txt`/`Ledger.txt` host-file load; no semihosting file opens. |
| Memory layout | Vector table at `0x0`; `.text` + data + stack in SRAM at `0x20000000` (64 KB) | SRAM is writable in QEMU → enables the runtime byte-corruption attack demo; code executes from SRAM on Cortex-M. |
| Content hash | FNV-1a-64 over the block's real instruction bytes | Cheap, order-dependent, no deps. |
| Tag width | 32-bit default, parameterizable via `--bit` | Per-block integrity ~2⁻³² online forgery bound. Backward CFI reuses this same n-bit tag (a *different* block collides with prob ~blocks/2ⁿ; at n=32 ≈ 0, practically perfect). |

### 3.1 Why the cipher must run at runtime (security constraint)

`tag_i = XORfold_n( prf_i ⊕ hash(code_i) )` where `prf_i = cipher(counter + off_i, key)`. An attacker who tampers `code_i` must know `prf_i` to forge a matching tag; `prf_i`'s secrecy comes from the key. **Pre-computing and embedding `prf_i` into the image would expose it** → attacker can forge tags → integrity breaks. Therefore the cipher **cannot** be removed from the runtime path; the only valid optimization is choosing a faster cipher. This rules out the "precompute the position-PRF" shortcut and motivates Speck over PRESENT.

## 4. Fidelity mapping (instruction → basic block)

| Original (per-instruction) | New (per-block) |
|---|---|
| instruction offset `o` | block entry offset `off_i` (address of the `__bb_verify(i)` call) |
| machine-code bytes `m` (≤8 bytes) | 64-bit FNV-1a hash of the block's real instruction bytes |
| `tag = XORfold_n(PRESENT(counter+o,key) ⊕ m)` | `tag = XORfold_n(Speck(counter+off_i,key) ⊕ hash)` |
| GDB `si` steps each insn, recomputes from live memory | LLVM pass inserts `__bb_verify(i)` at each block entry; runtime recomputes from live memory |
| shadow stack of `PRESENT(return_addr)`, checked at `ret` | shadow stack of `ledger[cont].tag`: pushed at call (`__cfi_call`, a memory read — 0 Speck/call), checked at the return-target logical block (`__bb_verify_ret` right after the call, reusing the integrity-computed `tag`) — block-grained, no block splitting |

## 5. Architecture & components

```
BRIDGE/
  Ledger_cfi.py  Ledger_generate.py          # original, untouched
  runtime/
    pass/      CMakeLists.txt  BridgePass.cpp   # LLVM new-PM plugin (host x86-64 .so)
    runtime/   speck.[ch] ledger.[ch] semihost.[ch] fault.[ch]  # Cortex-M C runtime
    app/       main.c  startup.s  link.ld     # sample IoT app + vector table + linker script
    gen/       gen_ledger.py                   # block-grained ledger generator (port of Ledger_generate.py)
    test/      speck_hosttest.c                # host build: C Speck vs Python Speck equivalence
    build.sh   run.sh
```

## 6. Data model

### Ledger entry (one per instrumented basic block), loaded into SRAM at startup
```c
struct ledger_entry {
    uint32_t off;    // block entry offset = address of the __bb_verify(i) call, relative to .text base
                     //   also the backward-CFI return-target identity: for return-target blocks, the return
                     //   address (LR) equals text_base + off, so the runtime can compare cipher(off) to the pushed value
    uint16_t clen;   // #bytes of real code in the block (after the 4-byte __bb_verify call, up to the next __bb_verify call or function end)
    uint32_t tag;    // XORfold_n(Speck(counter+off) ⊕ FNV1a64(content)); default n=32 (8-hex-digit tag)
};
```
- Indexed by block id `i` (dense, 0..N-1). `VERIFY_CALL_SZ = 4` (Thumb-2 `bl` to `__bb_verify`).
- Key (128-bit) + counter (64-bit) + nblocks + entries all live in the **embedded `struct bridge_image`** in the `.ledger` section (see §8.2), patched post-link.
- `text_base` = linker symbol `__text_start__` = `.text` section virtual address.

### Ledger image (embedded, binary; layout matches runtime `struct bridge_image`)
- Header (32 bytes): `magic(4) nblocks(4) counter(8) key[4](16)` — `struct.pack("<IIQ4I", ...)`.
- Entries (12 bytes each): `off(4) clen(2) pad(2) tag(4)` — `struct.pack("<IHHI", off, clen, 0, tag)`.
- Patched in place into the `.ledger` section's file offset by `gen_ledger.py`; capacity `BRIDGE_N_MAX=256` entries reserved at link time.

## 7. The LLVM pass (`BridgePass`)

New-PM plugin (`PassPluginLibraryInfo`). Registered via `registerOptimizerLastEPCallback` to run a `PassManager<Function>` over each function. Two responsibilities.

### 7.1 Skip-list (prevent self-verification recursion)
Do not instrument: functions whose names match `__bb_verify`, `__bb_verify_ret`, `__cfi_call`, `cfi_fault`, `speck_*`, `sh_*` (semihosting wrappers), and any function placed in section `.text.cfi` (the runtime is compiled with `__attribute__((section(".text.cfi")))`). Startup assembly is not IR, so it is never instrumented.

### 7.2 Integrity instrumentation
Assign each instrumented logical block a monotonic global id `i`. At each IR basic block's first instruction, insert `call void @__bb_verify(i32 i)` — except return-target logical blocks (the verify call inserted right after a call), which use `call void @__bb_verify_ret(i32 i)` (see §7.3). The id is materialized as `mov r0,#i; bl __bb_verify[_ret]` (constant immediately before the call — not CSE-able since each `i` is unique, and the call is a use of `r0`). This stays adjacent and parseable by the offline generator.

### 7.3 Backward-CFI instrumentation (LR-clobber-safe, no-split design)
ARM `bl` writes the return address into `LR`; a naive "call `__cfi_ret()` before `ret` to read `LR`" fails because that very `bl __cfi_ret` overwrites `LR`, and `pop {pc}` returns hold the target on the stack, not in `LR`. The design therefore **folds the return check into a verify call inserted right after each call**, so no runtime code ever reads `LR` — and it needs no `SplitBlock`.

For each plain `call` (direct or indirect; **not** tail calls; `-fno-exceptions` so no `invoke`/`callbr`):
1. Assign a fresh block id `cont_id` for the return-target logical block. Insert `call @__cfi_call(i32 cont_id)` **immediately before** the call. `__cfi_call` pushes `ledger[cont_id].tag` — the **precomputed, stored tag** of the expected return-target block — onto the shadow stack. This is a **memory read, no Speck**.
2. Insert `call @__bb_verify_ret(i32 cont_id)` **immediately after** the call, in the same IR basic block (no splitting). The generator delineates logical blocks by `__bb_verify*` call sites, so this after-call verify call begins the return-target logical block; being the instruction right after the call, the return address `LR == text_base + off_cont` (the runtime does not read `LR` — it uses `cont_id`). The integrity half of `__bb_verify_ret` computes the block's `tag` (Speck + hash + fold — needed for integrity anyway); the CFI half pops the shadow stack and compares that **already-computed `tag`** to the popped value. So backward CFI costs **0 extra Speck per call** — the push is a memory read and the return-side compare reuses the integrity `tag`.

**Security:** the popped value is the expected return-target block's stored tag (`ledger[cont].tag`); the comparison uses the `tag` recomputed from live memory for the block actually landed in. If control returns to the expected block (untampered), these are equal. If an attacker redirects the return to a *different* logical block `g` (whose own `__bb_verify_ret(g)` runs), it pops `ledger[cont].tag` but recomputes `ledger[g].tag` → mismatch → fault, unless a 2ⁿ-bit tag collision (`ledger[g].tag == ledger[cont].tag`); at n=32 the probability any block collides is ~blocks/2³² ≈ 0, so practically perfect. (An earlier variant pushed the full 64-bit `prf` for a strictly zero-collision check at the cost of 1 Speck/call; the tag variant — chosen at n=32 — trades that for 0 cipher/call.) If the attacker returns to a point with no `__bb_verify_ret` (e.g., a mid-instruction ROP gadget), no pop occurs → the shadow stack is unbalanced and a later legitimate `__bb_verify_ret` faults on the stale pushed value (and/or the depth check fires). This preserves the original's "shadow stack of `cipher(return target)`, compared against the actual return target" method, block-grained, with no `LR` reads and no `__cfi_ret` function.

**Reinforcement:** the `__cfi_call(cont_idx)` immediate and the `__bb_verify_ret(cont_idx)` immediate are part of their blocks' hashed content, so tampering either CFI immediate is caught by the integrity check.

Limitation: tail calls / `longjmp` / exceptions / non-returning calls are out of scope (same boundary as the original GDB version; a non-returning call leaves the shadow stack unbalanced, detectable at exit).

## 8. Runtime (C, Cortex-M, freestanding)

### 8.1 `speck.c` — Speck64/128
Faithful C port (32-bit words, α=8, β=3, 27 rounds, 128-bit key). The key is a full 128-bit (4×`uint32_t`); the block is 64-bit (2×`uint32_t`). Plaintext = `(counter + off_i) mod 2^64` as two little-endian 32-bit words; output 64-bit. **Validated against the published Speck64/128 test vectors** (see §11) before any QEMU run. A 256-entry (or full) round-key table is precomputed once at startup from the loaded key, so per-block `Speck` is a tight 27-round loop over `uint32_t` (`ROR`/`ROL`/`+`/`^`), no S-box, no tables, constant-time.

### 8.2 `ledger.c`
- `verify_block(uint32_t i)` → returns the computed `tag` (shared by integrity and CFI):
  1. `e = ledger[i]`; `cstart = text_base + e.off + 4`.
  2. `h = FNV1a64((const uint8_t*)cstart, e.clen)`.
  3. `prf = Speck(counter + e.off, key)`.
  4. `tag = XORfold_n(prf ^ h, n)`.
  5. if `tag != e.tag` → `cfi_fault(i, tag, e.tag)` (integrity).
  6. `return tag`.
- `__bb_verify(uint32_t i)` — integrity only: `(void)verify_block(i);`
- `__bb_verify_ret(uint32_t i)` — integrity (step 1–6, which already computed `tag`) **then** backward-CFI pop, **reusing that `tag`** (no extra cipher):
  7. `expected = shadow_pop()`; if `tag != expected` → `cfi_fault(i, tag, expected)`. `expected` is `ledger[cont].tag` (pushed at the call); at n=32 the probability a *different* block's tag collides is ~blocks/2³² ≈ 0.
- `__cfi_call(uint32_t cont_idx)` — backward-CFI push: `shadow_push(ledger[cont_idx].tag)` — a **memory read, no Speck**.
- Shadow stack: `uint32_t shadow[SHADOW_DEPTH]` (e.g., 64) in `.bss`; `uint16_t depth`; push/pop with depth check (under/overflow → `cfi_fault`).
- None of `__bb_verify`/`__bb_verify_ret`/`__cfi_call` read `LR`; all inputs come from the passed `i` and the loaded globals.

### 8.3 `semihost.c`
`bkpt 0xAB` semihosting wrappers: `sh_write0(s)`, `sh_exit(code)`. Used **only for console output and exit** — the ledger is embedded (§6), so there is **no file open/read at startup**. (`sh_open`/`sh_read` remain in the source but are unused by `bridge_init`.)

### 8.4 `fault.c`
`cfi_fault(...)`: semihosting-prints `BRIDGE FAULT: block i (expected X got Y)`, then `sh_exit(1)` (or trap+spin).

### 8.5 Startup & memory (`app/startup.s`, `app/link.ld`)
- Vector table at `0x0`: initial SP (top of SRAM), reset handler → `Reset_Handler`.
- `Reset_Handler`: copy `.data` to SRAM, zero `.bss`, call runtime init (load ledger/parameter), call `main`, then `sh_exit`.
- `link.ld`: `.vectors` @0x0; `.text`, `.text.cfi`, `.data`, `.bss` @0x20000000; stack top = 0x20010000.

## 9. Generator (`gen/gen_ledger.py`)

Port of `Ledger_generate.py` to basic-block granularity. **Stdlib only** + `llvm-objdump -d` (disassembly, like the original's `objdump -d`) and `llvm-readelf -S/-h` (entry + `.text` bounds; replaces `lief`). Steps:
1. Parse `.text` start/size from `llvm-readelf -S`; `text_base` = `.text` address (== `__text_start__`).
2. Disassemble `llvm-objdump -d`; locate `bl __bb_verify` **and** `bl __bb_verify_ret` call sites (both are 4-byte `bl`/`blx`); parse the immediately-preceding `mov{s,} r0, #i` / `movw r0, #i` to read the block id `i` (robust to block reordering). Assert each verify call is 4 bytes. (For this small SRAM image all targets are within `bl` range, so no far-call veneers are expected; if one appears, fall back to matching by the `__bb_verify*` symbol address.)
3. For each block `i`: `off_i` = offset of the `__bb_verify(i)` call (− `text_base`); content = bytes from `off_i+4` to the next `__bb_verify` call (or function end); `clen_i` = content length; `hash_i` = FNV-1a-64(content); `prf_i` = `Speck(counter + off_i, key)`; `tag_i` = `XORfold_n(prf_i ^ hash_i, n)`.
4. Generate a random 128-bit key + 64-bit counter; build the binary `struct bridge_image` (header + per-block entries).
5. Patch the image in place into the `.ledger` section of `app.elf` (at its file offset).
- `gen_ledger.py` contains the **reference Speck64/128 in Python** (same constants) so the generator's tags are byte-identical to the runtime's.

## 10. Sample app & attack demo

### 10.1 `app/main.c`
A small IoT-flavored program: a sensor-index → temperature lookup with branches and a call to a helper (exercises both pillars; ~10–20 instrumented blocks). Clean run: prints `OK off=X tag=Y` per block and `CFI RET ok (depth=d)` at each return-target block, then exits via semihosting with code 0.

### 10.2 Code-tamper attack (the one attack demo, Core scope)
Build variant compiled with `-DATTACK`: before a chosen block runs, a deliberately-inserted snippet flips one byte of that block's `.text` in SRAM. `__bb_verify` recomputes a mismatched hash → `cfi_fault` prints `BRIDGE FAULT: block i (expected X got Y)` and exits non-zero. Two QEMU invocations demonstrate:
- **clean** → all `OK`, exit 0;
- **tamper** → `BRIDGE FAULT`, exit 1.

## 11. Build, run, and correctness pipeline

```
pass:    cmake -S runtime/pass -B build/pass -G Ninja && cmake --build build/pass   # -> BridgePass.so (host)
runtime: clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -c runtime/lib/*.c
app+link: clang --target=armv7m-none-eabi -mcpu=cortex-m3 -O2 -ffreestanding -nostdlib \
          -fpass-plugin=build/pass/BridgePass.so -fuse-ld=lld -T runtime/app/link.ld \
          runtime/app/startup.s runtime/app/main.c runtime/lib/*.o -o app.elf
ledger:  python3 runtime/gen/gen_ledger.py app.elf --bit 32         # patches .ledger section in app.elf (embedded)
run:     qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native -kernel app.elf
```

### Correctness gate (critical — must pass before any QEMU run)
Host build `runtime/test/speck_hosttest.c`: feeds identical `(key, counter, offset)` triples to the C `Speck` (compiled for host x86-64) and to the Python reference in `gen_ledger.py`, asserts byte-identical 64-bit outputs; additionally validates both against the published Speck64/128 test vectors. **A tag mismatch at runtime would otherwise fail silently; this test removes that entire class of failures.**

### End-to-end verification
- Clean run prints `OK`/`CFI RET ok` and exits 0.
- Tamper run prints `BRIDGE FAULT` and exits 1.
- A no-instrumentation baseline build confirms the app runs normally without BRIDGE.

## 12. Threat model & limitations

- **In scope:** runtime software attacks by an attacker who can modify code bytes and/or overwrite return addresses but does **not** extract the embedded key (e.g., remote exploit, buffer overflow). Integrity: modifying any instrumented block's bytes (incl. CFI immediates) is detected at the next `__bb_verify`/`__bb_verify_ret`. Backward CFI: a return to a non-expected target is detected at the return-target block's `__bb_verify_ret` (popped value ≠ expected) or via shadow-stack imbalance.
- **Out of scope:** physical key extraction (key resides in SRAM/flash), tail calls / `longjmp` / exceptions, attacks on the runtime functions themselves (`.text.cfi`) or the ledger table in SRAM (these are trusted — protecting them needs a TEE/hardware root, future work), and the inherent `1/2^n` per-block forgery probability bounded by the chosen tag width `n`.
- **Tag-width note:** the default `n=32` gives a ~2⁻³² per-block online forgery bound (strong); Speck's role is to make `prf_i` unpredictable per block so the tag cannot be precomputed without the key. Both pillars are n-bit-bounded: integrity by the online forgery bound, backward CFI by the cross-block tag-collision probability (~blocks/2ⁿ, ≈ 0 at n=32). Lowering `n` trades SRAM/runtime for weaker per-block guarantees; raising it beyond 32 gives diminishing returns against the SRAM cost.

## 13. Future work (out of Core scope)
- ROP attack demo + instrumentation-overhead measurement (block-level vs original instruction-level).
- (Done) Embedded ledger: the key/counter/ledger are patched into a reserved `.ledger` section post-link; the runtime reads from SRAM with zero startup file I/O.
- Protect `.text.cfi` and the SRAM ledger (memory protection unit regions) to narrow the trusted computing base.
- ARM Linux user-mode target (`qemu-arm`) as a faster iteration path.
