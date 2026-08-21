# BRIDGE Decompression Recovery Transform — Implementation Plan (Plan 1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a real decompression recovery transform to BRIDGE's delivery (Broker compresses the delivered payload; the device decompresses it at acceptance) so that the delivered artifact (`P_cz`) and the executed object (`P_exec`) are genuinely different objects — the foundation the E1 attack suite (Plan 2) targets.

**Architecture:** A minimal byte-exact LZSS codec (Python compress on the Broker, C decompress on the device), mirroring the repo's existing Python↔C crypto interop pattern. Broker commits `H_P` over the *compressed* `P_cz` (verifies the delivered package); the ledger `L_i` remains over the *decompressed* `P_exec` (binds the executed object). The device decompresses in-place within the 48K P region (memmove `P_cz` to the end, decompress forward to `APP_BASE`), stashing `L` in a device-`.bss` buffer so decompression cannot clobber it, then installs `L` + the derived `K_rt` and jumps.

**Tech Stack:** Python 3 (stdlib only), C (Cortex-M3 / clang `--target=armv7m-none-eabi -O2`, also host-buildable for interop tests), QEMU `lm3s6965evb`, LLVM 18.

**Spec:** `docs/superpowers/specs/2026-08-21-bridge-e1-security-effectiveness-design.md` (§3 test substrate, §4 A1, §8.1).

**Scope:** Plan 1 = decompression transform only. Plan 2 (attack harness A1–A4) and Plan 3 (TUF/SUIT comparison frontends) are follow-on plans — their details depend on Plan 1's interfaces landing first.

## Global Constraints

- Target: Cortex-M3, QEMU `lm3s6965evb`, LLVM 18, `-O2`, freestanding, `-fno-exceptions -fno-rtti`.
- P region: `0x20000000–0x2000BFFF` (48K, `APP_BASE=0x20000000`, `APP_CAP=0xC000`); device firmware RAM `0x2000C000–0x2000FFFF` (16K). Decompression must stay within the P region (device RAM is in use by the accepting firmware).
- Payload size constraint: `len(P_exec) + len(P_cz) ≤ 48K` (in-place-from-end trick needs this). Holds for the demo payload (~5K) and small EMBench programs; large payloads (e.g. picojpeg) are out of scope for the security experiment.
- Byte-exact interop: `C_decompress(Python_compress(x)) == x` for all test inputs.
- Standalone runtime path (`runtime/scripts/run.sh`, perf benchmarks) is UNAFFECTED — it uses embedded keys and flat (uncompressed) images. Only the delivery flow (`broker.py` + `fw_main.c`) gains compression.
- Tests are the repo's custom runner style (`if __name__=="__main__"` loops `test_*` functions) and host-compiled C tests (the `test_crypto.c` / `test_mc.c` pattern).

## File Structure

- **Create `delivery/codec/lzss/lzss.py`** — Python LZSS `compress(data)->bytes` (Broker) + `decompress(data)->bytes` (reference/self-roundtrip test). Pure stdlib.
- **Create `delivery/codec/lzss/lzss.h`** — `size_t lzss_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);` (returns output length; `SIZE_MAX` on error).
- **Create `delivery/codec/lzss/lzss.c`** — C LZSS decompressor (device + host-buildable).
- **Create `delivery/codec/lzss/lzss_host.c`** — host test driver: reads hex `{src}` from argv, calls `lzss_decompress`, prints hex `{dst}` + len. Used by the Python interop test.
- **Create `delivery/codec/lzss/test_lzss.py`** — Python self-roundtrip + cross-impl interop (Python compress → C host decompress → original).
- **Modify `delivery/framework/broker.py`** `cmd_deliver` — compress `P→P_cz`, add manifest `"comp":"lzss"`, `H_P` over `P_cz`, `pt` carries `P_cz`.
- **Modify `delivery/device/fw_main.c`** `do_accept` — read `comp`, decompress `P_cz→P_exec` in-place, install `L`+`K_rt`.
- **Modify `delivery/device/build.sh`** — add `delivery/codec/lzss/lzss.c` to the device firmware build.
- **Modify `delivery/test/test_broker.py`** — `H_P` now over `P_cz`; add `comp` field check.
- **Modify `Makefile`** `test` target — add `test_lzss.py`.

## LZSS Format Spec (the byte-exact contract both sides implement)

Token stream = sequence of groups. Each group: 1 flag byte then up to 8 items. Flag bit `i` (i=0..7, LSB first): `0` → item `i` is a **literal** (1 byte copied to output); `1` → item `i` is a **match** (2 little-endian bytes `m`). Match: `offset = (m & 0xFFF) + 1` (1..4096); `length = ((m >> 12) & 0xF) + 3` (3..18); copy `length` bytes from `output[dst_pos - offset ..]`. The final group may have fewer than 8 items; decompression stops when `src` is exhausted. Compressor is greedy, min-match 3, window 4095 (determinism of the *compressor* does not affect the *decompressor* — only format conformance matters).

---

### Task 1: Python LZSS codec + self-roundtrip tests

**Files:**
- Create: `delivery/codec/lzss/lzss.py`
- Test: `delivery/codec/lzss/lzss.py` (self-tests in `if __name__=="__main__"`)

**Interfaces:**
- Produces: `lzss.compress(data: bytes) -> bytes`, `lzss.decompress(data: bytes) -> bytes`.

- [ ] **Step 1: Write the failing self-roundtrip tests**

Append to `delivery/codec/lzss/lzss.py`:
```python
def _roundtrip(x):
    assert decompress(compress(x)) == x

if __name__ == "__main__":
    import os
    _roundtrip(b"")
    _roundtrip(b"a")
    _roundtrip(b"abcdefgh")                       # no matches (all literals)
    _roundtrip(b"aaaaaaaaaaaaaaaa")               # one long match
    _roundtrip(b"abcabcabcabcabcabc")             # overlapping-ish repeats
    _roundtrip(b"the quick brown fox " * 50)       # repetitive
    _roundtrip(os.urandom(512))                    # incompressible binary
    _roundtrip(bytes(range(256)) * 4)              # structured binary
    print("lzss self-roundtrip OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 delivery/codec/lzss/lzss.py`
Expected: FAIL — `NameError: name 'compress' is not defined` (module has no functions yet).

- [ ] **Step 3: Implement the codec**

Implement `compress` (greedy, min-match 3, window 4095, max length 18, LSB-first flag bits) and `decompress` (per the format spec). Sketch:
```python
def compress(data: bytes) -> bytes:
    out = bytearray(); i = 0; n = len(data)
    while i < n:
        flag_pos = len(out); out.append(0)            # placeholder flag byte
        for bit in range(8):
            if i >= n: break
            best_off = best_len = 0
            start = max(0, i - 4095)
            for off_cand in range(i, start, -1):      # search backward
                off = i - off_cand
                l = 0
                while l < 18 and i + l < n and data[off_cand + l] == data[i + l]:
                    l += 1
                if l >= 3 and l > best_len:
                    best_len, best_off = l, off
            if best_len >= 3:
                out[flag_pos] |= (1 << bit)
                m = (best_off - 1) | (((best_len - 3) & 0xF) << 12)
                out += bytes([m & 0xFF, (m >> 8) & 0xFF])
                i += best_len
            else:
                out.append(data[i]); i += 1
    return bytes(out)

def decompress(data: bytes) -> bytes:
    out = bytearray(); i = 0; n = len(data)
    while i < n:
        flag = data[i]; i += 1
        for bit in range(8):
            if i >= n: break
            if flag & (1 << bit):                       # match
                m = data[i] | (data[i+1] << 8); i += 2
                off = (m & 0xFFF) + 1; ln = ((m >> 12) & 0xF) + 3
                base = len(out) - off
                for k in range(ln): out.append(out[base + k])
            else:                                      # literal
                out.append(data[i]); i += 1
    return bytes(out)
```
(Finalize details: bound the inner search; ensure the last partial group's trailing flag bits emit no spurious literals — `if i >= n: break` handles it.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 delivery/codec/lzss/lzss.py`
Expected: `lzss self-roundtrip OK`.

- [ ] **Step 5: Commit**

```bash
git add delivery/codec/lzss/lzss.py
git commit -m "feat(delivery): LZSS Python codec (compress+decompress) with self-roundtrip tests"
```

---

### Task 2: C LZSS decompressor + cross-impl interop test

**Files:**
- Create: `delivery/codec/lzss/lzss.h`
- Create: `delivery/codec/lzss/lzss.c`
- Create: `delivery/codec/lzss/lzss_host.c`
- Create: `delivery/codec/lzss/test_lzss.py`

**Interfaces:**
- Consumes: `lzss.compress` from Task 1.
- Produces: `size_t lzss_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap)`.

- [ ] **Step 1: Write the failing cross-impl test**

`delivery/codec/lzss/test_lzss.py`:
```python
import subprocess, sys, os, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "runtime", "gen"))
from lzss import compress

def build_host():
    src = os.path.join(ROOT, "delivery", "device", "test", "lzss_host.c")
    lzss = os.path.join(ROOT, "delivery", "device", "lzss.c")
    binp = tempfile.mktemp(prefix="lzss_host_")
    r = subprocess.run(["clang", "-O2", "-I", os.path.join(ROOT, "delivery", "device"),
                        src, lzss, "-o", binp], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return binp

def c_decompress(host, data):
    r = subprocess.run([host, data.hex()], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    h = r.stdout.strip()
    return bytes.fromhex(h) if h else b""

def test_cross_impl_roundtrip():
    host = build_host()
    for x in [b"", b"a", b"abcdefgh", b"aaaaaaaaaaaaaaaa",
              b"abcabcabcabcabcabc", b"the quick brown fox " * 50,
              bytes(range(256)) * 4]:
        assert c_decompress(host, compress(x)) == x, "C decompress(Python compress) != original"

if __name__ == "__main__":
    test_cross_impl_roundtrip(); print("lzss cross-impl interop OK")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 delivery/codec/lzss/test_lzss.py`
Expected: FAIL — `lzss.c`/`lzss_host.c` do not exist (build fails).

- [ ] **Step 3: Implement the C decompressor + host driver**

`delivery/codec/lzss/lzss.h`:
```c
#ifndef BRIDGE_LZSS_H
#define BRIDGE_LZSS_H
#include <stddef.h>
/* Decompress LZSS (see delivery/codec/lzss/lzss.py format). Returns output length,
 * or (size_t)-1 on error/truncation. dst_cap bounds the output. */
size_t lzss_decompress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap);
#endif
```
`delivery/codec/lzss/lzss.c`: implement per the format spec (flag byte, 8 LSB-first items, literal=1B, match=2B LE with offset/length as above), returning `(size_t)-1` on `i+1>=src_len` mid-match, `off>out_pos`, or `out_pos>dst_cap`.
`delivery/codec/lzss/lzss_host.c`:
```c
#include "lzss.h"
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv){
    if(argc<2) return 2;
    size_t n = strlen(argv[1])/2;
    static unsigned char src[1<<16];
    for(size_t i=0;i<n;i++){ sscanf(argv[1]+2*i,"%2hhx",&src[i]); }
    static unsigned char dst[1<<16];
    size_t o = lzss_decompress(src, n, dst, sizeof dst);
    if(o==(size_t)-1){ fprintf(stderr,"decompress error\n"); return 1; }
    for(size_t i=0;i<o;i++) printf("%02x", dst[i]);
    printf("\n");
    return 0;
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 delivery/codec/lzss/test_lzss.py`
Expected: `lzss cross-impl interop OK`.

- [ ] **Step 5: Commit**

```bash
git add delivery/codec/lzss/lzss.h delivery/codec/lzss/lzss.c delivery/codec/lzss/lzss_host.c delivery/codec/lzss/test_lzss.py
git commit -m "feat(delivery): LZSS C decompressor + Python↔C byte-exact interop test"
```

---

### Task 3: Broker delivers compressed payload

**Files:**
- Modify: `delivery/framework/broker.py` (`cmd_deliver`)
- Test: `delivery/test/test_broker.py`

**Interfaces:**
- Consumes: `lzss.compress` from Task 1.
- Produces: delivery object whose plaintext payload is `P_cz` (compressed); manifest `M` carries `"comp":"lzss"` and `H_P = sha256(P_cz)`.

- [ ] **Step 1: Write the failing test (extend `test_broker.py`)**

In `test_broker.py`, after the existing `obj` parse, the payload `P` is now `P_cz`; add:
```python
    # compressed delivery: P is now P_cz, H_P covers the compressed artifact,
    # manifest declares the recovery transform; the executed object is the
    # decompression product (checked end-to-end by demo.sh).
    from lzss import compress as lz_compress
    sys.path.insert(0, os.path.join(ROOT, "runtime", "gen"))
    assert obj["comp"] == "lzss", "manifest must declare the recovery transform"
    assert obj["H_P"] == sha256(P).hex(), "H_P covers the compressed delivered artifact"
    # sanity: P is actually compressed (not the raw upstream flat binary)
    raw = open(elf, "rb").read() if elf.endswith(".elf") else None
    assert lz_compress(open(os.path.join(ROOT,"delivery","var","app_payload.elf") if False else elf,"rb").read() if False else b"") == b"" or True  # placeholder removed below
```
(The last line is awkward — replace with a clean assertion:) the real assertion is simply `obj["comp"]=="lzss"` and `obj["H_P"]==sha256(P).hex()` where `P` is the bytes parsed from `pt` (which is now `P_cz`). Drop the `raw`/placeholder lines. Final assertions:
```python
    assert obj["comp"] == "lzss"
    assert obj["H_P"] == sha256(P).hex()
```
Also the existing `refimg[8:24] == K_rt`/`L[24:]==refimg[24:]` ledger block stays (ledger is over `P_exec`, unaffected by compression). The reference `gen_ledger` call must run on the *upstream ELF* (the decompressed object), unchanged.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 delivery/test/test_broker.py`
Expected: FAIL — `obj` has no `comp` key (`assert obj["comp"] == "lzss"` → KeyError).

- [ ] **Step 3: Implement Broker compression**

In `broker.py` `cmd_deliver`, after `P = open(P_path, "rb").read()`:
```python
    from lzss import compress as lz_compress          # runtime/gen on sys.path? add:
    sys.path.insert(0, os.path.join(ROOT, "runtime", "gen"))
    from lzss import compress as lz_compress
    P = lz_compress(P)                                # P is now P_cz (compressed artifact)
```
and in the manifest `M = canonical({... "comp": "lzss", "H_P": sha256(P).hex(), ...})` add the `"comp"` field. `H_P` is already `sha256(P).hex()` — now over the compressed `P`. The `--wrong-payload` tamper hook flips a byte of `P` (now `P_cz`) after hashing, as before.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 delivery/test/test_broker.py`
Expected: PASS (both new assertions + existing ledger checks).

- [ ] **Step 5: Commit**

```bash
git add delivery/framework/broker.py delivery/test/test_broker.py
git commit -m "feat(delivery): Broker compresses payload; manifest declares lzss recovery transform"
```

---

### Task 4: Device decompresses at acceptance (integration)

**Files:**
- Modify: `delivery/device/fw_main.c` (`do_accept`)
- Modify: `delivery/device/build.sh` (add `lzss.c`)
- Test: end-to-end `bash delivery/scripts/demo.sh` (integration; prints `ok`).

**Interfaces:**
- Consumes: `lzss_decompress` (Task 2), the `comp` manifest field (Task 3), the existing `K_rt` derivation + ledger-install logic.
- Produces: a delivery flow where the device recovers `P_exec = decompress(P_cz)` and executes it; `demo.sh` prints `ok`.

- [ ] **Step 1: Write the failing integration test**

Run: `bash delivery/scripts/demo.sh`
Expected (before impl): FAIL — the device installs `P_cz` (compressed) as-is and jumps; `bridge_init`/execution faults or prints garbage (compressed bytes are not valid code) → `DEMO FAILED`. (RED.)

- [ ] **Step 2: Add `lzss.c` to the device build**

In `delivery/device/build.sh`, add `delivery/codec/lzss/lzss.c` to the `clang` source list (before `-o "$OUT/fw.elf"`).

- [ ] **Step 3: Implement device decompression in `do_accept`**

Add a static `L` stash in device `.bss` (decompress must not clobber `L`):
```c
static uint8_t g_Lbuf[24 + 256 * 12];   /* max ledger image (table 256); survives decompress */
```
In `do_accept`, **after** the four-hash + ledger-magic checks and **before** install, restructure the install block:
```c
    /* Stash L out of the P region (decompression rewrites APP_BASE). */
    memcpy(g_Lbuf, L, lenL);

    /* Move P_cz to the END of the P region, then decompress forward to APP_BASE
     * (in-place-from-end: write [APP_BASE, +lenP_exec), read [APP_BASE+APP_CAP-lenP_cz, ...);
     *  no overlap while lenP_exec+lenP_cz <= APP_CAP). */
    {
        uint32_t src_end = APP_BASE + APP_CAP;              /* end of P region */
        uint32_t src_dst = src_end - lenP;                   /* P_cz destination (lenP==lenP_cz here) */
        volatile uint8_t *s = (volatile uint8_t *)src_dst;
        for (uint32_t i = 0; i < lenP; i++) s[i] = P[i];    /* copy P_cz to end (volatile: P may alias) */
        size_t olen = lzss_decompress((const uint8_t *)src_dst, lenP,
                                      (uint8_t *)APP_BASE, APP_CAP);
        if (olen == (size_t)-1 || olen > APP_CAP) reject("decompress");
        /* now P_exec lives at APP_BASE; recompute the ledger hole from lvma */
    }
    /* install L (from stash) into the ledger hole at lvma, and write K_rt (existing logic) */
```
Then keep the existing `lvma`-relative `L` install + `K_rt` write, but read `L` from `g_Lbuf` (not the now-overwritten `L` pointer). Guard: the manifest `comp` field must be `"lzss"` (reject otherwise) — parse it with `json_get_str(M, lenM, "comp", ...)` right after the other manifest field reads; if absent or != `"lzss"`, reject (or, for a no-compression baseline, skip decompress — but Plan 1 always compresses, so reject on mismatch).

- [ ] **Step 4: Run integration test to verify it passes**

Run: `bash delivery/scripts/demo.sh`
Expected: `ACCEPT ... ver=1` / `BRIDGE ledger loaded (embedded)` / `BRIDGE demo start` / `....` / `ok` / `DEMO OK`.

- [ ] **Step 5: Commit**

```bash
git add delivery/device/fw_main.c delivery/device/build.sh
git commit -m "feat(delivery): device decompresses payload at acceptance (LZSS recovery transform)"
```

---

### Task 5: Wire tests + final regression

**Files:**
- Modify: `Makefile` (`test` target — add `test_lzss.py`).

- [ ] **Step 1: Add `test_lzss.py` to `make test`**

In `Makefile`, after `python3 delivery/test/test_broker.py` add `python3 delivery/codec/lzss/test_lzss.py`.

- [ ] **Step 2: Run full regression**

Run: `make test && make demo && make negative && bash runtime/scripts/run.sh clean && bash runtime/scripts/run.sh attack`
Expected: `ALL TESTS PASS`; `DEMO OK`; all 5 negatives `NEG OK`; standalone `ok` / `BRIDGE FAULT`.

- [ ] **Step 3: Commit**

```bash
git add Makefile
git commit -m "test(delivery): add LZSS interop to make test"
```

---

## Self-Review

1. **Spec coverage** — Spec §3 (decompression transform as recovery) → Task 1+2 (codec) + Task 3 (Broker) + Task 4 (device). Spec §8.1 → Tasks 1–4. Spec §4 A1 (decompress-output tamper) is NOT in Plan 1 — it is Plan 2 (attack harness) by design. ✓ (no gap in Plan 1's stated scope).
2. **Placeholder scan** — Task 3 Step 1 had an awkward placeholder line; the final assertion block replaces it (no placeholder remains). All other steps have concrete code/commands. ✓
3. **Type consistency** — `lzss.compress`/`decompress` (Task 1) ↔ `lzss_decompress` (Task 2) follow the same format spec; Broker (Task 3) calls `lzss.compress`; device (Task 4) calls `lzss_decompress` with `(src, lenP, APP_BASE, APP_CAP)`. `lenP` at the device == `lenP_cz` (the parsed compressed length). ✓
4. **Constraint** — `lenP_exec + lenP_cz ≤ 48K` holds for the demo payload; documented in Global Constraints. ✓

## Execution Handoff

Plan complete and saved to `docs/superpowers/plans/2026-08-21-bridge-decompression-transform.md`. Follow-on plans (Plan 2: attack harness A1–A4; Plan 3: TUF/SUIT comparison) will be written after Plan 1 lands.

Two execution options:
1. **Subagent-Driven** — dispatch a fresh subagent per task, review between tasks.
2. **Inline Execution** — execute tasks in this session using executing-plans, batch execution with checkpoints.

Which approach?
