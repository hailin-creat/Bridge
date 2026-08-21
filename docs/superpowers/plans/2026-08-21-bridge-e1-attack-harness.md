# BRIDGE E1 Attack Harness — Implementation Plan (Plan 2)

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (inline) or superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Build the E1 attack harness under `experiments/e1/` that injects the recovery→execution divergence attacks (A1, A2) and policy-forgery attack (A4) plus the delivery-channel parity set against BRIDGE, observing per-attack detection (BRIDGE FAULT / REJECT) — the demonstration of the paper's highlight (the executed object is bound to the delivery-authorized object).

**Architecture:** Attacks are injected at precise points in the device's `do_accept` recovery→execution flow via `#ifdef` build flags (mirroring the repo's existing `ATTACK`/`ATTACK_SHADOW` macro convention in `runtime/app/main.c`). The byte-tamper injection (A1/A2) flips one byte in a verified block's content at an offset read from the installed ledger (guaranteed in a verified block; the min-offset entry is the first-executed block → immediate `BRIDGE FAULT` at the first `__bb_verify`). A4 swaps the installed `(P_exec, L)` for a `(P_mal, L_forge)` pair whose tags are under a wrong key → `K_rt` recomputation mismatches → FAULT. A harness script (`experiments/e1/run_e1.sh`) builds each attack variant, runs the delivery+accept, records the outcome into a results table.

**Spec:** `docs/superpowers/specs/2026-08-21-bridge-e1-security-effectiveness-design.md` (§4 A1–A4, §5 threat mapping, §6 comparison). Comparison against TUF/SUIT is **Plan 3** (not here).

**Scope:** Plan 2 = attacks against BRIDGE only (expect all detected). **A3 (persistent installed-image tamper, cross-boot) is DEFERD** — it needs a persistent-installed-image device mode (save `installed.bin`, boot-from-installed) that the current re-deliver-each-boot flow lacks; its detection mechanism is identical to A1/A2 (ledger recomputes from live bytes), so it adds threat-model coverage, not mechanism. Revisit after A1/A2/A4 land.

## Global Constraints

- Codec stays in `delivery/codec/lzss/` (mechanism); `experiments/e1/` holds ONLY experiment scripts (harness, attack setup, results, orchestrator) — experiment references delivery, not vice versa.
- Attacks inject via `#ifdef` in `delivery/device/fw_main.c` `do_accept` (convention: like `ATTACK`/`ATTACK_SHADOW` in `runtime/app/main.c`). The device build gains an `ATTACK_DEFS` env hook (`delivery/device/build.sh`) so the harness selects the attack without editing core files.
- Target: Cortex-M3 / QEMU `lm3s6965evb`, LLVM 18 `-O2`. The demo payload is `runtime/app/main.c` (temp_lookup), delivered compressed (Plan 1).
- Each attack's expected outcome: A1/A2/A4 → `BRIDGE FAULT` (detection); parity set → `REJECT <reason>` (no regression). Evidence = the device's stdout (`BRIDGE FAULT id=…` / `REJECT …`).
- TDD framing: security experiments are integration tests ("inject → observe detection"), not algorithmic RED-GREEN. The harness asserts the expected outcome per attack.

## File Structure

- **Create `experiments/e1/`** — the experiment root (evaluation only).
- **Create `experiments/e1/run_e1.sh`** — orchestrator: for each attack, build the device fw with the attack flag, run `demo.sh`-equivalent delivery+accept, capture outcome, write `results/e1_results.csv`.
- **Create `experiments/e1/attacks/make_a4_pair.py`** — generates A4's `(P_mal, L_forge)` with a wrong key (the "attacker can't forge under K_rt" setup).
- **Create `experiments/e1/attacks/a4_swap.{c,h}`** — device-side A4 injection: swap installed `(P_exec,L)` → `(P_mal,L_forge)` post-accept, before jump (compiled in only under `-DATTACK_A4`).
- **Create `experiments/e1/results/`** — `e1_results.csv` (attack, outcome, evidence).
- **Modify `delivery/device/build.sh`** — read `ATTACK_DEFS` env, pass to `RT_CFLAGS` (so the harness selects attacks).
- **Modify `delivery/device/fw_main.c`** — add `#ifdef ATTACK_A1`/`ATTACK_A2` byte-tamper blocks + `ATTACK_A4` swap call in `do_accept`.

## Injection Mechanism (the byte-tamper for A1/A2)

The flip targets a verified block's content, derived from the ledger so it's guaranteed in a verified block:
```c
/* scan ledger entries (base) for the min non-zero off = first-executed block */
static uint32_t min_block_off(const uint8_t *base /* ledger image base */) {
    uint32_t min = 0xFFFFFFFFu, n = rd32(base + 4);      /* nblocks */
    const uint8_t *e = base + 24;                         /* entries @24, 12B each */
    for (uint32_t i = 0; i < n; i++) {
        uint32_t off = rd32(e + 12*i);
        if (off != 0 && off < min) min = off;
    }
    return min;
}
/* flip one byte in the first-executed block's content (right after its __bb_verify) */
static void tamper_exec_text(uint8_t *ledger_base /* g_Lbuf or (uint8_t*)lvma */) {
    uint32_t off = min_block_off(ledger_base);
    volatile uint8_t *p = (volatile uint8_t *)(APP_BASE + off + 4);
    *p ^= 0xFF;       /* next __bb_verify recomputes a mismatched tag -> BRIDGE FAULT */
}
```
- **A1** (post-decompress, pre-install): call `tamper_exec_text(g_Lbuf)` right after `lzss_decompress` returns (P_exec at APP_BASE, L still in g_Lbuf).
- **A2** (post-install, pre-jump): call `tamper_exec_text((uint8_t*)lvma)` after L is installed at lvma, before the jump.

---

### Task 1: A1 — decompress-output divergence (the headline)

**Files:** Modify `delivery/device/fw_main.c` (A1 block + `min_block_off`/`tamper_exec_text` helpers); Modify `delivery/device/build.sh` (`ATTACK_DEFS`).

- [ ] **Step 1: Add the `ATTACK_DEFS` build hook**

In `delivery/device/build.sh`, after `DEVICE_ID=${DEVICE_ID:-0}` add `ATTACK_DEFS=${ATTACK_DEFS:-}`, and append `${ATTACK_DEFS}` to `RT_CFLAGS`.

- [ ] **Step 2: Add the A1 injection + helpers in `fw_main.c`**

Add `min_block_off`/`tamper_exec_text` (above) as static helpers. In `do_accept`, right after the `lzss_decompress` block (after the `install-layout` check, before installing `L`), add:
```c
#ifdef ATTACK_A1
    tamper_exec_text(g_Lbuf);   /* diverge P_exec right after the recovery transform */
    p("ATTACK A1: tampered decompressed output\n");
#endif
```
- [ ] **Step 3: Run A1, expect BRIDGE FAULT**

Run: `ATTACK_DEFS="-DATTACK_A1" bash delivery/scripts/demo.sh`
Expected: `ACCEPT …` → `ATTACK A1: …` → `BRIDGE FAULT id=… got=… exp=…` (NOT `ok`). The ledger recomputes the first block's tag from the tampered byte under `K_rt` and mismatches.

- [ ] **Step 4: Commit** (deferred — see handoff)

---

### Task 2: A2 — verify→execute TOCTOU

**Files:** Modify `delivery/device/fw_main.c` (A2 block; helpers reused from Task 1).

- [ ] **Step 1: Add the A2 injection**

In `do_accept`, after the `L` install + `K_rt` write (i.e., the object is fully recovered+installed), before the `ACCEPT` print / jump, add:
```c
#ifdef ATTACK_A2
    tamper_exec_text((uint8_t *)lvma);  /* diverge the correctly-recovered object in the verify→exec window */
    p("ATTACK A2: tampered installed object (verify→exec TOCTOU)\n");
#endif
```
- [ ] **Step 2: Run A2, expect BRIDGE FAULT**

Run: `ATTACK_DEFS="-DATTACK_A2" bash delivery/scripts/demo.sh`
Expected: `ACCEPT …` → `ATTACK A2: …` → `BRIDGE FAULT …` (the ledger recomputes from the tampered installed bytes).

---

### Task 3: A4 — runtime-policy forgery (the key-binding)

**Files:** Create `experiments/e1/attacks/make_a4_pair.py`; Create `experiments/e1/attacks/a4_swap.{c,h}`; Modify `delivery/device/fw_main.c` (A4 block) + `build.sh` (add `a4_swap.c` when `ATTACK_A4`).

- [ ] **Step 1: Generate the forged pair (wrong-key ledger for a malicious payload)**

`make_a4_pair.py`: take the upstream ELF, flip a code byte → `P_mal` (malicious); run `gen_ledger` on `P_mal` with a WRONG key (≠ `K_rt`, simulating the attacker not knowing the device-bound key) → `L_forge`. Write both to `experiments/e1/attacks/a4_pair/`.
- [ ] **Step 2: Add the A4 device swap**

`a4_swap.{c,h}`: `void a4_swap(uint32_t lvma, uint32_t lenL)` loads `P_mal`+`L_forge` (from semihosting files) over the installed `P_exec`+`L` post-accept, before jump. In `fw_main.c` under `#ifdef ATTACK_A4`, call `a4_swap(lvma, lenL)` after the `K_rt` write, before jump. `build.sh` adds `experiments/e1/attacks/a4_swap.c` to sources when `ATTACK_A4` is set.
- [ ] **Step 3: Run A4, expect BRIDGE FAULT**

Run: `ATTACK_DEFS="-DATTACK_A4" bash delivery/scripts/demo.sh` (after generating the pair)
Expected: `ACCEPT …` → `ATTACK A4: swapped (P_mal, L_forge)` → `BRIDGE FAULT …` — the device-derived `K_rt` recomputes `P_mal`'s tags and they ≠ `L_forge`'s wrong-key tags. (Contrast: under a static embedded key, the attacker forges under the right key → would execute — that's Plan 3 / analytic.)

---

### Task 4: Parity set (no regression on delivery-channel attacks)

**Files:** Create `experiments/e1/run_parity.sh` (wraps the existing broker attack hooks + adds mix-and-match).

- [ ] **Step 1: Run the parity cases**

Reframe the existing broker hooks as the parity set: `--wrong-payload` (→ `REJECT hash-p`), `--forge-sig` (→ `REJECT bad-sig`), plus add a mix-and-match case (swap P between two deliveries → `REJECT hash-p`) and a rollback (→ `REJECT version`). Run each, expect `REJECT`.
- [ ] **Step 2: Verify all reject**

Expected: every parity case prints `REJECT <reason>`.

---

### Task 5: Harness orchestrator + results table

**Files:** Create `experiments/e1/run_e1.sh`; Create `experiments/e1/results/`.

- [ ] **Step 1: Write the orchestrator**

`run_e1.sh`: for each attack (A1, A2, A4, parity cases), set `ATTACK_DEFS`, run the delivery+accept (or the parity case), grep the outcome (`BRIDGE FAULT` / `REJECT <reason>` / `^ok`), append `attack,outcome,evidence` to `results/e1_results.csv`.
- [ ] **Step 2: Run the full harness, record results**

Run: `bash experiments/e1/run_e1.sh`
Expected: A1/A2/A4 → `FAULT`; parity → `REJECT`; the CSV records all.

---

## Self-Review

1. **Spec coverage** — A1/A2/A4 (§4) ✓; parity (§4) ✓; A3 explicitly deferred (scope note) — not a gap in Plan 2's stated scope. TUF/SUIT comparison = Plan 3 (out of scope here) ✓.
2. **Injection robustness** — byte-tamper offset derived from the ledger's min-offset entry (guaranteed verified block, first-executed → immediate fault); not a hardcoded offset. ✓
3. **Org constraint** — codec stays in `delivery/codec/lzss/`; `experiments/e1/` holds only harness/attack-setup/results. The `#ifdef` injection in `fw_main.c` follows the repo's existing `ATTACK`/`ATTACK_SHADOW` convention (test hooks in core, guarded). The A4 swap code lives in `experiments/e1/attacks/` (compiled in only under `-DATTACK_A4`). ✓
4. **Honest scope** — A4's "only BRIDGE catches" contrast is Plan 3/analytic (static-key CFI); Plan 2 shows BRIDGE catches (FAULT). ✓
