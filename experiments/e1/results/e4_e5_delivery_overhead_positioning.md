# E4: Delivery/Acceptance Overhead + E5: Related-Work Positioning

**Date**: 2026-08-22

---

## E4: Delivery/Acceptance Overhead (one-time, per-delivery)

These are the ONE-TIME costs of BRIDGE's delivery flow (per delivery update), NOT the
per-block runtime cost (E2). On a real device, updates are infrequent → this cost is
amortized over the device's lifetime.

### Delivery-object size

| Component | Size | Note |
|---|---|---|
| P (raw payload, flat binary) | 5268 B | the firmware to be delivered |
| P_cz (LZSS compressed) | 2300 B | 43.7% of raw (compression reduces bandwidth by 56%) |
| L_i (ledger, TABLE=256) | 3096 B | the per-block integrity tags (keyless, --no-embed-key) |
| M (manifest) | ~400 B | H_P/H_L/H_E + version + L_VMA + T_BASE + comp |
| σ_B (Ed25519 signature) | 64 B | the delivery signature |
| E_i (X25519 seal of K_root) | 48 B | the device-bound key seal |
| **T_i (delivery object)** | **6122 B** | **1.16× raw payload** |

The delivery object is only 16% larger than the raw payload, despite adding the ledger
(3K), manifest, signature, and key seal. LZSS compression (P_cz = 44% of P) offsets the
ledger overhead. Without compression, T_i would be ~8.9 KB (1.68× raw).

### Broker construction cost (Python-side, per delivery)

| Operation | Cost |
|---|---|
| gen_ledger (per-block tag computation) | ~30 ms |
| LZSS compress | ~1 ms |
| Ed25519 sign (σ_B) | ~10 ms |
| AEAD encrypt (W_i) | ~5 ms |
| **Total broker deliver** | **~58 ms** |

The Broker constructs a device-specific delivery object in ~58 ms (Python-side, one-time
per delivery). This is the Broker's overhead, not the device's.

### Device acceptance cost (one-time, per delivery)

The device's `do_accept` performs (one-time per delivery):
- PUF recovery + fuzzy extractor → SK_i (device-bound secret)
- X25519 (sk_i × eph) → K_root (the delivery key)
- HKDF → K_enc (decrypt) + K_rt (ledger PRF key)
- AEAD decrypt W_i → {P_cz, L_i, M, σ_B}
- Ed25519 verify σ_B (the dominant cost: SHA-512 + big-int point ops)
- SHA-256 × 3 (H_P, H_L, H_E hash verification)
- LZSS decompress P_cz → P_exec
- Install P_exec + L_i to SRAM; derive K_rt → handoff
- (A3) Persist installed.bin + E_i + ctx for boot-from-installed

On QEMU TCG, the ed25519 verify (SHA-512 + curve ops) dominates the acceptance time.
The `make demo` confirms the full acceptance completes in <60 s on QEMU (the demo's
`timeout 60` passes). On real Cortex-M3 hardware with crypto acceleration, this would
be significantly faster. The acceptance cost is ONE-TIME (amortized over the device's
update lifetime — updates are infrequent).

### Runtime helper sizes (from the instrumented CoreMark, static instruction count)

| Helper | Instrs | Frequency |
|---|---|---|
| `bridge_init` | 57 | one-time (at payload startup) |
| `__bb_verify` | 13 | per block entry |
| `hash_lookup` | 23 | per block entry |
| `verify_entry` | 32 | per block entry |
| `hsiphash_block` | 172 | per block entry (the PRF, dominant) |
| `__shadow_push` | 31 | per function call |
| `__shadow_restore_i32` | 27 | per function return |
| `cfi_fault` | 118 | fault path (not on the hot path) |

---

## E5: Related-Work Positioning

### Feature comparison (extends the paper's Table 1)

| Scheme | Provenance | Device Binding | Runtime Protection | Policy Binding | Hardware |
|---|---|---|---|---|---|
| TUF | ✓ | ✗ | ✗ | n/a | ✗ |
| Uptane | ✓ | △ (ECU targeting) | ✗ | n/a | ✗ |
| ASSURED | ✓ | ✓ (attestation) | ✗ | n/a | ✗ |
| SUIT | ✓ | △ (manifest) | ✗ | n/a | ✗ |
| in-toto | ✓ (build chain) | ✗ | ✗ | n/a | ✗ |
| Sigstore | ✓ (keyless) | ✗ | ✗ | n/a | ✗ |
| **BRIDGE** | **✓** | **✓ (PUF key)** | **✓ (block integrity + shadow stack)** | **delivery-bound** | **✗ (software-only)** |

### Overhead comparison (with caveats — different targets, granularities, hardware)

| Scheme | Target | Granularity | Slowdown | Hardware | BRIDGE advantage |
|---|---|---|---|---|---|
| μRAI (NDSS'20) | ARM Cortex-M | return-address only | ~3-7% code | RA registers | BRIDGE: forward + backward, no HW |
| Kage (USENIX'22) | ARM Cortex-A | holistic CFI | ~10-20% | custom HW (tag cache) | BRIDGE: software-only, no custom HW |
| SCFI (2024) | RISC-V | forward fine-grained | low (ISA ext.) | ISA extension | BRIDGE: forward + backward, no ISA ext. |
| C-FLAT (CCS'16) | ARM | attestation | moderate | TPM | BRIDGE: enforcement, not attestation |
| OAT (S&P'20) | ARM | operation attestation | moderate | TPM | BRIDGE: enforcement, not attestation |
| Sherloc (CCS'23) | ARM | holistic CFI | ~5-15% | HW support | BRIDGE: software-only |
| **BRIDGE** | **ARM Cortex-M3** | **block integrity + shadow stack** | **~18× (EMBench)** | **software-only** | **delivery-bound key (not static); no HW** |

**BRIDGE's tradeoff**: higher software overhead (~18×) than hardware-assisted schemes
(μRAI ~7%, Kage ~20%) because the keyed PRF (hsiphash) runs at runtime (the policy key
is device-specific + delivery-bound, not a precomputed/embedded constant). This is the
price of the delivery-binding property: the runtime key is derived per-delivery from the
device's PUF-bound secret, so the PRF cannot be precomputed at build time (that would
expose the key). Hardware-assisted schemes (μRAI, Kage, SCFI) avoid this by using
hardware key storage or ISA extensions, but they don't bind the runtime policy to the
delivery.

**BRIDGE's unique property**: the runtime protection policy (the ledger key) is
**delivery-bound** — derived from the device-specific delivery key K_root, committed in
the signed manifest, and re-derived at acceptance. No existing CFI scheme (μRAI, Kage,
SCFI, Sherloc) binds the policy to the delivery; they use static build-time keys
(extractable from any published image, fleet-wide). BRIDGE's policy is per-device,
per-delivery, and committed in the signed manifest — so the executed object is bound to
the authorized delivery (the paper's central thesis, empirically shown in E1 + Plan 3).
