#ifndef BRIDGE_LEDGER_H
#define BRIDGE_LEDGER_H
#include <stdint.h>
#define BRIDGE_TAG_BITS 32
#define BRIDGE_SHADOW_DEPTH 64
#ifndef BRIDGE_TABLE_SIZE
#define BRIDGE_TABLE_SIZE 2048
#endif

/* Non-swappable handoff for the delivery-derived runtime key K_rt. The device writes
 * {magic, K_rt} here (device-only SRAM 0x2000C000+, outside the swappable payload image +
 * ledger); bridge_init reads g_key from here when the handoff magic is present (delivery,
 * keyless --no-embed-key), else from the ledger key field (standalone, embedded key).
 * A local attacker's post-accept (P_mal, L_forge) swap touches the payload region
 * (0x20000000-0x2000BFFF) but not this address, so the magic + K_rt persist -> the key
 * governing execution stays the device-derived K_rt; a self-consistent forged pair (tags
 * under an attacker-chosen key) still mismatches under K_rt -> BRIDGE FAULT.
 * Layout at BRIDGE_RT_KEY_HANDOFF: u32 magic | u32 key[4] (K_rt, 16B). */
#define BRIDGE_RT_KEY_HANDOFF 0x2000E000u
#define BRIDGE_RT_KEY_MAGIC   0x4B525442u   /* "BKRT" */

struct ledger_entry { uint32_t off; uint16_t clen; uint32_t tag; };

/* Embedded ledger image -- reserved .ledger section, patched post-link.
 *
 * Forward (block integrity): tag = hsiphash(off || content, key) -- one keyed PRF
 *   over (off, content); recomputed at each __bb_verify site and compared to the
 *   ledger. Non-split: prf(off) is never separable, so reading the ledger leaks
 *   nothing forgeable about the keyed function.
 * Backward (return-edge CFI): keyed shadow stack that RETURNS via the shadow.
 *   __shadow_push(addr) [function entry, addr from @llvm.returnaddress(0)] pushes
 *   (addr, MAC(key, addr‖depth)). Each `ret` is replaced at IR level by a
 *   `musttail call __shadow_restore_<retty>()` -- musttail makes the backend emit
 *   the epilogue (restore callee-saved + dealloc SP) then tail-jump (b, not bl) to
 *   the naked stub, which preserves r0 (return value), pops (addr, MAC), verifies
 *   the MAC, and `bx addr` to the SHADOW-saved address -- bypassing the (possibly
 *   overflow-corrupted) saved-LR, so ROP is neutralized, not merely detected. The
 *   keyed MAC detects a forged shadow; depth blocks cross-depth replay. Key = ledger
 *   key. @llvm.returnaddress is used only at entry (CSE is harmless, no ret-side read);
 *   @llvm.addressofreturnaddress is never used (no ARM-backend hang). */
#define BRIDGE_MAGIC   0x42524944u
#ifndef BRIDGE_TABLE_SIZE
#define BRIDGE_TABLE_SIZE 2048        /* 2× max blocks → load ≤ 0.5, ~1-2 probes */
#endif

struct bridge_image {
    uint32_t magic;                 /* @0  */
    uint32_t nblocks;               /* @4  # entries inserted */
    uint32_t key[4];                /* @8  128-bit hsiphash key */
    struct ledger_entry entries[BRIDGE_TABLE_SIZE]; /* @24 hash table */
};

/* shadow stack entry: the saved return address + its keyed MAC. */
struct shadow_pair { uint32_t addr; uint32_t mac; };

void bridge_init(void);
void __bb_verify(void);                  /* LR → off → hash_lookup → hsiphash(off||content) vs ledger. */
void __shadow_push(uint32_t addr);       /* push (addr, MAC(key,addr‖depth)) onto the shadow stack. */
int  __shadow_restore_i32(int retval);     /* naked, musttail target: arg==return value (r0), verify MAC, bx shadow-addr. */
void __shadow_restore_void(void);        /* naked, musttail target (void return). */
__attribute__((noreturn)) void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);
#endif
