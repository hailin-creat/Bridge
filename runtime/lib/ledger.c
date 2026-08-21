#include "ledger.h"
#include "semihost.h"
#include "hsiphash.h"
#include <stdint.h>

extern char __text_start__;
static const uint8_t *text_base = (const uint8_t*)&__text_start__;

__attribute__((section(".ledger")))
struct bridge_image g_ledger_img = { .magic = BRIDGE_MAGIC };

/* Globals are non-static: the naked __shadow_restore_* stubs (shadow_restore.s)
 * reference them by symbol. */
uint32_t g_key[4];                       /* hsiphash key (loaded from the ledger) */
struct shadow_pair g_shadow[BRIDGE_SHADOW_DEPTH];
uint32_t g_depth;

static uint32_t g_nblocks;
static struct ledger_entry *g_entries;

/* O(1) hash lookup: Knuth-multiply off → slot, linear probe until match or empty (off==0). */
static __attribute__((section(".cfi"), noinline)) int hash_lookup(uint32_t off){
    uint32_t mask = BRIDGE_TABLE_SIZE - 1;
    uint32_t slot = (off * 0x9E3779B9u) & mask;
    for (uint32_t i = 0; i < BRIDGE_TABLE_SIZE; i++){
        uint32_t eoff = g_entries[slot].off;
        if (eoff == off) return (int)slot;
        if (eoff == 0) break;
        slot = (slot + 1) & mask;
    }
    cfi_fault(off, 0xDEADu, 0);
}

/* integrity core (by slot): off-check + full keyed tag hsiphash(off || content).
 * Non-split: the keyed PRF runs over (off, content) together, so reading the
 * ledger never exposes a separable prf(off) an attacker could lift to forge tags. */
static __attribute__((section(".cfi"), noinline)) uint32_t verify_entry(int slot, uint32_t off){
    if (slot < 0) cfi_fault(0xDEADu, 0, 0);
    struct ledger_entry e = g_entries[slot];
    if (e.off != off) cfi_fault(off, off, e.off);
    uint32_t tag = hsiphash_block(e.off, text_base + off + 4, e.clen, g_key);
    if (tag != e.tag) cfi_fault(e.off, tag, e.tag);
    return tag;
}

__attribute__((section(".cfi"), noinline))
void __bb_verify(void){
    uint32_t lr;
    __asm__ volatile("mov %0, lr" : "=r"(lr));
    uint32_t off = (lr & ~1u) - (uint32_t)(uintptr_t)text_base - 4;
    int slot = hash_lookup(off);
    (void)verify_entry(slot, off);
}

/*
 * Backward CFI entry hook (called once at function entry, before the body).
 * `addr` is the real return address, captured by the pass via @llvm.returnaddress(0)
 * (the stub can't read LR -- `bl __shadow_push` clobbers it first). Push (addr,
 * MAC(key, addr‖depth)); the matching __shadow_restore_<retty> stub (musttail-called
 * at the ret) pops and `bx`s to addr, bypassing any corrupted saved-LR.
 */
__attribute__((section(".cfi"), noinline))
void __shadow_push(uint32_t addr){
    addr &= ~1u;                          /* drop the Cortex-M Thumb bit */
    if (g_depth >= BRIDGE_SHADOW_DEPTH) cfi_fault(addr, 0u, 2u);
    uint32_t d = g_depth;
    uint32_t mac = hsiphash_block(addr, (const uint8_t*)&d, 4, g_key);
    g_shadow[g_depth].addr = addr;
    g_shadow[g_depth].mac = mac;
    g_depth++;
}

__attribute__((section(".cfi"), noinline))
void bridge_init(void){
    g_depth = 0;
    if (g_ledger_img.magic != BRIDGE_MAGIC){ sh_write0("ERR ledger magic\n"); sh_exit(4); }
    g_nblocks = g_ledger_img.nblocks;
    if (g_nblocks == 0 || g_nblocks > BRIDGE_TABLE_SIZE){
        sh_write0("ERR ledger size\n"); sh_exit(5);
    }
    /* g_key source: if the device wrote the non-swappable K_rt handoff (magic present,
     * delivery path, keyless ledger) -> read K_rt from the handoff; else (standalone,
     * embedded key in the ledger) -> read the ledger key field. The handoff is in
     * device-only SRAM, untouched by a post-accept (P_mal, L_forge) payload/ledger swap,
     * so the runtime key cannot be replaced by swapping the installed image. */
    volatile uint32_t *hk = (volatile uint32_t *)BRIDGE_RT_KEY_HANDOFF;
    if (hk[0] == BRIDGE_RT_KEY_MAGIC) {
        for (int i = 0; i < 4; i++) g_key[i] = hk[1 + i];
    } else {
        for (int i = 0; i < 4; i++) g_key[i] = g_ledger_img.key[i];
    }
    g_entries = g_ledger_img.entries;
    sh_write0("BRIDGE ledger loaded (embedded)\n");
}
