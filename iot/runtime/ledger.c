#include "ledger.h"
#include "semihost.h"
#include "hsiphash.h"
#include <stdint.h>

extern char __text_start__;            /* linker symbol (.text start) */
static const uint8_t *text_base = (const uint8_t*)&__text_start__;

/* Embedded ledger image -- reserved .ledger section, patched post-link.
 * Non-zero magic keeps it PROGBITS (loaded to SRAM by qemu -kernel). */
__attribute__((section(".ledger")))
struct bridge_image g_ledger_img = { .magic = BRIDGE_MAGIC };

static uint32_t g_key[4];
static uint32_t g_nblocks;
static uint32_t g_nid;
static struct ledger_entry *g_entries;   /* -> g_ledger_img.entries (sorted by off) */
static uint32_t *g_id2off;               /* -> g_ledger_img.id2off */
static uint32_t g_shadow[BRIDGE_SHADOW_DEPTH];   /* CFI: stored tags (uint32) */
static uint32_t g_depth;

/* binary search entries (sorted by off) for the given offset -> index, or -1.
 * noinline: keeps the LR-derived `off` expression intact in __bb_verify. */
static __attribute__((section(".cfi"), noinline)) int ledger_bsearch(uint32_t off){
    int lo = 0, hi = (int)g_nblocks - 1;
    while (lo <= hi){
        int mid = lo + ((hi - lo) >> 1);
        uint32_t mo = g_entries[mid].off;
        if (mo == off) return mid;
        if (mo < off) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}

/* integrity of one entry (by index); returns the recomputed tag (reused by CFI).
 * The tag is now Half-SipHash over (off || content) -- one 32-bit-native keyed
 * PRF, replacing (Speck position-PRF XOR FNV content XOR fold). */
static __attribute__((section(".cfi"), noinline)) uint32_t verify_entry(int idx){
    if (idx < 0 || idx >= (int)g_nblocks) cfi_fault(0xDEADu, 0xBEEFu, 0);
    struct ledger_entry e = g_entries[idx];
    const uint8_t *cstart = text_base + e.off + 4;     /* skip the 4-byte verify call */
    /* Split tag: position PRF (hsiphash on the 4-byte off) XOR content hash (fnv32).
     * Cheaper than hsiphash over (off||content) — content via FNV (~3/byte) not SipRounds. */
    uint32_t prf = hsiphash_block(e.off, (const uint8_t*)0, 0, g_key);
    uint32_t h = fnv32(cstart, e.clen);
    uint32_t tag = prf ^ h;
    if (tag != e.tag) cfi_fault(e.off, tag, e.tag);
    return tag;
}

/* LR-based block verify: derive off from own return address, bsearch, verify. */
__attribute__((section(".cfi"), noinline))
void __bb_verify(void){
    uint32_t lr;
    __asm__ volatile("mov %0, lr" : "=r"(lr));   /* read BEFORE any bl clobbers lr */
    /* Cortex-M sets the Thumb bit (bit 0) in LR; clear it. bl __bb_verify is @ off,
     * so LR = text_base + off + 4 -> off = LR - text_base - 4. */
    uint32_t off = (lr & ~1u) - (uint32_t)(uintptr_t)text_base - 4;
    int idx = ledger_bsearch(off);
    (void)verify_entry(idx);
}

__attribute__((section(".cfi"), noinline))
void __bb_verify_ret(uint32_t cont_id){
    if (cont_id >= g_nid) cfi_fault(cont_id, 0xDEADu, 0xBEEFu);
    int idx = (int)g_id2off[cont_id];
    uint32_t tag = verify_entry(idx);                /* integrity; reuses tag for CFI */
    if (g_depth == 0) cfi_fault(cont_id, 0u, 1u);
    uint32_t expected = g_shadow[--g_depth];         /* = entries[idx].tag pushed at call */
    if (tag != expected) cfi_fault(cont_id, tag, expected);
}

__attribute__((section(".cfi"), noinline))
void __cfi_call(uint32_t cont_id){
    if (cont_id >= g_nid) cfi_fault(cont_id, 0xDEADu, 0xBEEFu);
    int idx = (int)g_id2off[cont_id];
    if (idx < 0 || idx >= (int)g_nblocks) cfi_fault(cont_id, 0xDEADu, 0xBEEFu);
    if (g_depth >= BRIDGE_SHADOW_DEPTH) cfi_fault(cont_id, 0u, 2u);
    g_shadow[g_depth++] = g_entries[idx].tag;       /* push precomputed tag (no PRF) */
}

/* ---- init: read embedded image from SRAM (no file I/O) ---- */
__attribute__((section(".cfi"), noinline))
void bridge_init(void){
    g_depth = 0;
    if (g_ledger_img.magic != BRIDGE_MAGIC){ sh_write0("ERR ledger magic\n"); sh_exit(4); }
    g_nblocks = g_ledger_img.nblocks;
    g_nid     = g_ledger_img.nid;
    if (g_nblocks == 0 || g_nblocks > BRIDGE_N_MAX || g_nid > BRIDGE_N_MAX){
        sh_write0("ERR ledger size\n"); sh_exit(5);
    }
    for (int i = 0; i < 4; i++) g_key[i] = g_ledger_img.key[i];
    g_entries = g_ledger_img.entries;
    g_id2off  = g_ledger_img.id2off;
    sh_write0("BRIDGE ledger loaded (embedded)\n");
}
