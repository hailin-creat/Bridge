#include "ledger.h"
#include "semihost.h"
#include "speck.h"
#include <stdint.h>

#define MASK64 0xFFFFFFFFFFFFFFFFULL

extern char __text_start__;            /* linker symbol (.text start) */
static const uint8_t *text_base = (const uint8_t*)&__text_start__;

/* Embedded ledger image -- reserved .ledger section, patched post-link.
 * Non-zero magic keeps it PROGBITS (loaded to SRAM by qemu -kernel). */
__attribute__((section(".ledger")))
struct bridge_image g_ledger_img = { .magic = BRIDGE_MAGIC };

static speck_ctx_t g_ctx;
static uint64_t g_counter;
static uint32_t g_nblocks;
static uint32_t g_nid;
static struct ledger_entry *g_entries;   /* -> g_ledger_img.entries (sorted by off) */
static uint32_t *g_id2off;               /* -> g_ledger_img.id2off */
static uint32_t g_shadow[BRIDGE_SHADOW_DEPTH];   /* CFI: stored tags (uint32) */
static uint32_t g_depth;

static __attribute__((section(".cfi"))) uint64_t fnv1a64(const uint8_t *p, unsigned len){
    uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned i=0;i<len;i++){ h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}
static __attribute__((section(".cfi"))) uint32_t xorfold(uint64_t v, unsigned n){
    uint64_t mask = (n>=64)?~0ULL:((1ULL<<n)-1);
    uint64_t r=0, x=v;
    while (x){ r ^= (x & mask); x >>= n; }
    return (uint32_t)r;
}
static __attribute__((section(".cfi"))) uint64_t prf_of(uint32_t off){
    return speck_encrypt(&g_ctx, (g_counter + off) & MASK64);
}

/* binary search entries (sorted by off) for the given offset -> index, or -1.
 * noinline: keeps the LR-derived `off` expression intact in __bb_verify
 * (inlining let the backend drop the -4, mismatching offsets). */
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

/* integrity of one entry (by index); returns the recomputed tag (reused by CFI) */
static __attribute__((section(".cfi"), noinline)) uint32_t verify_entry(int idx){
    if (idx < 0 || idx >= (int)g_nblocks) cfi_fault(0xDEADu, 0xBEEFu, 0);
    struct ledger_entry e = g_entries[idx];
    const uint8_t *cstart = text_base + e.off + 4;     /* skip the 4-byte verify call */
    uint64_t h = fnv1a64(cstart, e.clen);
    uint64_t prf = prf_of(e.off);
    uint32_t tag = xorfold(prf ^ h, BRIDGE_TAG_BITS);
    if (tag != e.tag) cfi_fault(e.off, tag, e.tag);
    return tag;
}

/* LR-based block verify: derive off from own return address, bsearch, verify. */
__attribute__((section(".cfi"), noinline))
void __bb_verify(void){
    uint32_t lr;
    __asm__ volatile("mov %0, lr" : "=r"(lr));   /* read BEFORE any bl clobbers lr */
    /* Cortex-M sets the Thumb bit (bit 0) in LR; clear it to get the real
     * return address, which is the instruction right after `bl __bb_verify`
     * = text_base + off + 4, so off = lr - text_base - 4. */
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
    g_shadow[g_depth++] = g_entries[idx].tag;       /* push precomputed tag (no Speck) */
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
    g_counter  = g_ledger_img.counter;
    speck_init(&g_ctx, g_ledger_img.key);
    g_entries = g_ledger_img.entries;
    g_id2off  = g_ledger_img.id2off;
    sh_write0("BRIDGE ledger loaded (embedded)\n");
}
