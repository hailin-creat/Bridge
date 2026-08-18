#include "ledger.h"
#include "semihost.h"
#include "speck.h"
#include <stdint.h>

extern char __text_start__;            /* linker symbol (.text start) */
static const uint8_t *text_base = (const uint8_t*)&__text_start__;

/* Embedded ledger image -- reserved .ledger section, patched post-link by
 * gen_ledger.py. Non-zero initializer (magic) keeps it PROGBITS (loaded into
 * SRAM by QEMU -kernel) so the patch lands in the ELF file. */
__attribute__((section(".ledger")))
struct bridge_image g_ledger_img = { .magic = BRIDGE_MAGIC };

static speck_ctx_t g_ctx;
static uint64_t g_counter;
static uint32_t g_nblocks;
static struct ledger_entry *g_ledger;          /* -> g_ledger_img.entries */
static uint32_t g_shadow[BRIDGE_SHADOW_DEPTH]; /* CFI: stores stored tags (uint32) */
static uint32_t g_depth;

static uint64_t fnv1a64(const uint8_t *p, unsigned len){
    uint64_t h = 0xcbf29ce484222325ULL;
    for (unsigned i=0;i<len;i++){ h ^= p[i]; h *= 0x100000001b3ULL; }
    return h;
}
static uint32_t xorfold(uint64_t v, unsigned n){
    uint64_t mask = (n>=64)?~0ULL:((1ULL<<n)-1);
    uint64_t r=0, x=v;
    while (x){ r ^= (x & mask); x >>= n; }
    return (uint32_t)r;
}
static uint64_t prf_of(uint32_t off){
    return speck_encrypt(&g_ctx, (g_counter + off) & 0xFFFFFFFFFFFFFFFFULL);
}

/* verify core: integrity of block id; returns the computed tag (reused by CFI).
 * CFI compares this tag to the tag pushed at the call site (ledger[cont].tag),
 * so backward CFI costs 0 extra Speck -- the tag is already computed here for
 * integrity, and the push is just a memory read of the precomputed ledger tag. */
static uint32_t verify_block(uint32_t id){
    if (id >= g_nblocks) cfi_fault(id, 0xDEADu, 0xBEEFu);
    struct ledger_entry e = g_ledger[id];
    const uint8_t *cstart = text_base + e.off + 4;     /* skip the 4-byte verify call */
    uint64_t h = fnv1a64(cstart, e.clen);
    uint64_t prf = prf_of(e.off);
    uint32_t tag = xorfold(prf ^ h, BRIDGE_TAG_BITS);
    if (tag != e.tag) cfi_fault(id, tag, e.tag);
    return tag;
}

__attribute__((section(".text.cfi"), noinline))
void __bb_verify(uint32_t id){ (void)verify_block(id); }

__attribute__((section(".text.cfi"), noinline))
void __bb_verify_ret(uint32_t id){
    uint32_t tag = verify_block(id);                /* integrity; reuses tag for CFI */
    if (g_depth == 0) cfi_fault(id, 0u, 1u);
    uint32_t expected = g_shadow[--g_depth];        /* = ledger[cont].tag pushed at call */
    if (tag != expected) cfi_fault(id, tag, expected);
}

__attribute__((section(".text.cfi"), noinline))
void __cfi_call(uint32_t cont_id){
    if (cont_id >= g_nblocks) cfi_fault(cont_id, 0xDEADu, 0xBEEFu);
    if (g_depth >= BRIDGE_SHADOW_DEPTH) cfi_fault(cont_id, 0u, 2u);
    g_shadow[g_depth++] = g_ledger[cont_id].tag;    /* push precomputed tag (no Speck) */
}

/* ---- init: read the embedded ledger image from SRAM (no file I/O) ---- */
__attribute__((section(".text.cfi"), noinline))
void bridge_init(void){
    g_depth = 0;
    if (g_ledger_img.magic != BRIDGE_MAGIC){ sh_write0("ERR ledger magic\n"); sh_exit(4); }
    if (g_ledger_img.nblocks == 0 || g_ledger_img.nblocks > BRIDGE_N_MAX){
        sh_write0("ERR ledger nblocks\n"); sh_exit(5);
    }
    g_nblocks = g_ledger_img.nblocks;
    g_counter = g_ledger_img.counter;
    speck_init(&g_ctx, g_ledger_img.key);
    g_ledger  = g_ledger_img.entries;
    sh_write0("BRIDGE ledger loaded (embedded)\n");
}
