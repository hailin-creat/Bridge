#include "ledger.h"
#include "semihost.h"
#include "speck.h"
#include <stdint.h>

extern char __text_start__;            /* linker symbol (.text start) */
static const uint8_t *text_base = (const uint8_t*)&__text_start__;

static speck_ctx_t g_ctx;
static uint64_t g_counter;
static uint32_t g_nblocks;
static struct ledger_entry g_ledger[1024];     /* up to 1024 blocks */
static uint32_t g_shadow[BRIDGE_SHADOW_DEPTH];   /* CFI: stores stored tags (uint32) */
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

/* ---- tiny parsers (no libc) ---- */
static int parse_dec(const char **pp){
    int v=0; while(**pp>='0'&&**pp<='9'){ v=v*10+(**pp-'0'); (*pp)++; } return v;
}
static uint32_t hexnyb(char c){ return (c<='9')?(c-'0'):( (c|0x20)-'a'+10 ); }
static uint32_t parse_hex32(const char **pp){
    uint32_t v=0; for(int i=0;i<8;i++){ v=(v<<4)|hexnyb(**pp); (*pp)++; } return v;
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

/* ---- loader ---- */
static int hexnyb2(char c){ return (c<='9')?(c-'0'):( (c|0x20)-'a'+10 ); }

static void load_parameter(void){
    int fd = sh_open("parameter.txt", 1);
    if (fd < 0){ sh_write0("ERR parameter.txt\n"); sh_exit(2); }
    static char buf[160];
    unsigned req = sizeof(buf)-1;
    int notread = sh_read(fd, buf, req);
    buf[req - (unsigned)notread] = 0;                /* NUL-terminate */
    /* parse Counter: <dec> */
    const char *p = buf;
    while (*p && *p != 'C') p++;                      /* find "Counter:" */
    while (*p && !(*p >= '0' && *p <= '9')) p++;
    g_counter = 0;
    while (*p >= '0' && *p <= '9'){ g_counter = g_counter*10 + (*p-'0'); p++; }
    /* parse Key: <32 hex> -- skip past the "Key:" label; its 'e' is a hex
     * digit, so we cannot just skip non-hex chars (we would stop on the 'e'). */
    while (*p && *p != 'K') p++;                      /* find "Key:" */
    while (*p && *p != ':') p++;                      /* skip to ':' */
    p++;                                              /* past ':' */
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    uint8_t bytes[16];
    for (int i = 0; i < 16; i++) bytes[i] = (uint8_t)((hexnyb2(p[2*i]) << 4) | hexnyb2(p[2*i+1]));
    uint32_t k[4];
    for (int i = 0; i < 4; i++)
        k[i] = (uint32_t)bytes[4*i] | ((uint32_t)bytes[4*i+1] << 8) |
               ((uint32_t)bytes[4*i+2] << 16) | ((uint32_t)bytes[4*i+3] << 24);
    speck_init(&g_ctx, k);
}

static void load_ledger(void){
    int fd = sh_open("Ledger.txt", 1);
    if (fd < 0){ sh_write0("ERR Ledger.txt\n"); sh_exit(3); }
    static char buf[8192];
    unsigned req = sizeof(buf)-1;
    int notread = sh_read(fd, buf, req);
    buf[req - (unsigned)notread] = 0;
    const char *p = buf; g_nblocks = 0;
    while (*p){
        uint32_t tag = parse_hex32(&p);
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '(') p++;
        uint32_t off = (uint32_t)parse_dec(&p);
        if (*p == ',') p++;
        while (*p == ' ') p++;
        uint32_t clen = (uint32_t)parse_dec(&p);
        while (*p == ')' || *p == '%' || *p == ' ' || *p == '\n' || *p == '\r') p++;
        if (g_nblocks < 1024){
            g_ledger[g_nblocks].off  = off;
            g_ledger[g_nblocks].clen = (uint16_t)clen;
            g_ledger[g_nblocks].tag  = tag;
            g_nblocks++;
        }
    }
}

__attribute__((section(".text.cfi"), noinline))
void bridge_init(void){
    g_depth = 0;
    load_parameter();
    load_ledger();
    sh_write0("BRIDGE ledger loaded\n");
}
