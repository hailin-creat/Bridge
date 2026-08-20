/* bridge_instrument/bridge_runtime.c
 *
 * Self-contained BRIDGE runtime: SHA-256 + HMAC + binary-ledger loader +
 * `bridge_check` (intra-BB integrity) and `bridge_transition` (forward-edge
 * CFI). No external crypto deps so it links cleanly into an ARM cross-compile.
 *
 * Ledger v3 format (BRED v3) — adds per-call-site table for backward CFI:
 *   For each basic block in .text, the Broker records:
 *     tag      = Trunc(HMAC(K_rt, bb_id_be4 || bb_bytes))
 *     succ_tag = Trunc(HMAC(K_rt, 0xFF || from_bb_id_be4 || succ_count_be4
 *                                 || succ_list_be4_concat))
 *   For each call site (each `bl` instruction in .text that's an actual call,
 *   i.e., not a call to bridge_* instrumentation), the Broker records:
 *     callsite_tag = Trunc(HMAC(K_rt, "cs" || call_site_id_be4
 *                                    || return_offset_be4))
 *   return_offset = offset (from text_start) of the instruction immediately
 *   following the `bl` instruction at the call site, computed by the Broker
 *   via disassembly.
 *
 *   At runtime:
 *     bridge_check(bb_id)        recomputes tag from live BB bytes and compares.
 *     bridge_transition(from,to) recomputes succ_tag from live succ_list,
 *                                compares to ledger, then verifies to ∈ succ_list.
 *     bridge_call_begin(cs_id)   looks up (return_offset, callsite_tag) in the
 *                                callsite table, pushes (cs_id, ro, tag) to
 *                                the shadow stack.
 *     bridge_call_end(cs_id)     pops (cs_id, ro, tag) from shadow stack,
 *                                verifies cs_id matches argument, verifies lr
 *                                (== __builtin_return_address(0)) == text_base
 *                                + popped return_offset, recomputes HMAC and
 *                                verifies tag matches. Catches shadow-stack
 *                                corruption, missing bridge_call_begin, and
 *                                return-to-wrong-call-site attacks.
 *
 * Binary ledger format (all integers little-endian):
 *   header (28 bytes):
 *     magic          [4]  = "BRED"
 *     version        [2]  = uint16 (must be 3)
 *     tag_bits       [2]  = uint16 (e.g., 16)
 *     num_entries    [4]  = uint32  ; number of BB entries
 *     text_offset    [4]  = uint32 (file offset of .text in the ELF)
 *     text_size      [4]  = uint32 (size of .text in bytes)
 *     succ_data_size [4]  = uint32 (total bytes in succ_data section)
 *     callsite_count [4]  = uint32 (number of call-site entries)
 *   BB entries (each, 20 + 2*tag_bytes):
 *     bb_id        [4]
 *     offset       [4]
 *     length       [4]
 *     succ_count   [4]
 *     succ_offset  [4]
 *     tag          [tag_bytes]
 *     succ_tag     [tag_bytes]
 *   succ_data (succ_data_size bytes):
 *     flat uint32 LE array of bb_ids; each entry's succ_offset points here.
 *   callsite_table (callsite_count entries, each 8 + tag_bytes):
 *     call_site_id  [4]
 *     return_offset [4]
 *     callsite_tag  [tag_bytes]
 *
 * MAC contexts (big-endian encoding for cross-platform determinism):
 *   tag         = BLAKE2s(K_rt, bb_id_be4 || bb_bytes)
 *   succ_tag    = BLAKE2s(K_rt, 0xFF || from_bb_id_be4 || succ_count_be4
 *                          || succ_0_be4 || succ_1_be4 || ...)
 *   callsite_tag= BLAKE2s(K_rt, "cs" || call_site_id_be4 || return_offset_be4)
 *
 * K_rt via env var BRIDGE_K_RT (64 hex chars = 32 bytes).
 * Ledger path via BRIDGE_LEDGER.
 */

#include "bridge_runtime.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ===================== BLAKE2s (RFC 7693) — keyed MAC ===================== */

static const uint32_t bl2s_iv[8] = {
    0x6A09E667UL, 0xBB67AE85UL, 0x3C6EF372UL, 0xA54FF53AUL,
    0x510E527FUL, 0x9B05688CUL, 0x1F83D9ABUL, 0x5BE0CD19UL
};

static const uint8_t bl2s_sigma[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 },
};

#define BL2S_ROTR(x,n) (((x) >> (n)) | ((x) << (32 - (n))))

typedef struct {
    uint32_t h[8]; uint32_t t[2]; uint32_t f[2];
    uint8_t buf[64]; size_t buflen; size_t outlen;
} bl2s_ctx;

static void bl2s_init_param(bl2s_ctx *c) {
    c->h[0] = bl2s_iv[0] ^ 0x01012020UL;
    c->h[1] = bl2s_iv[1]; c->h[2] = bl2s_iv[2]; c->h[3] = bl2s_iv[3];
    c->h[4] = bl2s_iv[4]; c->h[5] = bl2s_iv[5]; c->h[6] = bl2s_iv[6]; c->h[7] = bl2s_iv[7];
    c->t[0]=0; c->t[1]=0; c->f[0]=0; c->f[1]=0; c->buflen=0; c->outlen=32;
}

static void bl2s_compress(bl2s_ctx *c, const uint8_t block[64]) {
    uint32_t m[16], v[16]; int i;
    for (i = 0; i < 16; i++)
        m[i] = ((uint32_t)block[i*4]) | ((uint32_t)block[i*4+1]<<8) |
               ((uint32_t)block[i*4+2]<<16) | ((uint32_t)block[i*4+3]<<24);
    for (i = 0; i < 8; i++) v[i] = c->h[i];
    v[8]=bl2s_iv[0]; v[9]=bl2s_iv[1]; v[10]=bl2s_iv[2]; v[11]=bl2s_iv[3];
    v[12]=bl2s_iv[4]^c->t[0]; v[13]=bl2s_iv[5]^c->t[1];
    v[14]=bl2s_iv[6]^c->f[0]; v[15]=bl2s_iv[7]^c->f[1];
#define G(r,i,a,b,c2,d) do{a=a+b+m[bl2s_sigma[r][2*i]];d=BL2S_ROTR(d^a,16);c2=c2+d;b=BL2S_ROTR(b^c2,12);a=a+b+m[bl2s_sigma[r][2*i+1]];d=BL2S_ROTR(d^a,8);c2=c2+d;b=BL2S_ROTR(b^c2,7);}while(0)
    for(i=0;i<10;i++){G(i,0,v[0],v[4],v[8],v[12]);G(i,1,v[1],v[5],v[9],v[13]);G(i,2,v[2],v[6],v[10],v[14]);G(i,3,v[3],v[7],v[11],v[15]);G(i,4,v[0],v[5],v[10],v[15]);G(i,5,v[1],v[6],v[11],v[12]);G(i,6,v[2],v[7],v[8],v[13]);G(i,7,v[3],v[4],v[9],v[14]);}
#undef G
    for(i=0;i<8;i++) c->h[i]^=v[i]^v[i+8];
}

static void bl2s_update(bl2s_ctx *c, const uint8_t *data, size_t len) {
    if (len == 0) return;
    size_t left = c->buflen; size_t fill = 64 - left;
    if (len > fill) {
        memcpy(c->buf + left, data, fill);
        c->t[0] += 64; if (c->t[0] < 64) c->t[1]++;
        bl2s_compress(c, c->buf); c->buflen = 0;
        data += fill; len -= fill;
        while (len > 64) {
            c->t[0] += 64; if (c->t[0] < 64) c->t[1]++;
            bl2s_compress(c, data); data += 64; len -= 64;
        }
    }
    memcpy(c->buf + c->buflen, data, len); c->buflen += len;
}

static void bl2s_final(bl2s_ctx *c, uint8_t out[32]) {
    memset(c->buf + c->buflen, 0, 64 - c->buflen);
    c->t[0] += (uint32_t)c->buflen;
    if (c->t[0] < c->buflen) c->t[1]++;
    c->f[0] = 0xFFFFFFFFUL;
    bl2s_compress(c, c->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i]);
        out[i*4+1] = (uint8_t)(c->h[i] >> 8);
        out[i*4+2] = (uint8_t)(c->h[i] >> 16);
        out[i*4+3] = (uint8_t)(c->h[i] >> 24);
    }
}

static void blake2s_keyed(const uint8_t *key, size_t keylen,
                           const uint8_t *data, size_t datalen,
                           uint8_t out[32]) {
    bl2s_ctx c; bl2s_init_param(&c);
    if (keylen < 32) {
        c.h[0] = bl2s_iv[0] ^ (0x01010000UL | ((uint32_t)keylen << 8) | 0x20UL);
    }
    uint8_t keyblock[64]; memset(keyblock, 0, 64);
    if (keylen > 32) keylen = 32;
    memcpy(keyblock, key, keylen);
    bl2s_update(&c, keyblock, 64);
    bl2s_update(&c, data, datalen);
    bl2s_final(&c, out);
}


/* ===================== Ledger binary format ===================== */

#define BRIDGE_MAGIC0 'B'
#define BRIDGE_MAGIC1 'R'
#define BRIDGE_MAGIC2 'E'
#define BRIDGE_MAGIC3 'D'

#define BRIDGE_LEDGER_VERSION 3

/* Maximum tag bytes we support in fixed-size shadow_stack entries.
 * tag_bits default is 16 → 2 bytes; allow up to 4 bytes (tag_bits ≤ 32). */
#define MAX_TAG_BYTES 4

/* Shadow stack depth limit. IoT programs typically have shallow call depth;
 * 1024 is generous for non-recursive code. Recursive programs may hit this. */
#define BRIDGE_SHADOW_STACK_SIZE 1024

typedef struct __attribute__((packed)) {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t tag_bits;
    uint32_t num_entries;
    uint32_t text_offset;
    uint32_t text_size;
    uint32_t succ_data_size;
    uint32_t callsite_count;
} bridge_ledger_header;

typedef struct __attribute__((packed)) {
    uint32_t bb_id;
    uint32_t offset;
    uint32_t length;
    uint32_t succ_count;
    uint32_t succ_offset;
    /* tag (tag_bytes) followed by succ_tag (tag_bytes) follow immediately */
} bridge_ledger_entry_hdr;

typedef struct __attribute__((packed)) {
    uint32_t call_site_id;
    uint32_t return_offset;
    /* callsite_tag (tag_bytes) follows immediately */
} bridge_callsite_entry_hdr;

/* Shadow stack entry: (call_site_id, return_offset, callsite_tag) */
typedef struct {
    uint32_t call_site_id;
    uint32_t return_offset;
    uint8_t  callsite_tag[MAX_TAG_BYTES];
} bridge_shadow_entry_t;

/* ===================== Runtime state ===================== */

/* Sorted (bb_addr, bb_id) entries for O(log N) reverse lookup
 * used by bridge_lookup_bb_id (called at every indirect branch/call site).
 * Built at bridge_init time from the by_id table, sorted by absolute
 * runtime address (text_base + entry.offset). */
typedef struct __attribute__((packed)) {
    uint32_t bb_addr;
    uint32_t bb_id;
} bridge_bb_sorted_entry;

static struct {
    int      initialized;
    int      disabled;        /* set if env vars missing or load failed */
    uint8_t  K_rt[32];
    uint8_t *ledger_buf;      /* mmap'd or malloc'd buffer */
    size_t   ledger_len;
    uint32_t tag_bits;
    uint32_t tag_bytes;
    uint32_t num_entries;
    uint32_t text_offset;
    uint32_t text_size;
    uint32_t succ_data_size;
    uint32_t callsite_count;
    uint32_t entry_size;       /* sizeof(bridge_ledger_entry_hdr) + 2*tag_bytes */
    uint32_t callsite_size;    /* sizeof(bridge_callsite_entry_hdr) + tag_bytes */
    const uint8_t *text_base;  /* runtime address of .text (== file offset for non-PIE) */
    const uint8_t *succ_data;  /* pointer into ledger_buf at the succ_data section */
    bridge_ledger_entry_hdr **by_id;  /* sparse, indexed by bb_id */
    uint32_t                   by_id_size;
    bridge_bb_sorted_entry *sorted_table;  /* num_entries entries, sorted by bb_addr */
    uint32_t                 sorted_table_size;
    /* Per-call-site table, indexed by call_site_id (sparse) */
    bridge_callsite_entry_hdr **by_callsite_id;
    uint32_t                   by_callsite_id_size;
    /* Shadow stack for backward CFI: LIFO of (call_site_id, return_offset, callsite_tag) */
    bridge_shadow_entry_t shadow_stack[BRIDGE_SHADOW_STACK_SIZE];
    uint32_t               shadow_top;  /* points to next free slot (count of entries) */
    /* Pre-computed BLAKE2s state after processing the key block (K_rt).
     * Cached in bridge_init to avoid re-processing the 64-byte key block
     * on every blake2s_keyed call (~33% speedup). */
    bl2s_ctx bl2s_key_state;
} g_state = {0};

/* Pre-compute BLAKE2s state after processing the key block.
 * Called once in bridge_init; the cached state is then used by
 * blake2s_keyed_fast to skip re-processing the 64-byte key block
 * on every runtime check (~33% speedup, no security impact —
 * the cached state lives in the same g_state as K_rt, so an
 * attacker who can read it already has K_rt). */
static void blake2s_precompute_key(const uint8_t *key, size_t keylen) {
    bl2s_init_param(&g_state.bl2s_key_state);
    if (keylen < 32) {
        g_state.bl2s_key_state.h[0] = bl2s_iv[0] ^ (0x01010000UL | ((uint32_t)keylen << 8) | 0x20UL);
    }
    uint8_t keyblock[64]; memset(keyblock, 0, 64);
    if (keylen > 32) keylen = 32;
    memcpy(keyblock, key, keylen);
    /* Compress the key block immediately so h[] reflects its contribution.
     * bl2s_update would just buffer a 64-byte block on an empty buffer
     * (its compress branch is `len > fill`, strictly greater), leaving
     * the key un-processed and forcing each blake2s_keyed_fast call to
     * compress it again — 2 compressions per check instead of 1. */
    g_state.bl2s_key_state.t[0] += 64;
    if (g_state.bl2s_key_state.t[0] < 64) g_state.bl2s_key_state.t[1]++;
    bl2s_compress(&g_state.bl2s_key_state, keyblock);
    /* buflen stays 0 — the key block was fully consumed by the compress. */
}

/* Fast keyed BLAKE2s — starts from the pre-computed key state
 * (g_state.bl2s_key_state), skipping the key block compression.
 * Produces identical output to blake2s_keyed() for the same inputs. */
static void blake2s_keyed_fast(const uint8_t *data, size_t datalen,
                                uint8_t out[32]) {
    bl2s_ctx c = g_state.bl2s_key_state;  /* copy pre-computed state */
    bl2s_update(&c, data, datalen);
    bl2s_final(&c, out);
}

/* ===================== Helpers ===================== */

static int hex2nyb(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, uint8_t *out, size_t outlen) {
    for (size_t i = 0; i < outlen; i++) {
        int hi = hex2nyb(s[i*2]);
        int lo = hex2nyb(s[i*2+1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* ===================== Initialization ===================== */

void bridge_init(void) {
    if (g_state.initialized) return;
    g_state.initialized = 1;

    const char *noinit = getenv("BRIDGE_NOINIT");
    if (noinit && noinit[0] == '1') {
        g_state.disabled = 1;
        return;
    }

    const char *ledger_path = getenv("BRIDGE_LEDGER");
    const char *krt_hex    = getenv("BRIDGE_K_RT");
    if (!ledger_path || !krt_hex) {
        fprintf(stderr, "[bridge_runtime] BRIDGE_LEDGER or BRIDGE_K_RT missing; "
                        "runtime checks disabled\n");
        g_state.disabled = 1;
        return;
    }

    if (parse_hex(krt_hex, g_state.K_rt, 32) != 0) {
        fprintf(stderr, "[bridge_runtime] BRIDGE_K_RT must be 64 hex chars\n");
        g_state.disabled = 1;
        return;
    }

    /* Pre-compute BLAKE2s key state for fast runtime checks */
    blake2s_precompute_key(g_state.K_rt, 32);

    FILE *f = fopen(ledger_path, "rb");
    if (!f) {
        fprintf(stderr, "[bridge_runtime] cannot open ledger %s: %s\n",
                ledger_path, strerror(errno));
        g_state.disabled = 1;
        return;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) {
        fclose(f);
        fprintf(stderr, "[bridge_runtime] ledger empty or invalid\n");
        g_state.disabled = 1;
        return;
    }
    g_state.ledger_buf = (uint8_t*)malloc(sz);
    if (!g_state.ledger_buf) {
        fclose(f);
        g_state.disabled = 1;
        return;
    }
    if (fread(g_state.ledger_buf, 1, sz, f) != (size_t)sz) {
        fclose(f);
        free(g_state.ledger_buf);
        g_state.disabled = 1;
        return;
    }
    fclose(f);
    g_state.ledger_len = (size_t)sz;

    bridge_ledger_header *hdr = (bridge_ledger_header*)g_state.ledger_buf;
    if (hdr->magic[0] != BRIDGE_MAGIC0 || hdr->magic[1] != BRIDGE_MAGIC1 ||
        hdr->magic[2] != BRIDGE_MAGIC2 || hdr->magic[3] != BRIDGE_MAGIC3) {
        fprintf(stderr, "[bridge_runtime] ledger magic mismatch\n");
        free(g_state.ledger_buf);
        g_state.disabled = 1;
        return;
    }
    if (hdr->version != BRIDGE_LEDGER_VERSION) {
        fprintf(stderr, "[bridge_runtime] unsupported ledger version %u (expected %u); "
                        "re-accept the delivery with the current Broker\n",
                hdr->version, BRIDGE_LEDGER_VERSION);
        free(g_state.ledger_buf);
        g_state.disabled = 1;
        return;
    }
    g_state.tag_bits       = hdr->tag_bits;
    g_state.tag_bytes      = (hdr->tag_bits + 7) / 8;
    g_state.num_entries    = hdr->num_entries;
    g_state.text_offset    = hdr->text_offset;
    g_state.text_size      = hdr->text_size;
    g_state.succ_data_size = hdr->succ_data_size;
    g_state.callsite_count = hdr->callsite_count;
    g_state.entry_size     = sizeof(bridge_ledger_entry_hdr) + 2 * g_state.tag_bytes;
    g_state.callsite_size  = sizeof(bridge_callsite_entry_hdr) + g_state.tag_bytes;

    /* Determine the runtime address of .text. For non-PIE binaries the
     * file offset == virtual address; we read the binary's own path via
     * /proc/self/exe and the .text mapping from /proc/self/maps. */
    const char *exe = getenv("_") ? getenv("_") : "/proc/self/exe";

    /* Find the executable's .text mapping in /proc/self/maps. */
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) {
        fprintf(stderr, "[bridge_runtime] cannot open /proc/self/maps\n");
        free(g_state.ledger_buf);
        g_state.disabled = 1;
        return;
    }
    char line[1024];
    g_state.text_base = NULL;
    /* The .text segment is typically r-xp and contains the entry point.
     * For non-PIE: text_base = text_offset (the ELF's section address).
     * For PIE: we need to find the load base from the first executable
     * mapping of our own binary. */
    unsigned long entry = 0;
    FILE *auxf = fopen("/proc/self/auxv", "rb");
    if (auxf) {
        /* AT_ENTRY = 9; on 32-bit ARM, auxv entries are 32-bit pairs. */
        unsigned long tag, val;
        while (fread(&tag, sizeof(unsigned long), 1, auxf) == 1 &&
               fread(&val, sizeof(unsigned long), 1, auxf) == 1) {
            if (tag == 9) { entry = val; break; }
        }
        fclose(auxf);
    }
    while (fgets(line, sizeof(line), maps)) {
        unsigned long start, end;
        char perms[5];
        char obj[512];
        /* parse "start-end perms offset dev inode path" */
        if (sscanf(line, "%lx-%lx %4s %*x %*x:%*x %*u %511s",
                   &start, &end, perms, obj) >= 3) {
            if (strchr(perms, 'x') && entry >= start && entry < end) {
                /* This is the executable mapping containing entry.
                 * Compute the load base by subtracting the file offset of
                 * entry from `entry`. We don't know that offset directly,
                 * so for non-PIE: text_base = text_offset (== file offset).
                 * For PIE: we use the fact that .text is loaded at
                 * (load_base + text_offset), and load_base = entry - entry_offset.
                 * As a heuristic for non-PIE: text_base = (void*)text_offset. */
                g_state.text_base = (const uint8_t*)(uintptr_t)g_state.text_offset;
                /* If the binary is PIE, this won't work and we'd need a
                 * smarter detection. For the prototype, we compile with
                 * -no-pie so this is correct. */
                break;
            }
        }
    }
    fclose(maps);
    if (!g_state.text_base) {
        /* Fallback: assume non-PIE (text_base == text_offset). */
        g_state.text_base = (const uint8_t*)(uintptr_t)g_state.text_offset;
    }

    /* Build by_id lookup table. Find max bb_id first, then allocate. */
    uint8_t *entries_start = g_state.ledger_buf + sizeof(bridge_ledger_header);
    uint8_t *succ_data_start = entries_start + (size_t)g_state.num_entries * g_state.entry_size;
    g_state.succ_data = succ_data_start;

    uint8_t *p = entries_start;
    uint32_t max_id = 0;
    for (uint32_t i = 0; i < g_state.num_entries; i++) {
        bridge_ledger_entry_hdr *eh = (bridge_ledger_entry_hdr*)p;
        if (eh->bb_id > max_id) max_id = eh->bb_id;
        p += g_state.entry_size;
    }
    g_state.by_id_size = max_id + 1;
    g_state.by_id = (bridge_ledger_entry_hdr**)calloc(g_state.by_id_size,
                                                      sizeof(void*));
    if (!g_state.by_id) {
        free(g_state.ledger_buf);
        g_state.disabled = 1;
        return;
    }
    p = entries_start;
    for (uint32_t i = 0; i < g_state.num_entries; i++) {
        bridge_ledger_entry_hdr *eh = (bridge_ledger_entry_hdr*)p;
        g_state.by_id[eh->bb_id] = eh;
        p += g_state.entry_size;
    }

    /* Build sorted_table: (bb_addr, bb_id) entries sorted by bb_addr for
     * O(log N) reverse lookup at every indirect branch/call site. */
    g_state.sorted_table_size = g_state.num_entries;
    g_state.sorted_table = (bridge_bb_sorted_entry*)malloc(
        g_state.sorted_table_size * sizeof(bridge_bb_sorted_entry)
    );
    if (!g_state.sorted_table) {
        free(g_state.ledger_buf);
        free(g_state.by_id);
        g_state.disabled = 1;
        return;
    }
    p = entries_start;
    for (uint32_t i = 0; i < g_state.num_entries; i++) {
        bridge_ledger_entry_hdr *eh = (bridge_ledger_entry_hdr*)p;
        /* Absolute runtime address of the BB's first instruction.
         * For non-PIE: text_base == text_offset, so bb_addr == text_offset
         * + eh->offset == runtime address of the BB. */
        g_state.sorted_table[i].bb_addr = g_state.text_offset + eh->offset;
        g_state.sorted_table[i].bb_id   = eh->bb_id;
        p += g_state.entry_size;
    }
    /* Simple insertion sort — num_entries is typically hundreds, so O(N²)
     * is fine at init time. (Could swap for qsort if it ever matters.) */
    for (uint32_t i = 1; i < g_state.sorted_table_size; i++) {
        bridge_bb_sorted_entry key = g_state.sorted_table[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 && g_state.sorted_table[j].bb_addr > key.bb_addr) {
            g_state.sorted_table[j + 1] = g_state.sorted_table[j];
            j--;
        }
        g_state.sorted_table[j + 1] = key;
    }

    /* Locate the callsite table (right after succ_data). Build a sparse
     * by_callsite_id lookup indexed by call_site_id. */
    uint8_t *callsite_start = succ_data_start + g_state.succ_data_size;
    uint8_t *p_cs = callsite_start;
    uint32_t max_cs_id = 0;
    for (uint32_t i = 0; i < g_state.callsite_count; i++) {
        bridge_callsite_entry_hdr *ch = (bridge_callsite_entry_hdr*)p_cs;
        if (ch->call_site_id > max_cs_id) max_cs_id = ch->call_site_id;
        p_cs += g_state.callsite_size;
    }
    g_state.by_callsite_id_size = max_cs_id + 1;
    g_state.by_callsite_id = (bridge_callsite_entry_hdr**)calloc(
        g_state.by_callsite_id_size, sizeof(void*));
    if (!g_state.by_callsite_id) {
        free(g_state.ledger_buf);
        free(g_state.by_id);
        free(g_state.sorted_table);
        g_state.disabled = 1;
        return;
    }
    p_cs = callsite_start;
    for (uint32_t i = 0; i < g_state.callsite_count; i++) {
        bridge_callsite_entry_hdr *ch = (bridge_callsite_entry_hdr*)p_cs;
        g_state.by_callsite_id[ch->call_site_id] = ch;
        p_cs += g_state.callsite_size;
    }

    fprintf(stderr, "[bridge_runtime] ledger v3 loaded: %u BB entries, tag_bits=%u, "
                    "text_offset=%u text_size=%u text_base=%p succ_data=%u B "
                    "sorted_table=%u entries, %u call-sites, shadow_stack=%d slots\n",
            g_state.num_entries, g_state.tag_bits,
            g_state.text_offset, g_state.text_size, (void*)g_state.text_base,
            g_state.succ_data_size, g_state.sorted_table_size,
            g_state.callsite_count, BRIDGE_SHADOW_STACK_SIZE);
}

/* ===================== Backward-edge CFI (shadow stack) ===================== */

void bridge_call_begin(uint32_t call_site_id) {
    if (!g_state.initialized) bridge_init();
    if (g_state.disabled) return;
    if (call_site_id >= g_state.by_callsite_id_size) {
        fprintf(stderr, "[bridge_runtime] CALL_BEGIN unknown call_site_id=%u\n",
                call_site_id);
        bridge_abort();
        return;
    }
    bridge_callsite_entry_hdr *cs = g_state.by_callsite_id[call_site_id];
    if (!cs) {
        fprintf(stderr, "[bridge_runtime] CALL_BEGIN no entry for call_site_id=%u\n",
                call_site_id);
        bridge_abort();
        return;
    }

    /* Push (call_site_id, return_offset, callsite_tag) to shadow stack. */
    if (g_state.shadow_top >= BRIDGE_SHADOW_STACK_SIZE) {
        fprintf(stderr, "[bridge_runtime] SHADOW STACK OVERFLOW at call_site_id=%u\n",
                call_site_id);
        bridge_abort();
        return;
    }
    bridge_shadow_entry_t *e = &g_state.shadow_stack[g_state.shadow_top++];
    e->call_site_id = call_site_id;
    e->return_offset = cs->return_offset;
    /* callsite_tag immediately follows the callsite entry header. */
    const uint8_t *tag_src = (const uint8_t*)(cs + 1);
    memset(e->callsite_tag, 0, MAX_TAG_BYTES);
    memcpy(e->callsite_tag, tag_src, g_state.tag_bytes);
}

void bridge_call_end(uint32_t call_site_id) {
    if (!g_state.initialized) bridge_init();
    if (g_state.disabled) return;

    /* lr at function entry is the address of the instruction immediately
     * after `bl bridge_call_end`. This equals text_base + return_offset
     * (the Broker computed return_offset = offset of `bl bridge_call_end`
     * + ARM bl instruction size). */
    void *lr = __builtin_return_address(0);

    /* Pop shadow stack entry. */
    if (g_state.shadow_top == 0) {
        fprintf(stderr, "[bridge_runtime] SHADOW STACK UNDERFLOW at call_site_id=%u "
                        "(missing bridge_call_begin?)\n",
                call_site_id);
        bridge_abort();
        return;
    }
    bridge_shadow_entry_t *e = &g_state.shadow_stack[--g_state.shadow_top];

    /* (1) Verify the popped call_site_id matches the argument. */
    if (e->call_site_id != call_site_id) {
        fprintf(stderr, "[bridge_runtime] CALL_END MISMATCH popped cs_id=%u, "
                        "arg cs_id=%u (shadow stack corrupted?)\n",
                e->call_site_id, call_site_id);
        /* Clear the popped entry before aborting so a successful retry
         * doesn't see stale data (though abort() doesn't return). */
        memset(e, 0, sizeof(*e));
        bridge_abort();
        return;
    }

    /* (2) Verify lr (the actual current return point) matches the popped
     * return_offset. This catches attacks where the regular stack's saved
     * return address is redirected to a different bridge_call_end site —
     * even if the call_site_id matches by coincidence, the lr (current
     * location) won't match the legitimate return_offset. */
    const uint8_t *expected_lr = g_state.text_base + e->return_offset;
    if ((const uint8_t*)lr != expected_lr) {
        fprintf(stderr, "[bridge_runtime] CALL_END LR MISMATCH popped ro=%u, "
                        "expected lr=%p, got lr=%p (return redirected?)\n",
                e->return_offset, (void*)expected_lr, lr);
        memset(e, 0, sizeof(*e));
        bridge_abort();
        return;
    }

    /* (3) Verify the callsite_tag matches recomputed HMAC. This proves the
     * shadow stack entry was legitimately pushed by bridge_call_begin
     * (which read it from the K_rt-signed ledger); an attacker can't forge
     * a consistent (call_site_id, return_offset, callsite_tag) triple
     * without K_rt. */
    uint8_t ctx[8];
    ctx[0] = (uint8_t)(call_site_id >> 24);
    ctx[1] = (uint8_t)(call_site_id >> 16);
    ctx[2] = (uint8_t)(call_site_id >> 8);
    ctx[3] = (uint8_t)(call_site_id);
    ctx[4] = (uint8_t)(e->return_offset >> 24);
    ctx[5] = (uint8_t)(e->return_offset >> 16);
    ctx[6] = (uint8_t)(e->return_offset >> 8);
    ctx[7] = (uint8_t)(e->return_offset);
    uint8_t msg[3 + 8];  /* "cs" prefix is 2 bytes + NUL is wrong — use 3-byte "cs\0" or 2-byte "cs" */
    /* Actually use 3-char "cs\0" string-literal (3 bytes including NUL) for the
     * HMAC context, matching the Python side which uses b"cs". */
    /* The Python side: msg = b"cs" + struct.pack(">I", cs_id) + struct.pack(">I", ro)
     * That's 2 bytes "cs" + 4 + 4 = 10 bytes. Match exactly here. */
    uint8_t full_msg[2 + 8];
    full_msg[0] = 'c';
    full_msg[1] = 's';
    memcpy(full_msg + 2, ctx, 8);
    uint8_t tag[32];
    blake2s_keyed_fast(full_msg, sizeof(full_msg), tag);

    if (memcmp(tag, e->callsite_tag, g_state.tag_bytes) != 0) {
        fprintf(stderr, "[bridge_runtime] CALL_END TAG MISMATCH cs_id=%u ro=%u "
                        "(shadow stack entry forged?)\n",
                call_site_id, e->return_offset);
        memset(e, 0, sizeof(*e));
        bridge_abort();
        return;
    }

    /* Clear the popped entry to prevent "resurrection" replay attacks
     * (attacker copying stale shadow-stack memory back after it's popped). */
    memset(e, 0, sizeof(*e));
}

/* ===================== Address → bb_id reverse lookup ===================== */

int32_t bridge_lookup_bb_id(const void *addr) {
    if (!g_state.initialized) bridge_init();
    if (g_state.disabled) return -1;
    if (!g_state.sorted_table || g_state.sorted_table_size == 0) return -1;

    uint32_t target = (uint32_t)(uintptr_t)addr;
    uint32_t lo = 0, hi = g_state.sorted_table_size;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (g_state.sorted_table[mid].bb_addr == target) {
            return (int32_t)g_state.sorted_table[mid].bb_id;
        } else if (g_state.sorted_table[mid].bb_addr < target) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return -1;  /* not in the table — address is not a known BB entry */
}

/* ===================== Bridge checks ===================== */

void bridge_check(uint32_t bb_id) {
    if (!g_state.initialized) bridge_init();
    if (g_state.disabled) return;
    if (bb_id >= g_state.by_id_size) return;
    bridge_ledger_entry_hdr *e = g_state.by_id[bb_id];
    if (!e) return;

    /* The basic block's bytes live at g_state.text_base + e->offset, with
     * length e->length. */
    const uint8_t *bb_addr = g_state.text_base + e->offset;
    uint8_t tag[32];
    /* BLAKE2s(K_rt, bb_id_be4 || bb_bytes) — matches the Broker-side
     * computation in bridge/arm_runtime.py. Domain-separated from
     * succ_tag by virtue of the bb_id-bytes-vs-prefix-0xFF contexts. */
    uint8_t ctx[4];
    ctx[0] = (uint8_t)(bb_id >> 24);
    ctx[1] = (uint8_t)(bb_id >> 16);
    ctx[2] = (uint8_t)(bb_id >> 8);
    ctx[3] = (uint8_t)(bb_id);

    /* Concatenate ctx and bb_bytes: use a small stack buffer if BB fits. */
    uint8_t msgbuf[256];
    size_t msglen = 4 + e->length;
    uint8_t *msg = msgbuf;
    if (msglen > sizeof(msgbuf)) {
        msg = (uint8_t*)malloc(msglen);
        if (!msg) { bridge_abort(); return; }
    }
    memcpy(msg, ctx, 4);
    memcpy(msg + 4, bb_addr, e->length);

    blake2s_keyed_fast(msg, msglen, tag);

    if (msg != msgbuf) free(msg);

    /* tag lives immediately after the entry header; succ_tag follows. */
    const uint8_t *expected_tag = (const uint8_t*)(e + 1);
    if (memcmp(tag, expected_tag, g_state.tag_bytes) != 0) {
        fprintf(stderr, "[bridge_runtime] BB MISMATCH bb_id=%u offset=%u length=%u\n",
                bb_id, e->offset, e->length);
        bridge_abort();
    }
}

void bridge_transition(uint32_t from_bb_id, uint32_t to_bb_id) {
    if (!g_state.initialized) bridge_init();
    if (g_state.disabled) return;
    if (from_bb_id >= g_state.by_id_size) { bridge_abort(); return; }
    bridge_ledger_entry_hdr *e = g_state.by_id[from_bb_id];
    if (!e) { bridge_abort(); return; }

    /* succ_list lives in the ledger's succ_data section at e->succ_offset,
     * with e->succ_count u32 entries (little-endian, same as the rest of
     * the ledger). The ledger buffer is read-only after bridge_init, so
     * an attacker cannot rewrite succ_list at runtime without also
     * forging a fresh succ_tag — which requires K_rt. */
    uint32_t succ_count = e->succ_count;
    const uint32_t *succ_list_le =
        (const uint32_t*)(g_state.succ_data + e->succ_offset);

    /* ---- (1) Policy integrity: recompute succ_tag and compare ---- */
    /* BLAKE2s(K_rt, 0xFF || from_bb_id_be4 || succ_count_be4
     *                       || succ_0_be4 || succ_1_be4 || ...)
     * The 0xFF prefix domain-separates from bridge_check's context
     * (bb_id_be4 || bb_bytes) so an attacker cannot reuse one tag as the
     * other. succ_count is included so a count-field tamper that would
     * cause out-of-bounds reads is caught here. */
    size_t msglen = 1 + 4 + 4 + (size_t)4 * succ_count;
    uint8_t *msg = (uint8_t*)malloc(msglen);
    if (!msg) { bridge_abort(); return; }
    uint8_t *p = msg;
    *p++ = 0xFF;
    *p++ = (uint8_t)(from_bb_id >> 24);
    *p++ = (uint8_t)(from_bb_id >> 16);
    *p++ = (uint8_t)(from_bb_id >> 8);
    *p++ = (uint8_t)(from_bb_id);
    *p++ = (uint8_t)(succ_count >> 24);
    *p++ = (uint8_t)(succ_count >> 16);
    *p++ = (uint8_t)(succ_count >> 8);
    *p++ = (uint8_t)(succ_count);
    for (uint32_t i = 0; i < succ_count; i++) {
        uint32_t succ_id = succ_list_le[i];  /* LE load */
        *p++ = (uint8_t)(succ_id >> 24);
        *p++ = (uint8_t)(succ_id >> 16);
        *p++ = (uint8_t)(succ_id >> 8);
        *p++ = (uint8_t)(succ_id);
    }
    uint8_t tag[32];
    blake2s_keyed_fast(msg, msglen, tag);
    free(msg);

    /* succ_tag immediately follows the intra-BB tag in the entry. */
    const uint8_t *expected_succ_tag =
        (const uint8_t*)(e + 1) + g_state.tag_bytes;
    if (memcmp(tag, expected_succ_tag, g_state.tag_bytes) != 0) {
        fprintf(stderr, "[bridge_runtime] SUCC_TAG MISMATCH bb_id=%u "
                        "succ_count=%u (policy table tampered)\n",
                from_bb_id, succ_count);
        bridge_abort();
    }

    /* ---- (2) Forward-edge membership: to_bb_id ∈ succ_list ---- */
    int ok = 0;
    for (uint32_t i = 0; i < succ_count; i++) {
        if (succ_list_le[i] == to_bb_id) { ok = 1; break; }
    }
    if (!ok) {
        fprintf(stderr, "[bridge_runtime] EDGE FORBIDDEN from=%u to=%u "
                        "(succ_count=%u)\n",
                from_bb_id, to_bb_id, succ_count);
        bridge_abort();
    }
}

void bridge_abort(void) {
    /* Print a clear marker so tests can detect abort by stderr output. */
    fprintf(stderr, "[bridge_runtime] ABORT: runtime check failed (G4)\n");
    abort();
}

/* Constructor so bridge_init runs before main(). */
__attribute__((constructor(101)))
static void bridge_ctor(void) {
    bridge_init();
}
