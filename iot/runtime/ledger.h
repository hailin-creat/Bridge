#ifndef BRIDGE_LEDGER_H
#define BRIDGE_LEDGER_H
#include <stdint.h>
#define BRIDGE_TAG_BITS 32
#define BRIDGE_SHADOW_DEPTH 64

struct ledger_entry { uint32_t off; uint16_t clen; uint32_t tag; };

/* Embedded ledger image -- reserved .ledger section, patched post-link by
 * gen_ledger.py. The runtime reads it straight from SRAM (no file I/O).
 *
 * The tag is now Half-SipHash (hsiphash_block) directly over (off || content)
 * with a 128-bit key -- replaces the old (Speck position-PRF ⊕ FNV content ⊕
 * fold). 32-bit-native ARX, no 64-bit emulation on the Cortex-M3.
 *
 * __bb_verify is LR-based (no arg): it derives the block's offset from its own
 * LR (off = (lr & ~1) - text_base - 4; & ~1 clears the Cortex-M Thumb bit) and
 * binary-searches `entries` (sorted by off). __cfi_call(cont)/__bb_verify_ret(cont)
 * keep their cont arg and use id2off[] (cont -> entries idx). Binary layout
 * MUST match gen_ledger.py's pack(). */
#define BRIDGE_MAGIC   0x42524944u   /* "BRID" sanity marker (patch happened) */
#define BRIDGE_N_MAX   1024           /* reserved capacity */

struct bridge_image {
    uint32_t magic;                 /* @0  BRIDGE_MAGIC                          */
    uint32_t nblocks;               /* @4  # entries (all blocks, sorted by off) */
    uint32_t nid;                   /* @8  # id2off entries (== # calls)         */
    uint32_t pad;                   /* @12 align so key/entries are 4-aligned     */
    uint32_t key[4];                /* @16 128-bit hsiphash key (4 LE words)     */
    struct ledger_entry entries[BRIDGE_N_MAX]; /* @32 .. sorted by off, 12B each */
    uint32_t id2off[BRIDGE_N_MAX];             /* cont_id (0..nid-1) -> idx    */
};

void bridge_init(void);                        /* read embedded ledger, init speck */
void __bb_verify(void);                        /* LR-based: derives off from LR    */
void __bb_verify_ret(uint32_t cont_id);
void __cfi_call(uint32_t cont_id);
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);
#endif
