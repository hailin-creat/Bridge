#ifndef BRIDGE_LEDGER_H
#define BRIDGE_LEDGER_H
#include <stdint.h>
#define BRIDGE_TAG_BITS 32
#define BRIDGE_SHADOW_DEPTH 64

struct ledger_entry { uint32_t off; uint16_t clen; uint32_t tag; };

/* Embedded ledger image -- reserved .ledger section, patched post-link.
 *
 * Both __bb_verify (block entries) AND the verify after each call (return targets)
 * are now LR-based — they derive the block's offset from their own LR and hash-lookup
 * the ledger. No compiler-passed cont arg, no id2off, no shadow stack — the
 * last_mov/bbvr_cont_off/id2off fragility is eliminated.
 *
 * Tag = split: hsiphash(off, 4 bytes, key) ^ fnv32(content). */
#define BRIDGE_MAGIC   0x42524944u
#define BRIDGE_N_MAX   1024
#define BRIDGE_TABLE_SIZE 2048        /* 2× N_MAX → load ≤ 0.5, ~1-2 probes */

struct bridge_image {
    uint32_t magic;                 /* @0  */
    uint32_t nblocks;               /* @4  # entries inserted */
    uint32_t key[4];                /* @8  128-bit hsiphash key */
    struct ledger_entry entries[BRIDGE_TABLE_SIZE]; /* @20 hash table */
};

void bridge_init(void);                        /* read embedded ledger, init speck */
void __bb_verify(void);                        /* LR-based: derives off from LR    */
void __bb_verify_ret(uint32_t cont_id);
void __cfi_call(uint32_t cont_id);
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);
#endif
