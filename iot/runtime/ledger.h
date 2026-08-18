#ifndef BRIDGE_LEDGER_H
#define BRIDGE_LEDGER_H
#include <stdint.h>
#define BRIDGE_TAG_BITS 32
#define BRIDGE_SHADOW_DEPTH 64

struct ledger_entry { uint32_t off; uint16_t clen; uint32_t tag; };

/* Embedded ledger image -- lives in a reserved .ledger section of the ELF,
 * filled post-link by gen_ledger.py. The runtime reads it straight from SRAM
 * (no file I/O at startup). Binary layout MUST match gen_ledger.py's pack(). */
#define BRIDGE_MAGIC   0x42524944u   /* "BRID" sanity marker (patch happened) */
#define BRIDGE_N_MAX   256           /* reserved capacity (entries[]) */
struct bridge_image {
    uint32_t magic;                 /*  @0  BRIDGE_MAGIC                          */
    uint32_t nblocks;               /*  @4  number of valid entries                */
    uint64_t counter;               /*  @8  64-bit counter                         */
    uint32_t key[4];                /*  @16 128-bit Speck key (4 LE words)        */
    struct ledger_entry entries[BRIDGE_N_MAX]; /* @32 ..  (12 bytes each)      */
};

void bridge_init(void);                        /* read embedded ledger, init speck */
void __bb_verify(uint32_t id);
void __bb_verify_ret(uint32_t id);
void __cfi_call(uint32_t cont_id);
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);
#endif
