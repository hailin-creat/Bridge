#ifndef BRIDGE_LEDGER_H
#define BRIDGE_LEDGER_H
#include <stdint.h>
#define BRIDGE_TAG_BITS 32
#define BRIDGE_SHADOW_DEPTH 64
struct ledger_entry { uint32_t off; uint16_t clen; uint32_t tag; };
void bridge_init(void);                        /* load parameter.txt + Ledger.txt */
void __bb_verify(uint32_t id);
void __bb_verify_ret(uint32_t id);
void __cfi_call(uint32_t cont_id);
void cfi_fault(uint32_t id, uint32_t got, uint32_t exp);
#endif
