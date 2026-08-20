#ifndef BRIDGE_HSIPHASH_H
#define BRIDGE_HSIPHASH_H
#include <stdint.h>

/* Half-SipHash (Linux kernel lib/siphash.c, 32-bit-word variant), 128-bit key,
 * 32-bit output. Keyed PRF over (off || content) -- directly the per-block tag.
 * 32-bit-native ARX (add/rotate/xor) -> fast on Cortex-M3 (no 64-bit emulation).
 * Implementation MUST match gen/hsiphash_ref.py byte-for-byte. */
uint32_t hsiphash_block(uint32_t off, const uint8_t *content, uint32_t clen,
                        const uint32_t key[4]);
/* 32-bit FNV-1a content hash (unkeyed). ~3 instrs/byte on M3 (single-cycle mul). */
/* 32-bit FNV-1a content hash (unkeyed). static inline → inlined into verify_entry
 * (avoids a function call / TB-break on QEMU TCG). ~3 instrs/byte on M3. */
static inline uint32_t fnv32(const uint8_t *p, uint32_t len){
    uint32_t h = 0x811c9dc5u;
    for (uint32_t i = 0; i < len; i++){ h ^= p[i]; h *= 0x01000193u; }
    return h;
}

#endif
