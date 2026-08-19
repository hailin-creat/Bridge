#ifndef BRIDGE_HSIPHASH_H
#define BRIDGE_HSIPHASH_H
#include <stdint.h>

/* Half-SipHash (Linux kernel lib/siphash.c, 32-bit-word variant), 128-bit key,
 * 32-bit output. Keyed PRF over (off || content) -- directly the per-block tag.
 * 32-bit-native ARX (add/rotate/xor) -> fast on Cortex-M3 (no 64-bit emulation).
 * Implementation MUST match gen/hsiphash_ref.py byte-for-byte. */
uint32_t hsiphash_block(uint32_t off, const uint8_t *content, uint32_t clen,
                        const uint32_t key[4]);
#endif
