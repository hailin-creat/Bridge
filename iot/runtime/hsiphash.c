/* Half-SipHash (Linux kernel lib/siphash.c, 32-bit-word variant), ported to C.
 * 128-bit key (key[0..3] XOR into v0..v3 init -- a clean, stronger extension of
 * the kernel's 64-bit keying; the round function is identical and analyzed).
 * Computes the keyed PRF over (off || content) directly -> the 32-bit tag.
 * MUST match gen/hsiphash_ref.py block_tag() byte-for-byte. */
#include "hsiphash.h"

#define ROL32(x, r) (((x) << (r)) | ((x) >> (32 - (r))))

/* one Half-SipHash round (HSIPHASH_PERMUTATION) */
#define HSIPROUND(v0,v1,v2,v3) do {                                  \
    v0 += v1; v1 = ROL32(v1, 5);  v1 ^= v0; v0 = ROL32(v0, 16);     \
    v2 += v3; v3 = ROL32(v3, 8);  v3 ^= v2;                          \
    v0 += v3; v3 = ROL32(v3, 7);  v3 ^= v0;                          \
    v2 += v1; v1 = ROL32(v1, 13); v1 ^= v2; v2 = ROL32(v2, 16);      \
} while (0)

__attribute__((section(".cfi"), noinline))
uint32_t hsiphash_block(uint32_t off, const uint8_t *content, uint32_t clen,
                        const uint32_t key[4])
{
    uint32_t v0 = 0u            ^ key[0];
    uint32_t v1 = 0u            ^ key[1];
    uint32_t v2 = 0x6c796765u   ^ key[2];
    uint32_t v3 = 0x74656462u   ^ key[3];
    uint32_t total = 4u + clen;
    uint32_t b = total << 24;          /* length byte in the top byte */
    uint32_t m;

    /* word 1: the offset (off is already a LE32 word) */
    m = off;
    v3 ^= m; HSIPROUND(v0,v1,v2,v3); v0 ^= m;

    /* remaining whole 4-byte words of the content */
    uint32_t nfull = clen & ~3u;
    for (uint32_t i = 0; i < nfull; i += 4) {
        m = (uint32_t)content[i]
          | ((uint32_t)content[i+1] << 8)
          | ((uint32_t)content[i+2] << 16)
          | ((uint32_t)content[i+3] << 24);
        v3 ^= m; HSIPROUND(v0,v1,v2,v3); v0 ^= m;
    }

    /* tail (clen % 4 bytes of content) -> low bytes of b */
    const uint8_t *t = content + nfull;
    switch (clen & 3u) {
        case 3: b |= (uint32_t)t[2] << 16;                 /* fallthrough */
        case 2: b |= (uint32_t)t[0] | ((uint32_t)t[1] << 8); break;
        case 1: b |= t[0];
    }

    /* finalization: 4 rounds */
    v3 ^= b; HSIPROUND(v0,v1,v2,v3); v0 ^= b; v2 ^= 0xffu;
    HSIPROUND(v0,v1,v2,v3);
    HSIPROUND(v0,v1,v2,v3);
    HSIPROUND(v0,v1,v2,v3);
    return v1 ^ v3;
}

