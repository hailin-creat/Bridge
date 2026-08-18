#include "speck.h"
#define ROR32(x, r) (((x) >> (r)) | ((x) << (32 - (r))))
#define ROL32(x, r) (((x) << (r)) | ((x) >> (32 - (r))))

void speck_init(speck_ctx_t *ctx, const uint32_t key[4]) {
    uint32_t k[27];
    uint32_t l[29];                 /* l[0..28]: m-1=3 aux words, then generated */
    k[0] = key[0];
    l[0] = key[1]; l[1] = key[2]; l[2] = key[3];
    for (uint32_t i = 0; i < 26; i++) {
        l[i + 3] = (ROR32(l[i], 8) + k[i]) ^ i;   /* add then XOR round-counter */
        k[i + 1] = l[i + 3];
    }
    for (uint32_t i = 0; i < 27; i++) ctx->rk[i] = k[i];
}

uint64_t speck_encrypt(const speck_ctx_t *ctx, uint64_t plain) {
    uint32_t x = (uint32_t)(plain >> 32);          /* high word */
    uint32_t y = (uint32_t)(plain & 0xFFFFFFFFu);  /* low word */
    for (uint32_t i = 0; i < 27; i++) {
        x = (ROR32(x, 8) + y) ^ ctx->rk[i];
        y = ROL32(y, 3) ^ x;
    }
    return ((uint64_t)x << 32) | (uint64_t)y;
}
