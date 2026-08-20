#include "hmac_sha256.h"
#include "sha256.h"
#include <string.h>

void hmac_sha256(const uint8_t *key, size_t klen,
                 const uint8_t *msg, size_t mlen, uint8_t out[32]){
    uint8_t k[64], ipad[64], opad[64], inner[64 + mlen];
    size_t i;
    if (klen > 64){ sha256(key, klen, k); klen = 32; }
    else memcpy(k, key, klen);
    if (klen < 64) memset(k + klen, 0, 64 - klen);
    for (i = 0; i < 64; i++){ ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
    memcpy(inner, ipad, 64);
    memcpy(inner + 64, msg, mlen);
    sha256(inner, 64 + mlen, out);
    uint8_t outer[64 + 32];
    memcpy(outer, opad, 64);
    memcpy(outer + 64, out, 32);
    sha256(outer, 64 + 32, out);
}
