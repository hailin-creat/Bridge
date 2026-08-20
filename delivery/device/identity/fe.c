#include "fe.h"
#include "../crypto/hkdf.h"
#include <string.h>

void fe_extract(const uint8_t R[96], const uint8_t salt[8], uint8_t SK[32]){
    uint8_t dec[32];
    int i, b, j;
    for (i = 0; i < 32; i++){
        uint8_t v = 0;
        for (b = 0; b < 8; b++){
            int k = i * 8 + b, ones = 0;
            for (j = 0; j < 3; j++){
                int pos = 3 * k + j;
                ones += (R[pos >> 3] >> (pos & 7)) & 1;
            }
            v |= (uint8_t)((ones >= 2) << b);            /* per-bit majority vote */
        }
        dec[i] = v;
    }
    hkdf_sha256(dec, 32, salt, 8, (const uint8_t *)"BRIDGE-fe-v1",
                strlen("BRIDGE-fe-v1"), SK, 32);
}
