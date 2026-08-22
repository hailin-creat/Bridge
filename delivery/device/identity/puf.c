#include "puf.h"
#include "../crypto/hmac_sha256.h"
#include "../crypto/sha256.h"
#include <string.h>

void puf_read(const uint8_t D[32], const uint8_t C[16], uint32_t counter,
              uint8_t R[96]){
    uint8_t ideal[32], msg[57], nz[32];
    int i, j, b;
    hmac_sha256(D, 32, C, 16, ideal);                   /* ideal response, 32B */
    memset(R, 0, 96);                                   /* 3x bit-level repetition-code encoding */
    for (i = 0; i < 32; i++)
        for (b = 0; b < 8; b++){
            int k = i * 8 + b;
            if ((ideal[i] >> b) & 1)
                for (j = 0; j < 3; j++){
                    int pos = 3 * k + j;
                    R[pos >> 3] |= (uint8_t)(1u << (pos & 7));
                }
        }
    memcpy(msg, D, 32);                                 /* bounded noise: <=2 bits */
    memcpy(msg + 32, "noise", 5);
    memcpy(msg + 37, C, 16);
    msg[53] = (uint8_t)(counter & 0xff);
    msg[54] = (uint8_t)((counter >> 8) & 0xff);
    msg[55] = (uint8_t)((counter >> 16) & 0xff);
    msg[56] = (uint8_t)((counter >> 24) & 0xff);
    sha256(msg, 57, nz);
    {
        int p0 = nz[0] % 96, p1 = p0;
        for (i = 1; i < 32; i++)
            if (nz[i] % 96 != p0){ p1 = nz[i] % 96; break; }
        R[p0 >> 3] ^= (uint8_t)(1u << (p0 & 7));
        R[p1 >> 3] ^= (uint8_t)(1u << (p1 & 7));
    }
}
