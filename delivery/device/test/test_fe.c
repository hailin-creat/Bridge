/* Task 7: PUF + FE host test — core assertion: two reads with the same D/C but
 * different counters (different noise) must extract the same SK; different
 * challenges must extract different SKs.
 * clang -O2 -o /tmp/tf delivery/device/test/test_fe.c delivery/device/identity/puf.c \
 *   delivery/device/identity/fe.c delivery/device/crypto/sha256.c delivery/device/crypto/hmac_sha256.c \
 *   delivery/device/crypto/hkdf.c && /tmp/tf */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "../identity/puf.h"
#include "../identity/fe.h"

int main(void){
    uint8_t D[32], C[16], salt[8], R1[96], R2[96], R3[96], SK1[32], SK2[32], SK3[32];
    int i, diff = 0;
    for (i = 0; i < 32; i++) D[i] = (uint8_t)i;
    for (i = 0; i < 16; i++) C[i] = (uint8_t)(0xa0 + i);
    for (i = 0; i < 8; i++) salt[i] = (uint8_t)i;
    puf_read(D, C, 1, R1);
    puf_read(D, C, 2, R2);
    for (i = 0; i < 96; i++) if (R1[i] != R2[i]) diff++;
    if (diff == 0 || diff > 4){
        printf("FAIL: noise weight %d (want 1..4 differing bytes)\n", diff);
        return 1;
    }
    fe_extract(R1, salt, SK1);
    fe_extract(R2, salt, SK2);
    if (memcmp(SK1, SK2, 32)){
        printf("FAIL: FE not stable under noise\n");
        return 1;
    }
    C[0] ^= 0xff;                                        /* different challenge */
    puf_read(D, C, 3, R3);
    fe_extract(R3, salt, SK3);
    if (!memcmp(SK1, SK3, 32)){
        printf("FAIL: different challenges must yield different SK\n");
        return 1;
    }
    printf("ok puf+fe stable under noise (weight %d), challenge-distinct\n", diff);
    return 0;
}
