/* Task 8: cross-implementation interop between Monocypher and Python cryptography.
 * First run gen_mc_vectors.py to generate mc_vectors.bin, then:
 * clang -O2 -o /tmp/tm delivery/device/test/test_mc.c delivery/device/crypto/aead_ietf.c \
 *   delivery/device/crypto/monocypher.c && /tmp/tm
 * All inputs (including message length) are read from the vector file; nothing is hardcoded. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "../crypto/monocypher.h"
#include "../crypto/aead_ietf.h"
#include "../crypto/ed_rfc8032.h"

static int fails = 0;
static void check(const char *name, int ok){
    if (ok) printf("ok %s\n", name);
    else { fails++; printf("FAIL %s\n", name); }
}

int main(void){
    static uint8_t buf[4096];
    FILE *f = fopen("delivery/device/test/mc_vectors.bin", "rb");
    if (!f){ puts("missing mc_vectors.bin (run gen_mc_vectors.py)"); return 1; }
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    const uint8_t *p = buf;

    const uint8_t *ask = p; p += 32;
    const uint8_t *apk = p; p += 32;
    const uint8_t *bsk = p; p += 32;
    const uint8_t *bpk = p; p += 32;
    const uint8_t *shared = p; p += 32;
    uint8_t pk[32], sec[32];
    crypto_x25519_public_key(pk, ask);
    check("x25519 pubkey", memcmp(pk, apk, 32) == 0);
    crypto_x25519(sec, ask, bpk);
    check("x25519 shared", memcmp(sec, shared, 32) == 0);

    const uint8_t *epk = p; p += 32;
    const uint8_t *sig = p; p += 64;
    uint32_t mlen = *(const uint32_t *)p; p += 4;
    const uint8_t *msg = p; p += mlen;
    check("ed25519 rfc8032 verify", ed25519_rfc8032_check(sig, epk, msg, mlen));

    const uint8_t *key = p; p += 32;
    const uint8_t *nonce = p; p += 12;
    uint32_t clen = *(const uint32_t *)p; p += 4;
    const uint8_t *ct = p; p += clen;
    uint32_t alen = *(const uint32_t *)p; p += 4;
    const uint8_t *ad = p; p += alen;
    uint8_t pt[64];
    const uint8_t *mac = ct + clen - 16;               /* Python returns ct‖tag in fused form */
    int r = aead_ietf_unlock(pt, mac, key, nonce, ad, alen, ct, clen - 16);
    check("chacha20-poly1305 unlock", r && memcmp(pt, msg, mlen) == 0);

    if (fails){ printf("%d FAILURES\n", fails); return 1; }
    puts("ALL PASS");
    return 0;
}
