#include "ed_rfc8032.h"
#include "sha512.h"
#include "monocypher.h"
#include <string.h>

/* Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493 (LE 64-bit limbs) */
static const uint64_t L[4] = {0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL,
                              0x0000000000000000ULL, 0x1000000000000000ULL};

static int ge_L(const uint64_t a[4]){
    for (int i = 3; i >= 0; i--){
        if (a[i] > L[i]) return 1;
        if (a[i] < L[i]) return 0;
    }
    return 1;                          /* equal */
}

static void sub_L(uint64_t a[4]){
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++){
        uint64_t li = L[i] + borrow;
        borrow = (a[i] < li) ? 1 : 0;
        a[i] -= li;
    }
}

/* h (64B, LE 512-bit integer) mod L -> 32B LE. Bit-by-bit long division:
 * after each shift r < 2L, so L is subtracted at most once; r stays < 2^254, the 4 limbs never overflow.
 *
 * noinline is required: after clang-18 inlines this function for armv7m at -O2,
 * the caller passes r4, already reused by the inlined code, as the hl pointer
 * into crypto_eddsa_check_equation (register-allocation use-after-clobber; verification fails on QEMU M3). */
__attribute__((noinline))
static void mod_L(const uint8_t h[64], uint8_t out[32]){
    uint64_t r[4] = {0, 0, 0, 0};
    for (int byte = 63; byte >= 0; byte--){
        for (int bit = 7; bit >= 0; bit--){
            uint64_t carry = (uint64_t)((h[byte] >> bit) & 1);
            for (int i = 0; i < 4; i++){
                uint64_t t = (r[i] << 1) | carry;
                carry = r[i] >> 63;
                r[i] = t;
            }
            if (ge_L(r)) sub_L(r);
        }
    }
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 8; j++)
            out[i * 8 + j] = (uint8_t)(r[i] >> (8 * j));
}

uint8_t g_dbg_h[16];
uint8_t g_dbg_in[24];
uint8_t g_dbg_hl[32];
__attribute__((noinline))
int ed25519_rfc8032_check(const uint8_t *sig, const uint8_t *pk,
                          const uint8_t *msg, size_t len){
    uint8_t buf[32 + 32 + 512], h[64], hl[32];   /* fixed buffer (M ≤ 512B) */
    memcpy(g_dbg_in, sig, 8);
    memcpy(g_dbg_in + 8, pk, 8);
    memcpy(g_dbg_in + 16, msg, 8);
    size_t pos = 0;
    memcpy(buf + pos, sig, 32); pos += 32;             /* R */
    memcpy(buf + pos, pk, 32);  pos += 32;             /* A */
    memcpy(buf + pos, msg, len);                       /* M */
    sha512(buf, 64 + len, h);
    memcpy(g_dbg_h, h, 16);
    mod_L(h, hl);                                      /* h mod L (LE) */
    memcpy(g_dbg_hl, hl, 32);
    /* TEMP: volatile function pointer indirect call (workaround for possible direct-call miscompilation) */
    int (*volatile fp)(const uint8_t *, const uint8_t *, const uint8_t *) =
        crypto_eddsa_check_equation;
    return fp(sig, pk, hl) == 0;
}
