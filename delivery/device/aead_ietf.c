#include "aead_ietf.h"
#include "monocypher.h"

void aead_ietf_lock(uint8_t *ct, uint8_t mac[16],
                    const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *ad, size_t ad_len,
                    const uint8_t *pt, size_t pt_len){
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    crypto_aead_write(&ctx, ct, mac, ad, ad_len, pt, pt_len);
    crypto_wipe(&ctx, sizeof(ctx));
}

int aead_ietf_unlock(uint8_t *pt, const uint8_t mac[16],
                     const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *ad, size_t ad_len,
                     const uint8_t *ct, size_t ct_len){
    crypto_aead_ctx ctx;
    crypto_aead_init_ietf(&ctx, key, nonce);
    int ok = crypto_aead_read(&ctx, pt, mac, ad, ad_len, ct, ct_len);
    crypto_wipe(&ctx, sizeof(ctx));
    return ok == 0;
}
