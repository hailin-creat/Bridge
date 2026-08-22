/* Monocypher IETF ChaCha20-Poly1305 (96-bit nonce) thin wrapper -- byte-for-byte interoperable with the Python-side
 * cryptography ChaCha20Poly1305 (Monocypher's public one-shot API
 * crypto_aead_* is the XChaCha 24-byte nonce variant, so the incremental API's init_ietf is used). */
#ifndef BRIDGE_AEAD_IETF_H
#define BRIDGE_AEAD_IETF_H
#include <stdint.h>
#include <stddef.h>
void aead_ietf_lock(uint8_t *ct, uint8_t mac[16],
                    const uint8_t key[32], const uint8_t nonce[12],
                    const uint8_t *ad, size_t ad_len,
                    const uint8_t *pt, size_t pt_len);
int aead_ietf_unlock(uint8_t *pt, const uint8_t mac[16],
                     const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *ad, size_t ad_len,
                     const uint8_t *ct, size_t ct_len);
#endif
