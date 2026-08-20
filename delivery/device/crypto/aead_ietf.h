/* Monocypher IETF ChaCha20-Poly1305（96-bit nonce）薄封装 —— 与 Python 侧
 * cryptography ChaCha20Poly1305 逐字节互操作（Monocypher 的公开一次性 API
 * crypto_aead_* 是 XChaCha 24B nonce 变体，故用增量 API 的 init_ietf）。 */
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
