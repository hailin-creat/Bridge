/* BRIDGE device-side HMAC-SHA256 (RFC 2104/4231). */
#ifndef BRIDGE_HMAC_SHA256_H
#define BRIDGE_HMAC_SHA256_H
#include <stdint.h>
#include <stddef.h>
void hmac_sha256(const uint8_t *key, size_t klen,
                 const uint8_t *msg, size_t mlen, uint8_t out[32]);
#endif
