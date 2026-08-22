/* BRIDGE device-side SHA-512 (one-shot API, FIPS 180-4) -- required for RFC 8032
 * Ed25519 verification (Monocypher 4's EdDSA uses BLAKE2b, not interoperable with RFC 8032/cryptography). */
#ifndef BRIDGE_SHA512_H
#define BRIDGE_SHA512_H
#include <stdint.h>
#include <stddef.h>
void sha512(const uint8_t *data, size_t len, uint8_t out[64]);
#endif
