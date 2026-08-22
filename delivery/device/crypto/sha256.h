/* BRIDGE device-side SHA-256 (one-shot API, FIPS 180-4). */
#ifndef BRIDGE_SHA256_H
#define BRIDGE_SHA256_H
#include <stdint.h>
#include <stddef.h>
void sha256(const uint8_t *data, size_t len, uint8_t out[32]);
#endif
