/* BRIDGE 设备侧 SHA-512（一次性 API，FIPS 180-4）——RFC 8032 Ed25519 验证需要
 * （Monocypher 4 的 EdDSA 用 BLAKE2b，与 RFC 8032/cryptography 不互通）。 */
#ifndef BRIDGE_SHA512_H
#define BRIDGE_SHA512_H
#include <stdint.h>
#include <stddef.h>
void sha512(const uint8_t *data, size_t len, uint8_t out[64]);
#endif
