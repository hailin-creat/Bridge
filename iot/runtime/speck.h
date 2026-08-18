#ifndef BRIDGE_SPECK_H
#define BRIDGE_SPECK_H
#include <stdint.h>
/* Speck64/128: 64-bit block, 128-bit key, 27 rounds, alpha=8 beta=3 (ARX). */
typedef struct { uint32_t rk[27]; } speck_ctx_t;
void speck_init(speck_ctx_t *ctx, const uint32_t key[4]);
uint64_t speck_encrypt(const speck_ctx_t *ctx, uint64_t plain);
#endif
