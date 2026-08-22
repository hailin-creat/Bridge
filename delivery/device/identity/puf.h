/* BRIDGE device-side software-simulated PUF.
 * The raw response = HMAC-SHA256(D, C) encoded with a 3x bit-level repetition code
 * (32B -> 96B); each read superimposes bounded noise (<=2 bit flips, positions
 * determined by SHA256(D‖"noise"‖C‖counter)) -- repeatable and bounded, so majority
 * vote error correction recovers the ideal response. In real deployment this is
 * replaced by a physical PUF. */
#ifndef BRIDGE_PUF_H
#define BRIDGE_PUF_H
#include <stdint.h>
void puf_read(const uint8_t D[32], const uint8_t C[16], uint32_t counter,
              uint8_t R[96]);
#endif
