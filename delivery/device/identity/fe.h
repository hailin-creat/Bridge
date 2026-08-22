/* BRIDGE device-side fuzzy extractor: bitwise majority-vote correct the 96B encoded
 * response back to 32B, then HKDF-extract: SK = HKDF-SHA256(ideal, salt=h_i,
 * info="BRIDGE-fe-v1", 32). */
#ifndef BRIDGE_FE_H
#define BRIDGE_FE_H
#include <stdint.h>
void fe_extract(const uint8_t R[96], const uint8_t salt[8], uint8_t SK[32]);
#endif
