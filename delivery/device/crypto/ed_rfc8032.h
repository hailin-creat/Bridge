/* RFC 8032 Ed25519 verification (interoperable with Python cryptography).
 * Monocypher 4's crypto_eddsa_* uses a BLAKE2b challenge hash (NaCl style),
 * not interoperable with RFC 8032 (SHA-512(R||A||M)); this module computes the
 * challenge per RFC 8032 then calls crypto_eddsa_check_equation for the curve equation. */
#ifndef BRIDGE_ED_RFC8032_H
#define BRIDGE_ED_RFC8032_H
#include <stdint.h>
#include <stddef.h>
__attribute__((noinline))
int ed25519_rfc8032_check(const uint8_t *sig, const uint8_t *pk,
                          const uint8_t *msg, size_t len);
#endif
