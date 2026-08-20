/* RFC 8032 Ed25519 验证（与 Python cryptography 互操作）。
 * Monocypher 4 的 crypto_eddsa_* 用 BLAKE2b 挑战哈希（NaCl 风格），与
 * RFC 8032（SHA-512(R‖A‖M)）不互通；本模块按 RFC 8032 计算挑战后调用
 * Monocypher 的 crypto_eddsa_check_equation 完成曲线方程验证。 */
#ifndef BRIDGE_ED_RFC8032_H
#define BRIDGE_ED_RFC8032_H
#include <stdint.h>
#include <stddef.h>
__attribute__((noinline))
int ed25519_rfc8032_check(const uint8_t *sig, const uint8_t *pk,
                          const uint8_t *msg, size_t len);
#endif
