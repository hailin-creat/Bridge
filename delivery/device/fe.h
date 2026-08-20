/* BRIDGE 设备侧模糊提取器：对 96B 编码响应做逐位多数表决纠错回 32B，
 * 再 HKDF 提取：SK = HKDF-SHA256(ideal, salt=h_i, info="BRIDGE-fe-v1", 32)。 */
#ifndef BRIDGE_FE_H
#define BRIDGE_FE_H
#include <stdint.h>
void fe_extract(const uint8_t R[96], const uint8_t salt[8], uint8_t SK[32]);
#endif
