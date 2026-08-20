/* BRIDGE 设备侧软件模拟 PUF。
 * 原始响应 = HMAC-SHA256(D, C) 经 3× 位级重复码编码（32B → 96B）；
 * 每次读取在 96B 上叠加有界噪声（≤2 位翻转，位置由
 * SHA256(D‖"noise"‖C‖counter) 决定）——可重复、有界，
 * 供多数表决纠错恢复理想响应。正式部署替换为物理 PUF。 */
#ifndef BRIDGE_PUF_H
#define BRIDGE_PUF_H
#include <stdint.h>
void puf_read(const uint8_t D[32], const uint8_t C[16], uint32_t counter,
              uint8_t R[96]);
#endif
