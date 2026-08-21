#ifndef A4_SWAP_H
#define A4_SWAP_H
#include <stdint.h>

/* E1 attack A4 device-side injection: after acceptance, overwrite the installed
 * (P_exec, L) with (P_mal, L_forge) loaded from semihosting files. P_mal is a
 * malicious payload; L_forge is a self-consistent ledger forged under a wrong key.
 * The device's K_rt (non-swappable handoff) survives the swap, so bridge_init
 * recomputes P_mal under K_rt -> != L_forge's wrong-key tags -> BRIDGE FAULT. */
void a4_swap(uint32_t lvma, uint32_t app_base, uint32_t app_cap);

#endif
