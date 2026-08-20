/* bridge_instrument/bridge_runtime.h
 *
 * Public interface for the BRIDGE runtime library. Linked into the
 * instrumented program. Provides:
 *   - bridge_check(bb_id)              — intra-BB integrity (called at every BB entry)
 *   - bridge_transition(from, to)      — forward-edge CFI (called before every branch)
 *   - bridge_init()                    — loads ledger + K_rt (constructor)
 *
 * Configuration (env vars, read once by the constructor):
 *   BRIDGE_LEDGER = path to the binary ledger file (BRED v2 format)
 *   BRIDGE_K_RT   = K_rt as 64 hex chars (32 bytes)
 *   BRIDGE_NOINIT = if set to "1", disable all checks (pass-through)
 *
 * If either env var is missing, bridge_check / bridge_transition are no-ops
 * (program runs without runtime protection). This is useful for benchmarking
 * the "native" baseline against the protected run on the same binary.
 *
 * Ledger format (BRED v2): see bridge_runtime.c header comment.
 */

#ifndef BRIDGE_RUNTIME_H
#define BRIDGE_RUNTIME_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void bridge_init(void);
void bridge_check(uint32_t bb_id);
void bridge_transition(uint32_t from_bb_id, uint32_t to_bb_id);
int32_t bridge_lookup_bb_id(const void *addr);
void bridge_call_begin(uint32_t call_site_id);
void bridge_call_end(uint32_t call_site_id);
void bridge_abort(void);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_RUNTIME_H */
