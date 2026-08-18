/* Baseline-only stub: startup.s calls bridge_init, but the baseline build has
 * no ledger/runtime -- provide an empty bridge_init so it links. (The
 * instrumented build links the real ledger.c instead.) */
void bridge_init(void){}
