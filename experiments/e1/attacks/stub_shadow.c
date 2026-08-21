/* A5 no-shadow baseline: stub the backward-CFI RETURN (not the push). Linked INSTEAD
 * of shadow_restore.s so the musttail __shadow_restore_* returns via the (overflow-
 * corrupted) saved LR -> control hijacked (crash, no "ok"). __shadow_push (from
 * ledger.c) still runs -- it pushes to g_shadow, which the stub restore ignores.
 * The forward ledger is real (linked), so the payload has blocks + a deliverable
 * .ledger in both builds; only the backward-edge return differs. */
int  __shadow_restore_i32(int r){ return r; }
void __shadow_restore_void(void){}
