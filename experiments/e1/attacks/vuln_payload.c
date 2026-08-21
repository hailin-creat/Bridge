#include "semihost.h"

/* A5 live-ROP: a deliberately-vulnerable delivered payload. vuln() overflows its stack
 * buffer into the saved return address.
 *   WITHOUT BRIDGE (no BridgePass): vuln's `ret` pops the corrupted saved LR ->
 *     control hijacked (crash, no "ok").
 *   WITH BRIDGE: the musttail __shadow_restore returns via the shadow-saved LR (legit),
 *     bypassing the corrupted one -> neutralized ("ok").
 * Demonstrates the backward-edge CFI NEUTRALIZES (not merely detects) a return-address
 * overwrite on the delivered object. */
__attribute__((noinline))
static int vuln(void){
    volatile char buf[8];
    for (int i = 0; i < 64; i++) buf[i] = (char)0x41;   /* overflow buf into saved r7/LR */
    return 0;
}

int main(void){
    sh_write0("A5 start\n");
    vuln();
    sh_write0("ok\n");    /* reached only if the return was neutralized (BRIDGE) */
    sh_exit(0);
}
