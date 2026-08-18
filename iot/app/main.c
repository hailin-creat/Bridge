#include "semihost.h"
/* A small IoT-style program: sensor-index -> temperature, with branches + a call.
   Compiled WITH the BridgePass so its blocks are instrumented. */

static const int temps[4] = { 22, 23, 21, 24 };   /* pretend sensor table */

__attribute__((noinline))                /* keep the call so CFI is exercised */
static int temp_lookup(int idx){                  /* branches => several blocks */
    if (idx < 0) return -1;
    if (idx >= 4) return -2;
    return temps[idx];
}

int main(void){
    sh_write0("BRIDGE demo start\n");
#ifdef ATTACK
    {
        /* Corrupt one byte inside temp_lookup's verified content (its entry
         * block's hashed bytes, right after the __bb_verify call). The next
         * temp_lookup call's __bb_verify recomputes a mismatched hash -> fault.
         * Offset 12 = push+add+mov+movs+bl(verify) = first content byte. */
        volatile char *p = (volatile char*)&temp_lookup;
        p[12] ^= 0xFF;
        sh_write0("ATTACK: flipped a code byte\n");
    }
#endif
    int sum = 0;
    for (int i = 0; i < 4; i++){                   /* loop => repeated blocks */
        int t = temp_lookup(i);                   /* call => CFI push/pop */
        sum += t;
        sh_write0(".");                            /* progress (runtime call, returns) */
    }
    sh_write0("\n");
    if (sum > 0) sh_write0("ok\n"); else sh_write0("bad\n");
    return 0;
}
