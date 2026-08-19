/* filter: EMA low-pass over a 256-sample buffer with a saturation branch
 * (realistic IoT signal-processing). */
#include "semihost.h"
#include "bench.h"
#include <stdint.h>

#define K 10000
static int16_t samples[256];

int main(void){
    for (int i = 0; i < 256; i++) samples[i] = (int16_t)(i * 3 - 100);
    uint32_t cs = 0;
    for (int iter = 0; iter < K; iter++){
        int32_t acc = 0;
        for (int i = 0; i < 256; i++){
            int16_t s = samples[i];
            acc = acc - (acc >> 4) + (s << 4);   /* simple EMA: y = y - y/16 + x */
            if (acc > 1000) acc = 1000;            /* saturation branch */
            if (acc < -1000) acc = -1000;
        }
        cs += (uint32_t)acc;
    }
    print_result("filter", cs);
    return 0;
}
