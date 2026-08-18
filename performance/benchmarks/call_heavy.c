/* call-heavy: tight loop calling a tiny noinline leaf.
 * -> stresses backward-CFI (push ledger tag at call, verify+pop at return)
 *    plus the return-block's integrity. */
#include "semihost.h"
#include "bench.h"
#include <stdint.h>

#define K 200000

__attribute__((noinline)) static int leaf(int a){ return a * 31 + 7; }

int main(void){
    uint32_t cs = 0;
    for (int i = 0; i < K; i++) cs += leaf(i);
    print_result("call_heavy", cs);
    return 0;
}
