/* matmul: 8x8 integer matrix multiply (compute-heavy, CoreMark-flavour). */
#include "semihost.h"
#include "bench.h"
#include <stdint.h>

#define N 8
#define K 3000
static int a[N][N], b[N][N], c[N][N];

int main(void){
    for (int i = 0; i < N; i++)
        for (int j = 0; j < N; j++){ a[i][j] = i + j; b[i][j] = i - j; }
    uint32_t cs = 0;
    for (int iter = 0; iter < K; iter++){
        for (int i = 0; i < N; i++)
            for (int j = 0; j < N; j++){
                int s = 0;
                for (int k = 0; k < N; k++) s += a[i][k] * b[k][j];
                c[i][j] = s;
            }
        cs += (uint32_t)(c[0][0] + c[N-1][N-1]);
    }
    print_result("matmul", cs);
    return 0;
}
