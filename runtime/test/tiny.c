__attribute__((noinline)) int square(int x){ return x*x; }
int main(void){ volatile int v=3; return square(v); }
