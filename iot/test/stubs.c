/* Throwaway stubs so the linker resolves symbols for the standalone generator
 * test (real runtime used in Task 6). */
void __bb_verify(unsigned i){ (void)i; }
void __bb_verify_ret(unsigned i){ (void)i; }
void __cfi_call(unsigned i){ (void)i; }
void sh_write0(const char *s){ (void)s; }
void sh_exit(int c){ (void)c; for(;;){} }
