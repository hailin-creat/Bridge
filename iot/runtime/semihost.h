#ifndef BRIDGE_SEMIHOST_H
#define BRIDGE_SEMIHOST_H
void sh_write0(const char *s);
int  sh_open(const char *path, int mode);     /* mode: 1="rb" */
int  sh_read(int fd, void *buf, unsigned n);   /* returns #bytes NOT read (0=all) */
void sh_exit(int code) __attribute__((noreturn));
#endif
