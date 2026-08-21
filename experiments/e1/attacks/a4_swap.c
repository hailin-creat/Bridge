#include "a4_swap.h"
#include "semihost.h"

/* Mirror of fw_main.c f_read_all: sh_read returns the count of UNREAD bytes. */
static uint32_t read_into(const char *path, uint8_t *buf, uint32_t cap){
    int fd = sh_open(path, 1);                       /* "rb" */
    if (fd < 0) return 0;
    uint32_t n = 0;
    while (n < cap){
        uint32_t want = cap - n;
        uint32_t left = sh_read(fd, buf + n, want);
        if (left == want) break;                     /* no progress (EOF) */
        n += want - left;
        if (left == 0) break;
    }
    sh_close(fd);
    return n;
}

void a4_swap(uint32_t lvma, uint32_t app_base, uint32_t app_cap){
    /* overwrite the recovered P_exec with the malicious P_mal (flat binary) */
    (void)read_into("var/a4_pmal.bin", (uint8_t *)app_base, app_cap);
    /* overwrite the installed ledger L with L_forge (tags under the attacker's wrong key) */
    (void)read_into("var/a4_lforge.bin", (uint8_t *)lvma, 24 + 256 * 12);
    sh_write0("ATTACK A4: swapped (P_mal, L_forge) forged under a wrong key\n");
}
