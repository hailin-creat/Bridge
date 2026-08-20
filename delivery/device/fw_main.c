/* BRIDGE 设备验收固件（QEMU lm3s6965evb 裸机）。
 *
 * 启动：验证 RoleManifest（t-of-n Ed25519 多签，n 把 root 公钥与清单经
 * semihosting 文件预置）→ 信任 delivery 公钥。
 * 无状态文件 → 注册模式：软件模拟 PUF + 模糊提取器建立 SK_i，生成 X25519
 * 密钥对（私钥用 SK_i 封存），写状态与注册文件。
 * 有状态文件 → 验收模式：PUF 恢复 SK_i → 解封 sk_i → 解 K_root（X25519 ECDH）
 * → 解密 W_i → 验 σ_B、交叉核对、版本单调、逐项验 H(P)/H(E_i)/H(L_i)
 * → 安装（P→0x20000000、L_i→M.L_VMA）→ bx 0x20000001 跳转执行 P。
 *
 * 交付对象 T_i 整体读入 P 区（0x20000000，≤48K）作暂存 —— P 镜像紧凑
 * （~5K）+ 账本（~3K），单次 AEAD 解密原地进行，验证通过后再 memmove 安装。
 */
#include "crypto/monocypher.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "crypto/hkdf.h"
#include "identity/puf.h"
#include "identity/fe.h"
#include "crypto/aead_ietf.h"
#include "crypto/ed_rfc8032.h"
#include "semihost.h"
#include <stdint.h>
#include <string.h>

#define APP_BASE   0x20000000u
#define APP_CAP    0xC000u                      /* 48K */
#ifndef T_MULTISIG
#define T_MULTISIG 2
#endif
#ifndef DEVICE_ID
#define DEVICE_ID 0
#endif
static const uint8_t ZERO12[12] = {0};

/* ---- 输出 ---- */
static void p(const char *s){ sh_write0(s); }
static void hex_str(const uint8_t *b, int n, char *out){
    static const char h[] = "0123456789abcdef";
    for (int i = 0; i < n; i++){ out[2 * i] = h[b[i] >> 4]; out[2 * i + 1] = h[b[i] & 15]; }
    out[2 * n] = 0;
}
static int hex_dec(const char *s, int n, uint8_t *out){   /* n = 字节数（hex 2n） */
    static const char h[] = "0123456789abcdef";
    for (int i = 0; i < n; i++){
        int hi = -1, lo = -1;
        for (int j = 0; j < 16; j++){
            if (s[2 * i] == h[j] || s[2 * i] == h[j] - 32) hi = j;
            if (s[2 * i + 1] == h[j] || s[2 * i + 1] == h[j] - 32) lo = j;
        }
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* ---- semihosting 文件辅助 ---- */
static uint32_t f_read_all(const char *path, uint8_t *buf, uint32_t cap){
    int fd = sh_open(path, 1);                  /* "rb" */
    if (fd < 0) return 0;
    uint32_t n = 0;
    while (n < cap){
        uint32_t left = sh_read(fd, buf + n, cap - n);  /* 未读字节数 */
        if (left == cap - n) break;             /* 无进展（EOF） */
        n += (cap - n) - left;
        if (left == 0) break;
    }
    sh_close(fd);
    return n;
}
static void f_write_all(const char *path, const uint8_t *buf, uint32_t n){
    int fd = sh_open(path, 5);                  /* "wb" */
    if (fd < 0) return;
    sh_write(fd, buf, n);                       /* 原型：一次写完（QEMU 文件无短写） */
    sh_close(fd);
}

/* ---- 小端读写 ---- */
static uint32_t rd32(const uint8_t *b){ return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); }
static void wr32(uint8_t *b, uint32_t v){ b[0] = v; b[1] = v >> 8; b[2] = v >> 16; b[3] = v >> 24; }

/* ---- 极简 JSON 字段提取（M 为 canonical JSON：键排序、无空格） ---- */
static int json_get_str(const uint8_t *m, size_t len, const char *key, char *out, size_t cap){
    size_t klen = strlen(key);
    for (size_t i = 0; i + klen + 4 <= len; i++){
        if (m[i] == '"' && memcmp(m + i + 1, key, klen) == 0
            && m[i + 1 + klen] == '"' && m[i + 2 + klen] == ':'){
            size_t j = i + 3 + klen;
            if (m[j] == '"'){
                size_t s = ++j;
                while (j < len && m[j] != '"') j++;
                size_t n = j - s;
                if (n < cap){ memcpy(out, m + s, n); out[n] = 0; }
                return 0;
            }
            return 1;                           /* 数字字段 */
        }
    }
    return -1;
}
static int json_get_u32(const uint8_t *m, size_t len, const char *key, uint32_t *out){
    size_t klen = strlen(key);
    for (size_t i = 0; i + klen + 4 <= len; i++){
        if (m[i] == '"' && memcmp(m + i + 1, key, klen) == 0
            && m[i + 1 + klen] == '"' && m[i + 2 + klen] == ':'){
            size_t j = i + 3 + klen;
            if (m[j] != '"'){
                uint32_t v = 0;
                while (j < len && m[j] >= '0' && m[j] <= '9'){ v = v * 10 + (uint32_t)(m[j] - '0'); j++; }
                *out = v;
                return 0;
            }
        }
    }
    return -1;
}

/* ---- 启动信任根：RoleManifest t-of-n 多签 ---- */
static uint8_t g_delivery_pk[32];

static int boot_trust(void){
    static uint8_t roots[16 * 32];
    static uint8_t art[512];
    uint32_t nr = f_read_all("var/root_pubkeys.bin", roots, sizeof(roots));
    if (nr < 6 || roots[0] != 'K' || roots[1] != 1){ p("REJECT root-pubkeys\n"); return -1; }
    uint32_t n = rd32(roots + 2);
    if (n == 0 || n > 16 || nr < 6 + n * 32){ p("REJECT root-pubkeys-len\n"); return -1; }
    const uint8_t *pks = roots + 6;
    uint32_t al = f_read_all("var/role_manifest.bin", art, sizeof(art));
    if (al < 6 || art[0] != 'M' || art[1] != 1){ p("REJECT role-manifest\n"); return -1; }
    uint32_t mlen = rd32(art + 2);
    if (al < 6 + mlen + 2){ p("REJECT role-manifest-len\n"); return -1; }
    const uint8_t *manifest = art + 6;
    const uint8_t *sigs = art + 6 + mlen;
    uint32_t nsig = (uint32_t)sigs[0] | ((uint32_t)sigs[1] << 8);
    uint32_t pos = 2, ok = 0, used = 0;
    for (uint32_t s = 0; s < nsig; s++){
        if (6 + mlen + pos + 65 > al) break;
        uint32_t idx = sigs[pos];
        const uint8_t *sig = sigs + pos + 1;
        pos += 65;
        if (idx >= n || (used & (1u << idx))) continue;
        if (ed25519_rfc8032_check(sig, pks + idx * 32, manifest, mlen)){
            used |= 1u << idx;
            ok++;
        }
    }
    if (ok < T_MULTISIG){ p("REJECT role-manifest-sigs\n"); return -1; }
    char dpk[129];
    if (json_get_str(manifest, mlen, "delivery_pk", dpk, sizeof(dpk)) != 0
        || hex_dec(dpk, 32, g_delivery_pk) != 0){ p("REJECT role-manifest-pk\n"); return -1; }
    p("ROLE-MANIFEST OK (t=");
    {
        char tb[4] = {'0' + (T_MULTISIG % 10), '\n', 0, 0};
        p(tb);
    }
    return 0;
}

/* ---- 状态文件 ----
 * S\x01 ‖ u32 32 D ‖ u32 16 C_i ‖ u32 8 h_i ‖ u32 48 s_i ‖ u32 20 lastver_ct ‖ u32 4 noise_ctr */
static uint8_t g_D[32], g_C[16], g_h[8], g_s[48], g_lv[20];
static uint32_t g_ctr;

static int state_load(void){
    static uint8_t st[256];
    uint32_t n = f_read_all("var/state.bin", st, sizeof(st));
    if (n < 2 || st[0] != 'S' || st[1] != 1) return -1;
    uint32_t pos = 2, lens[6] = {32, 16, 8, 48, 20, 4};
    uint8_t *dst[6] = {g_D, g_C, g_h, g_s, g_lv, (uint8_t *)&g_ctr};
    for (int i = 0; i < 6; i++){
        if (pos + 4 + lens[i] > n || rd32(st + pos) != lens[i]) return -1;
        memcpy(dst[i], st + pos + 4, lens[i]);
        pos += 4 + lens[i];
    }
    return 0;
}
static void state_save(void){
    uint8_t st[256];
    uint32_t pos = 0;
    st[pos++] = 'S'; st[pos++] = 1;
    const uint8_t *src[6] = {g_D, g_C, g_h, g_s, g_lv, (const uint8_t *)&g_ctr};
    uint32_t lens[6] = {32, 16, 8, 48, 20, 4};
    for (int i = 0; i < 6; i++){
        wr32(st + pos, lens[i]); pos += 4;
        memcpy(st + pos, src[i], lens[i]); pos += lens[i];
    }
    f_write_all("var/state.bin", st, pos);
}

/* ---- 注册模式 ---- */
static void do_register(void){
    /* D = SHA256(种子串 ‖ DEVICE_ID) —— 软件模拟 PUF 的器件主秘密 */
    char seed[64];
    {
        static const char pre[] = "BRIDGE-device-master-demo-v1";
        int l = 0;
        while (pre[l]){ seed[l] = pre[l]; l++; }
        seed[l++] = '|';
        seed[l++] = (char)('0' + (DEVICE_ID % 10));
        sha256((const uint8_t *)seed, (size_t)l, g_D);
    }
    uint8_t tmp[64];
    memcpy(tmp, g_D, 32);
    memcpy(tmp + 32, "challenge", 9);
    sha256(tmp, 41, tmp);
    memcpy(g_C, tmp, 16);
    memcpy(tmp, g_D, 32);
    memcpy(tmp + 32, "salt", 4);
    sha256(tmp, 36, tmp);
    memcpy(g_h, tmp, 8);
    uint8_t sk_i[32], pk_i[32];
    memcpy(tmp, g_D, 32);
    memcpy(tmp + 32, "x25519-sk", 9);
    sha256(tmp, 41, sk_i);
    crypto_x25519_public_key(pk_i, sk_i);

    uint8_t R[96], SK[32];
    puf_read(g_D, g_C, 0, R);
    fe_extract(R, g_h, SK);
    char id_hex[33];
    {
        uint8_t ih[32];
        sha256(pk_i, 32, ih);
        hex_str(ih, 16, id_hex);
    }
    uint8_t K_seal[32], K_ver[32], mac[16], ver0[4] = {0, 0, 0, 0};
    hkdf_sha256(SK, 32, (const uint8_t *)"BRIDGE-seal-v1", strlen("BRIDGE-seal-v1"),
                (const uint8_t *)id_hex, 16, K_seal, 32);
    hkdf_sha256(SK, 32, (const uint8_t *)"BRIDGE-ver-v1", strlen("BRIDGE-ver-v1"),
                (const uint8_t *)id_hex, 16, K_ver, 32);
    aead_ietf_lock(g_s, mac, K_seal, ZERO12, NULL, 0, sk_i, 32);
    memcpy(g_s + 32, mac, 16);
    aead_ietf_lock(g_lv, mac, K_ver, ZERO12, NULL, 0, ver0, 4);
    memcpy(g_lv + 4, mac, 16);
    g_ctr = 0;
    state_save();

    uint8_t reg[128];
    uint32_t pos = 0;
    reg[pos++] = 'R'; reg[pos++] = 1;
    wr32(reg + pos, 16); pos += 4; memcpy(reg + pos, g_C, 16); pos += 16;
    wr32(reg + pos, 32); pos += 4; memcpy(reg + pos, pk_i, 32); pos += 32;
    wr32(reg + pos, 16); pos += 4; memcpy(reg + pos, id_hex, 16); pos += 16;
    char rpath[64];
    {
        static const char pre[] = "var/reg_";
        memcpy(rpath, pre, 8);
        memcpy(rpath + 8, id_hex, 16);
        memcpy(rpath + 24, ".bin", 5);
    }
    f_write_all(rpath, reg, pos);
    p("REGISTERED id=");
    p(id_hex);
    p("\n");
    sh_exit(0);
}

/* ---- 验收模式 ---- */
static void reject(const char *why){
    p("REJECT ");
    p(why);
    p("\n");
    sh_exit(1);
}

static void do_accept(void){
    uint8_t tmp[64], sk_i[32], pk_i[32];
    memcpy(tmp, g_D, 32);
    memcpy(tmp + 32, "x25519-sk", 9);
    sha256(tmp, 41, sk_i);
    crypto_x25519_public_key(pk_i, sk_i);
    char id_hex[33];
    {
        uint8_t ih[32];
        sha256(pk_i, 32, ih);
        hex_str(ih, 16, id_hex);
    }
    /* PUF 恢复（下一次噪声计数）→ SK_i → 解封 sk_i */
    uint8_t R[96], SK[32];
    puf_read(g_D, g_C, g_ctr + 1, R);
    fe_extract(R, g_h, SK);
    uint8_t K_seal[32], K_ver[32];
    hkdf_sha256(SK, 32, (const uint8_t *)"BRIDGE-seal-v1", strlen("BRIDGE-seal-v1"),
                (const uint8_t *)id_hex, 16, K_seal, 32);
    hkdf_sha256(SK, 32, (const uint8_t *)"BRIDGE-ver-v1", strlen("BRIDGE-ver-v1"),
                (const uint8_t *)id_hex, 16, K_ver, 32);
    uint8_t sk2[32];
    if (!aead_ietf_unlock(sk2, g_s + 32, K_seal, ZERO12, NULL, 0, g_s, 32)
        || memcmp(sk2, sk_i, 32) != 0) reject("unseal");

    /* 读交付对象 → P 区暂存 */
    char dpath[64];
    {
        static const char pre[] = "var/delivery_";   /* 13 字符 */
        memcpy(dpath, pre, 13);
        memcpy(dpath + 13, id_hex, 16);
        memcpy(dpath + 29, ".bin", 5);
    }
    uint8_t *T = (uint8_t *)APP_BASE;
    uint32_t tlen = f_read_all(dpath, T, APP_CAP);
    if (tlen < 2 || T[0] != 'T' || T[1] != 1) reject("delivery-file");
    uint32_t lctx = (uint32_t)T[2] | ((uint32_t)T[3] << 8);
    uint32_t pos = 4 + lctx;
    if (tlen < pos + 4) reject("delivery-hdr");
    const uint8_t *ctx = T + 4;
    uint32_t lenE = rd32(T + pos); pos += 4;
    if (tlen < pos + lenE + 4) reject("delivery-hdr");
    const uint8_t *E_i = T + pos; pos += lenE;
    uint32_t lenW = rd32(T + pos); pos += 4;
    if (tlen < pos + lenW) reject("delivery-hdr");
    const uint8_t *W = T + pos;

    /* 解 K_root：X25519(sk_i, eph) → K_ecdh → AEAD（aad=ctx） */
    uint8_t shared[32], K_ecdh[32], K_root[32];
    crypto_x25519(shared, sk_i, E_i);
    hkdf_sha256(shared, 32, (const uint8_t *)"BRIDGE-ecdh-v1", strlen("BRIDGE-ecdh-v1"),
                ctx, lctx, K_ecdh, 32);
    if (!aead_ietf_unlock(K_root, E_i + lenE - 16, K_ecdh, ZERO12, ctx, lctx,
                          E_i + 32, lenE - 48)) reject("kroot");

    /* 解密 W_i（原地，aad=ctx） */
    uint8_t K_enc[32], info2[64 + 4];
    memcpy(info2, ctx, lctx);
    memcpy(info2 + lctx, "|enc", 4);
    hkdf_sha256(K_root, 32, (const uint8_t *)"BRIDGE-enc-v1", strlen("BRIDGE-enc-v1"),
                info2, lctx + 4, K_enc, 32);
    if (!aead_ietf_unlock((uint8_t *)W, W + lenW - 16, K_enc, ZERO12, ctx, lctx,
                          W, lenW - 16)) reject("decrypt");

    /* 解析 pt = lenP|P|lenL|L|lenM|M|64|sig */
    uint32_t q = 0;
    uint32_t lenP = rd32(W + q); q += 4;
    const uint8_t *P = W + q; q += lenP;
    uint32_t lenL = rd32(W + q); q += 4;
    const uint8_t *L = W + q; q += lenL;
    uint32_t lenM = rd32(W + q); q += 4;
    const uint8_t *M = W + q; q += lenM;
    uint32_t lens = rd32(W + q); q += 4;
    if (lens != 64 || q + 64 > lenW) reject("pt-layout");
    const uint8_t *sig = W + q;

    /* 统一验收：ed25519_rfc8032_check 返回 1 = 有效 */
    if (ed25519_rfc8032_check(sig, g_delivery_pk, M, lenM) == 0) reject("bad-sig");
    char f_id[33];
    if (json_get_str(M, lenM, "id_i", f_id, sizeof(f_id)) != 0
        || memcmp(f_id, id_hex, 16) != 0) reject("wrong-device");
    uint32_t ver = 0, lvma = 0;
    if (json_get_u32(M, lenM, "ver", &ver) != 0) reject("manifest-ver");
    if (json_get_u32(M, lenM, "L_VMA", &lvma) != 0 || lvma == 0
        || lvma >= APP_BASE + APP_CAP) reject("manifest-lvma");
    /* 版本单调：解封 last_ver */
    uint32_t last_ver = 0;
    if (!aead_ietf_unlock((uint8_t *)&last_ver, g_lv + 4, K_ver, ZERO12, NULL, 0,
                          g_lv, 4)) reject("ver-state");
    if (ver <= last_ver) reject("version");
    /* 四哈希逐项校验 */
    {
        static const char *keys[3] = {"H_P", "H_L", "H_E"};
        const uint8_t *datas[3] = {P, L, E_i};
        uint32_t dlens[3] = {lenP, lenL, lenE};
        for (int k = 0; k < 3; k++){
            char want[65], got[65];
            uint8_t dig[32];
            if (json_get_str(M, lenM, keys[k], want, sizeof(want)) != 0)
                reject("manifest");
            sha256(datas[k], dlens[k], dig);
            hex_str(dig, 32, got);
            if (memcmp(got, want, 64) != 0)
                reject(k == 0 ? "hash-p" : k == 1 ? "hash-l" : "hash-e");
        }
    }
    /* 账本元数据 */
    if (lenL < 8 || rd32(L) != 0x42524944u) reject("ledger-magic");
    if (rd32(L + 4) == 0 || rd32(L + 4) > 256) reject("ledger-nblocks");

    /* 安装：先搬 P（跳过账本占位区），后写账本。
     * 顺序不可颠倒：账本目的区 [lvma, lvma+lenL) 与暂存区内的 P 源重叠，
     * 若先写账本会破坏 P 的源字节。 */
    {
        uint32_t ledger_off = lvma - APP_BASE;
        if (ledger_off > lenP || lenP < ledger_off + lenL) reject("install-layout");
        {
            volatile uint8_t *dd = (volatile uint8_t *)APP_BASE;
            for (uint32_t mi = 0; mi < ledger_off; mi++) dd[mi] = P[mi];
        }
        {
            volatile uint8_t *dd = (volatile uint8_t *)(lvma + lenL);
            for (uint32_t mi = 0; mi < lenP - ledger_off - lenL; mi++)
                dd[mi] = P[ledger_off + lenL + mi];
        }
    }
    {
        volatile uint8_t *ld = (volatile uint8_t *)lvma;
        for (uint32_t li = 0; li < lenL; li++) ld[li] = L[li];
    }
    /* 封存新版本状态并写回 */
    {
        uint8_t mac[16], verb[4];
        wr32(verb, ver);
        aead_ietf_lock(g_lv, mac, K_ver, ZERO12, NULL, 0, verb, 4);
        memcpy(g_lv + 4, mac, 16);
        g_ctr = g_ctr + 1;
        state_save();
    }

    p("ACCEPT id=");
    p(id_hex);
    p(" ver=");
    {
        char vb[12];
        uint32_t v2 = ver;
        char tb[11];
        int n2 = 0, i = 0;
        do { tb[n2++] = (char)('0' + v2 % 10); v2 /= 10; } while (v2);
        while (n2) vb[i++] = tb[--n2];
        vb[i] = 0;
        p(vb);
    }
    p("\n");
    /* 跳转执行交付负载（Thumb 入口） */
    {
        void (*app)(void) = (void (*)(void))(APP_BASE | 1u);
        app();
    }
    for (;;) ;
}

/* ---- 入口 ---- */
int fw_main(void){
    if (boot_trust() != 0) sh_exit(1);
    if (state_load() != 0){
        do_register();                          /* 不返回 */
    }
    do_accept();
    for (;;) ;
    return 0;
}
