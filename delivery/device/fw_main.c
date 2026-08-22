/* BRIDGE device acceptance firmware (QEMU lm3s6965evb bare metal).
 *
 * Startup: verify the RoleManifest (t-of-n Ed25519 multisignature; the n root public
 * keys and the manifest are pre-provisioned via semihosting files) -> trust the
 * delivery public key.
 * No state file -> register mode: software-simulated PUF + fuzzy extractor establish
 * SK_i, generate an X25519 key pair (private key sealed under SK_i), write the state
 * and registration files.
 * State file present -> accept mode: PUF recovers SK_i -> unseal sk_i -> recover
 * K_root (X25519 ECDH) -> decrypt W_i -> verify σ_B, cross-check, monotonic version,
 * and per-item verify H(P)/H(E_i)/H(L_i) -> install (P->0x20000000, L_i->M.L_VMA)
 * -> bx 0x20000001 jump to execute P.
 *
 * The delivery object T_i is read entirely into the P region (0x20000000, <=48K) as a
 * staging area -- the P image is compact (~5K) + ledger (~3K); a single AEAD decrypt
 * is done in place, and after verification passes it is memmove'd into place.
 */
#include "crypto/monocypher.h"
#include "crypto/sha256.h"
#include "crypto/sha512.h"
#include "crypto/hkdf.h"
#include "identity/puf.h"
#include "identity/fe.h"
#include "crypto/aead_ietf.h"
#include "crypto/ed_rfc8032.h"
#include "lzss.h"
#include "ledger.h"
#include "semihost.h"
#ifdef ATTACK_A4
#include "a4_swap.h"
#endif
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

/* ---- output ---- */
static void p(const char *s){ sh_write0(s); }
static void hex_str(const uint8_t *b, int n, char *out){
    static const char h[] = "0123456789abcdef";
    for (int i = 0; i < n; i++){ out[2 * i] = h[b[i] >> 4]; out[2 * i + 1] = h[b[i] & 15]; }
    out[2 * n] = 0;
}
static int hex_dec(const char *s, int n, uint8_t *out){   /* n = byte count (2n hex chars) */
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

/* ---- semihosting file helpers ---- */
static uint32_t f_read_all(const char *path, uint8_t *buf, uint32_t cap){
    int fd = sh_open(path, 1);                  /* "rb" */
    if (fd < 0) return 0;
    uint32_t n = 0;
    while (n < cap){
        uint32_t left = sh_read(fd, buf + n, cap - n);  /* bytes still unread */
        if (left == cap - n) break;             /* no progress (EOF) */
        n += (cap - n) - left;
        if (left == 0) break;
    }
    sh_close(fd);
    return n;
}
static void f_write_all(const char *path, const uint8_t *buf, uint32_t n){
    int fd = sh_open(path, 5);                  /* "wb" */
    if (fd < 0) return;
    sh_write(fd, buf, n);                       /* prototype: single complete write (QEMU files have no short writes) */
    sh_close(fd);
}

/* ---- little-endian read/write ---- */
static uint32_t rd32(const uint8_t *b){ return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24); }
static void wr32(uint8_t *b, uint32_t v){ b[0] = v; b[1] = v >> 8; b[2] = v >> 16; b[3] = v >> 24; }

/* ---- minimal JSON field extraction (M is canonical JSON: sorted keys, no spaces) ---- */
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
            return 1;                           /* numeric field */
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

/* ---- boot trust root: RoleManifest t-of-n multisignature ---- */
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

/* ---- state file ----
 * S\x01 ‖ u32 32 D ‖ u32 16 C_i ‖ u32 8 h_i ‖ u32 48 s_i ‖ u32 20 lastver_ct ‖ u32 4 noise_ctr */
static uint8_t g_D[32], g_C[16], g_h[8], g_s[48], g_lv[20];
static uint32_t g_ctr;
/* Ledger staging: decompressing P_cz overwrites the entire P region (APP_BASE..),
 * so L must first be stashed in the device .bss (outside the P region) to avoid loss.
 * table 256 -> L <= 24+256*12=3096B. */
static uint8_t g_Lbuf[24 + 256 * 12];
/* A3 persistent-image: E_i (sealed K_root) + ctx live in the T buffer at APP_BASE,
 * which decompression overwrites -- stash them before decompress, then persist
 * installed.bin + Ei + ctx for boot-from-installed. E_i seals K_root (only the device's
 * PUF-bound sk_i recovers it), so persisting E_i is safe (unlike persisting K_root). */
static uint8_t g_Ei_buf[256];
static uint8_t g_ctx_buf[128];
static uint32_t g_lenE, g_lctx, g_imglen;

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

/* ---- register mode ---- */
static void do_register(void){
    /* D = SHA256(seed string ‖ DEVICE_ID) -- the software-simulated PUF device master secret */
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

/* ---- accept mode ---- */
static void reject(const char *why){
    p("REJECT ");
    p(why);
    p("\n");
    sh_exit(1);
}

/* ---- E1 attack-injection helpers (ifdef-guarded; mirror runtime/app/main.c ATTACK) ----
 * min_block_off: scan a ledger image for the min non-zero block off = first-executed block.
 * tamper_exec_text: flip one byte in that block's content (right after its __bb_verify);
 *   the next __bb_verify recomputes a mismatched tag under g_key -> BRIDGE FAULT. */
static uint32_t min_block_off(const uint8_t *base){
    uint32_t min = 0xFFFFFFFFu;                          /* entries are a hash table -> scan all slots */
    for (uint32_t i = 0; i < 256; i++){                   /* table 256 (broker default; matches g_Lbuf) */
        uint32_t off = rd32(base + 24 + 12 * i);
        if (off != 0 && off < min) min = off;
    }
    return min;
}
static void tamper_exec_text(const uint8_t *ledger_base, uint32_t text_base){
    uint32_t off = min_block_off(ledger_base);
    volatile uint8_t *cp = (volatile uint8_t *)(text_base + off + 4);
    *cp ^= 0xFF;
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
    /* PUF recovery (next noise counter) -> SK_i -> unseal sk_i */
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

    /* read the delivery object -> stage in the P region */
    char dpath[64];
    {
        static const char pre[] = "var/delivery_";   /* 13 chars */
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

    /* recover K_root: X25519(sk_i, eph) -> K_ecdh -> AEAD (aad=ctx) */
    uint8_t shared[32], K_ecdh[32], K_root[32];
    crypto_x25519(shared, sk_i, E_i);
    hkdf_sha256(shared, 32, (const uint8_t *)"BRIDGE-ecdh-v1", strlen("BRIDGE-ecdh-v1"),
                ctx, lctx, K_ecdh, 32);
    if (!aead_ietf_unlock(K_root, E_i + lenE - 16, K_ecdh, ZERO12, ctx, lctx,
                          E_i + 32, lenE - 48)) reject("kroot");

    /* decrypt W_i (in place, aad=ctx) */
    uint8_t K_enc[32], info2[64 + 4];
    memcpy(info2, ctx, lctx);
    memcpy(info2 + lctx, "|enc", 4);
    hkdf_sha256(K_root, 32, (const uint8_t *)"BRIDGE-enc-v1", strlen("BRIDGE-enc-v1"),
                info2, lctx + 4, K_enc, 32);
    if (!aead_ietf_unlock((uint8_t *)W, W + lenW - 16, K_enc, ZERO12, ctx, lctx,
                          W, lenW - 16)) reject("decrypt");

    /* Derive the ledger PRF key K_rt (same parameters as the Broker: HKDF(K_root,
     * "BRIDGE-rt-v1", ctx‖"|rt", 16)). The delivered ledger carries only the tag, not
     * the key (broker --no-embed-key); the runtime key is derived by the device from the
     * device-bound K_root -- a local attacker who reads out the delivery object still
     * cannot obtain the key and cannot forge a tag-matching ledger for a malicious
     * image. ctx still points at the T header here (install overwrites APP_BASE), so
     * derive first and write the key field of the installed ledger after install for
     * bridge_init to read. */
    uint8_t K_rt[16], info_rt[64 + 3];
    memcpy(info_rt, ctx, lctx);
    memcpy(info_rt + lctx, "|rt", 3);
    hkdf_sha256(K_root, 32, (const uint8_t *)"BRIDGE-rt-v1", strlen("BRIDGE-rt-v1"),
                info_rt, lctx + 3, K_rt, 16);

    /* parse pt = lenP|P|lenL|L|lenM|M|64|sig */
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

    /* unified acceptance: ed25519_rfc8032_check returns 1 = valid */
    if (ed25519_rfc8032_check(sig, g_delivery_pk, M, lenM) == 0) reject("bad-sig");
    /* Fix: re-derive the parsed locals from APP_BASE (a constant, not a clobbered
     * register) after the σ_B verify. clang-18/armv7m/-O2 has a reg-alloc bug
     * (ed_rfc8032.c:30) that clobbers do_accept's register-resident pointer/length
     * locals (W, P, L, M, E_i, ctx, ...) across the noinline verify call; re-deriving
     * from APP_BASE (memory) is robust across all codegen (baseline + A2/A3/A4). */
    {
        const uint8_t *_T = (const uint8_t *)APP_BASE;
        lctx = (uint32_t)_T[2] | ((uint32_t)_T[3] << 8);
        ctx = _T + 4;
        uint32_t _pos = 4 + lctx;
        lenE = rd32(_T + _pos); _pos += 4;
        E_i = _T + _pos; _pos += lenE;
        _pos += 4;                       /* skip lenW */
        W = _T + _pos;
        uint32_t _q = 0; lenP = rd32(W + _q); _q += 4; P = W + _q; _q += lenP;
        lenL = rd32(W + _q); _q += 4; L = W + _q; _q += lenL;
        lenM = rd32(W + _q); _q += 4; M = W + _q; _q += lenM;
        lens = rd32(W + _q); _q += 4; sig = W + _q;
    }
    char f_id[33];
    if (json_get_str(M, lenM, "id_i", f_id, sizeof(f_id)) != 0
        || memcmp(f_id, id_hex, 16) != 0) reject("wrong-device");
    uint32_t ver = 0, lvma = 0, tbase = 0;
    if (json_get_u32(M, lenM, "ver", &ver) != 0) reject("manifest-ver");
    if (json_get_u32(M, lenM, "L_VMA", &lvma) != 0 || lvma == 0
        || lvma >= APP_BASE + APP_CAP) reject("manifest-lvma");
    if (json_get_u32(M, lenM, "T_BASE", &tbase) != 0 || tbase == 0
        || tbase < APP_BASE || tbase >= APP_BASE + APP_CAP) reject("manifest-tbase");
    /* recovery transform declaration: manifest comp must be lzss (this prototype only supports this transform) */
    char f_comp[16];
    if (json_get_str(M, lenM, "comp", f_comp, sizeof(f_comp)) != 0
        || f_comp[4] != 0 || memcmp(f_comp, "lzss", 4) != 0) reject("comp");
    /* version monotonicity: unseal last_ver */
    uint32_t last_ver = 0;
    if (!aead_ietf_unlock((uint8_t *)&last_ver, g_lv + 4, K_ver, ZERO12, NULL, 0,
                          g_lv, 4)) reject("ver-state");
    if (ver <= last_ver) reject("version");
    /* per-item verification of the four hashes */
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
    /* ledger metadata */
    if (lenL < 8 || rd32(L) != 0x42524944u) reject("ledger-magic");
    if (rd32(L + 4) == 0 || rd32(L + 4) > 256) reject("ledger-nblocks");

    /* Recovery transform + install: the delivery payload P is the compressed P_cz
     * (manifest comp=lzss). First stash L into g_Lbuf (outside the P region), move P_cz
     * to the end of the P region, then decompress forward into APP_BASE (write
     * [APP_BASE,+olen), read [APP_BASE+APP_CAP-lenP_cz,...); no-overlap condition
     * olen+lenP_cz<=APP_CAP). The decompressed output P_exec is already at APP_BASE; the
     * ledger hole is at lvma: write L (staged) into the hole and write K_rt into the key
     * field. The ledger carries only the tag, not the key; the runtime key is derived by
     * the device (see K_rt above). */
    memcpy(g_Lbuf, L, lenL);
    memcpy(g_Ei_buf, E_i, lenE); g_lenE = lenE;           /* stash before decompress overwrites T */
    memcpy(g_ctx_buf, ctx, lctx); g_lctx = lctx;
    {
        uint32_t src_dst = APP_BASE + APP_CAP - lenP;       /* move P_cz to the end of the P region */
        volatile uint8_t *s = (volatile uint8_t *)src_dst;
        for (uint32_t i = 0; i < lenP; i++) s[i] = P[i];    /* P lies within W (offset from APP_BASE), no overlap with the end */
        size_t olen = lzss_decompress((const uint8_t *)src_dst, lenP,
                                      (uint8_t *)APP_BASE, APP_CAP);
        if (olen == (size_t)-1 || olen > APP_CAP) reject("decompress");
        g_imglen = (uint32_t)olen;
        uint32_t ledger_off = lvma - APP_BASE;
        if (ledger_off + lenL > olen) reject("install-layout");
    }
#ifdef ATTACK_A1
    /* diverge P_exec right after the recovery (decompression) transform, before install.
     * H_P covered P_cz (the delivered artifact); the ledger covers P_exec (the executed
     * object). The transform output is the first place executed != delivered can arise. */
    tamper_exec_text(g_Lbuf, tbase);
    p("ATTACK A1: tampered decompressed output\n");
#endif
    {
        volatile uint8_t *ld = (volatile uint8_t *)lvma;
        for (uint32_t li = 0; li < lenL; li++) ld[li] = g_Lbuf[li];
    }
    /* Write the device-derived K_rt to the non-swappable handoff (device RAM 0x2000C000+,
     * which neither the payload image nor the ledger can touch), rather than the ledger's
     * key field -- the ledger can be wholly replaced by a local attacker, so the key must
     * not live in the swappable ledger. When bridge_init sees the ledger key field as 0
     * (keyless) it reads g_key from the handoff. Thus the delivery object never contains
     * the plaintext key, and the runtime key is not in a swappable image (device RAM
     * handoff only). */
    {
        volatile uint32_t *hk = (volatile uint32_t *)BRIDGE_RT_KEY_HANDOFF;
        volatile uint8_t *hkb = (volatile uint8_t *)BRIDGE_RT_KEY_HANDOFF;
        hk[0] = BRIDGE_RT_KEY_MAGIC;                          /* mark the handoff present */
        for (int ki = 0; ki < 16; ki++) hkb[4 + ki] = K_rt[ki]; /* K_rt after the magic */
    }
#ifdef ATTACK_A2
    /* diverge the correctly-recovered+installed object in the verify→execute window
     * (post-install, pre-jump): the object was right, a local attacker tampers it before
     * it runs. The ledger recomputes from the tampered live bytes -> BRIDGE FAULT. */
    tamper_exec_text((uint8_t *)lvma, tbase);
    p("ATTACK A2: tampered installed object (verify→exec TOCTOU)\n");
#endif
#ifdef ATTACK_A4
    /* post-accept self-consistent policy swap: replace (P_exec, L) with a malicious
     * (P_mal, L_forge) forged under an attacker-chosen key. The device-derived K_rt
     * lives in the non-swappable handoff (untouched by the payload-region swap), so
     * bridge_init recomputes P_mal under K_rt -> != L_forge -> BRIDGE FAULT. */
    a4_swap(lvma, APP_BASE, APP_CAP);
#endif
    /* seal the new version state and write it back */
    {
        uint8_t mac[16], verb[4];
        wr32(verb, ver);
        aead_ietf_lock(g_lv, mac, K_ver, ZERO12, NULL, 0, verb, 4);
        memcpy(g_lv + 4, mac, 16);
        g_ctr = g_ctr + 1;
        state_save();
    }
#if !defined(ATTACK_A1) && !defined(ATTACK_A2) && !defined(ATTACK_A4)
    /* A3 persistent-image: persist the installed image + sealed K_root (E_i) + ctx for
     * the boot-from-installed path (attack builds skip this). The image carries the
     * keyless ledger L at lvma; the boot path re-derives K_rt into the non-swappable
     * handoff, so a tampered persisted image faults at __bb_verify. */
    f_write_all("var/installed.bin", (const uint8_t *)APP_BASE, g_imglen);
    f_write_all("var/inst_ei.bin", g_Ei_buf, g_lenE);
    f_write_all("var/inst_ctx.bin", g_ctx_buf, g_lctx);
#endif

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
    /* jump to execute the delivery payload (Thumb entry) */
    {
        void (*app)(void) = (void (*)(void))(APP_BASE | 1u);
        app();
    }
    for (;;) ;
}

/* A3 persistent-image boot: load the persisted installed image (no re-delivery),
 * recover K_root from the sealed E_i (PUF -> sk_i -> X25519), derive K_rt into the
 * non-swappable handoff, and execute. If installed.bin was tampered between boots
 * (the A3 attack), the ledger recomputes from the tampered bytes under K_rt at the
 * first __bb_verify -> BRIDGE FAULT. Compiled in always; selected by BOOT_INSTALLED. */
static void do_boot_installed(void){
    uint8_t tmp[64], sk_i[32], pk_i[32];
    memcpy(tmp, g_D, 32); memcpy(tmp + 32, "x25519-sk", 9); sha256(tmp, 41, sk_i);
    crypto_x25519_public_key(pk_i, sk_i);
    char id_hex[33];
    { uint8_t ih[32]; sha256(pk_i, 32, ih); hex_str(ih, 16, id_hex); }
    /* PUF -> SK_i -> unseal sk_i (same as do_accept) */
    uint8_t R[96], SK[32];
    puf_read(g_D, g_C, g_ctr + 1, R);
    fe_extract(R, g_h, SK);
    uint8_t K_seal[32];
    hkdf_sha256(SK, 32, (const uint8_t *)"BRIDGE-seal-v1", strlen("BRIDGE-seal-v1"),
                (const uint8_t *)id_hex, 16, K_seal, 32);
    uint8_t sk2[32];
    if (!aead_ietf_unlock(sk2, g_s + 32, K_seal, ZERO12, NULL, 0, g_s, 32)
        || memcmp(sk2, sk_i, 32) != 0) reject("unseal-boot");
    /* load the persisted sealed E_i + ctx (reuse the stash buffers) */
    g_lenE = f_read_all("var/inst_ei.bin", g_Ei_buf, sizeof g_Ei_buf);
    if (g_lenE < 48) reject("no-ei");
    g_lctx = f_read_all("var/inst_ctx.bin", g_ctx_buf, sizeof g_ctx_buf);
    if (g_lctx == 0 || g_lctx > 64) reject("no-ctx");
    /* recover K_root (X25519 + HKDF + AEAD, same as do_accept) */
    uint8_t shared[32], K_ecdh[32], K_root[32];
    crypto_x25519(shared, sk_i, g_Ei_buf);
    hkdf_sha256(shared, 32, (const uint8_t *)"BRIDGE-ecdh-v1", strlen("BRIDGE-ecdh-v1"),
                g_ctx_buf, g_lctx, K_ecdh, 32);
    if (!aead_ietf_unlock(K_root, g_Ei_buf + g_lenE - 16, K_ecdh, ZERO12,
                          g_ctx_buf, g_lctx, g_Ei_buf + 32, g_lenE - 48)) reject("kroot-boot");
    /* derive K_rt + write the non-swappable handoff */
    uint8_t K_rt[16], info_rt[64 + 3];
    memcpy(info_rt, g_ctx_buf, g_lctx); memcpy(info_rt + g_lctx, "|rt", 3);
    hkdf_sha256(K_root, 32, (const uint8_t *)"BRIDGE-rt-v1", strlen("BRIDGE-rt-v1"),
                info_rt, g_lctx + 3, K_rt, 16);
    {
        volatile uint32_t *hk = (volatile uint32_t *)BRIDGE_RT_KEY_HANDOFF;
        volatile uint8_t *hkb = (volatile uint8_t *)BRIDGE_RT_KEY_HANDOFF;
        hk[0] = BRIDGE_RT_KEY_MAGIC;
        for (int ki = 0; ki < 16; ki++) hkb[4 + ki] = K_rt[ki];
    }
    /* load the persisted installed image + execute */
    uint32_t n = f_read_all("var/installed.bin", (uint8_t *)APP_BASE, APP_CAP);
    if (n == 0) reject("no-installed");
    p("BOOT installed (from persisted image)\n");
    void (*app)(void) = (void (*)(void))(APP_BASE | 1u);
    app();
    for (;;) ;
}

/* ---- entry ---- */
int fw_main(void){
    if (boot_trust() != 0) sh_exit(1);
    if (state_load() != 0){
        do_register();                          /* does not return */
    }
#ifdef BOOT_INSTALLED
    do_boot_installed();                        /* A3: boot from persisted image */
#else
    do_accept();
#endif
    for (;;) ;
    return 0;
}
