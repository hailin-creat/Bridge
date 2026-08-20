#include "hkdf.h"
#include "hmac_sha256.h"
#include <string.h>

void hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                 const uint8_t *salt, size_t salt_len,
                 const uint8_t *info, size_t info_len,
                 uint8_t *out, size_t out_len){
    uint8_t prk[32], t[32];
    uint8_t buf[32 + 256 + 1];
    size_t done = 0, t_len = 0;
    uint8_t ctr = 1;
    if (salt == NULL || salt_len == 0){
        uint8_t z[32];
        memset(z, 0, 32);
        hmac_sha256(z, 32, ikm, ikm_len, prk);
    } else {
        hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    }
    while (done < out_len){
        memcpy(buf, t, t_len);
        memcpy(buf + t_len, info, info_len);
        buf[t_len + info_len] = ctr;
        hmac_sha256(prk, 32, buf, t_len + info_len + 1, t);
        {
            size_t n = (out_len - done < 32) ? (out_len - done) : 32;
            memcpy(out + done, t, n);
            done += n;
        }
        t_len = 32;
        ctr++;
    }
}
