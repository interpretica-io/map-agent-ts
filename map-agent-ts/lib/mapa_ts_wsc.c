/** @file
 * @brief map-agent-ts: the M2 of a registrar for the M1 of the agent
 *
 * Pure logic on the engine, as the wire builders are (decision D-6): the
 * test takes the M1 that the agent sends, and this file builds the M2 of
 * a registrar for it with OpenSSL. WSC 2.0.7, section 7: DH group 5, the
 * KDK, the key derivation "Wi-Fi Easy and Secure Key Derivation", the
 * Encrypted Settings in AES-128-CBC with the KeyWrapKey and the
 * Authenticator over M1 and M2 with the AuthKey.
 *
 * The plaintext of the Encrypted Settings is n blocks of zeros with the
 * last byte set by the test: that byte is the PKCS#5 padding length that
 * the agent reads (wsc/m2_padding).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "MAPA TS WSC"

#include "te_config.h"
#include <string.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "te_defs.h"
#include "logger_api.h"
#include "mapa_ts.h"

#define ATTR_AUTHENTICATOR      0x1005
#define ATTR_ENCR_SETTINGS      0x1018
#define ATTR_ENROLLEE_NONCE     0x101a
#define ATTR_MAC_ADDR           0x1020
#define ATTR_MSG_TYPE           0x1022
#define ATTR_PUBLIC_KEY         0x1032
#define ATTR_REGISTRAR_NONCE    0x1039
#define ATTR_RF_BANDS           0x103c
#define ATTR_VERSION            0x104a
#define WSC_MSG_M2              0x05

#define NONCE_LEN       16
#define DH_LEN          192
#define AES_BLOCK       16
#define AUTH_LEN        8
#define KDF_BYTES       80      /* AuthKey 32, KeyWrapKey 16, EMSK 32 */

/* RFC 3526, group 5: the 1536-bit MODP group of WSC */
static const char *dh5_p =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";

/* The first attribute @p type of @p m, or NULL. */
static const uint8_t *
attr_get(const uint8_t *m, size_t len, uint16_t type, size_t *alen)
{
    size_t p = 0;

    while (p + 4 <= len)
    {
        uint16_t t = (uint16_t)((m[p] << 8) | m[p + 1]);
        size_t   n = (size_t)((m[p + 2] << 8) | m[p + 3]);

        if (p + 4 + n > len)
            return NULL;
        if (t == type)
        {
            *alen = n;
            return m + p + 4;
        }
        p += 4 + n;
    }
    return NULL;
}

static void
attr_put(te_dbuf *b, uint16_t type, const void *val, size_t len)
{
    uint8_t h[4] = { (uint8_t)(type >> 8), (uint8_t)type,
                     (uint8_t)(len >> 8), (uint8_t)len };

    te_dbuf_append(b, h, sizeof(h));
    te_dbuf_append(b, val, len);
}

/* WSC 2.0.7, 7.3: the key derivation function on HMAC-SHA-256. */
static bool
wsc_kdf(const uint8_t kdk[32], uint8_t out[KDF_BYTES])
{
    static const char label[] = "Wi-Fi Easy and Secure Key Derivation";
    uint8_t           res[96];
    uint32_t          i;

    for (i = 1; (i - 1) * 32 < KDF_BYTES; i++)
    {
        uint8_t      msg[4 + sizeof(label) - 1 + 4];
        uint32_t     bits = KDF_BYTES * 8;
        unsigned int dlen = 32;

        msg[0] = (uint8_t)(i >> 24);
        msg[1] = (uint8_t)(i >> 16);
        msg[2] = (uint8_t)(i >> 8);
        msg[3] = (uint8_t)i;
        memcpy(msg + 4, label, sizeof(label) - 1);
        msg[4 + sizeof(label) - 1] = (uint8_t)(bits >> 24);
        msg[5 + sizeof(label) - 1] = (uint8_t)(bits >> 16);
        msg[6 + sizeof(label) - 1] = (uint8_t)(bits >> 8);
        msg[7 + sizeof(label) - 1] = (uint8_t)bits;
        if (HMAC(EVP_sha256(), kdk, 32, msg, sizeof(msg),
                 res + (i - 1) * 32, &dlen) == NULL)
            return false;
    }
    memcpy(out, res, KDF_BYTES);
    return true;
}

static bool
aes_cbc(const uint8_t key[16], const uint8_t iv[16], const uint8_t *in,
        size_t len, uint8_t *out)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int             n = 0;
    bool            ok;

    ok = c != NULL &&
         EVP_EncryptInit_ex(c, EVP_aes_128_cbc(), NULL, key, iv) == 1 &&
         EVP_CIPHER_CTX_set_padding(c, 0) == 1 &&
         EVP_EncryptUpdate(c, out, &n, in, (int)len) == 1 &&
         (size_t)n == len;
    EVP_CIPHER_CTX_free(c);
    return ok;
}

te_errno
mapa_ts_wsc_m2(const uint8_t *m1, size_t m1_len, uint8_t pad,
               unsigned int n_blocks, te_dbuf *m2)
{
    const uint8_t *n1;
    const uint8_t *emac;
    const uint8_t *pke;
    const uint8_t *bands;
    size_t         n1_len = 0;
    size_t         emac_len = 0;
    size_t         pke_len = 0;
    size_t         bands_len = 0;
    BIGNUM        *p = NULL;
    BIGNUM        *g = NULL;
    BIGNUM        *b = NULL;
    BIGNUM        *e = NULL;
    BIGNUM        *s = NULL;
    BIGNUM        *r = NULL;
    BN_CTX        *bn = NULL;
    uint8_t        shared[DH_LEN];
    uint8_t        pkr[DH_LEN];
    uint8_t        n2[NONCE_LEN];
    uint8_t        dhkey[SHA256_DIGEST_LENGTH];
    uint8_t        kdk[SHA256_DIGEST_LENGTH];
    uint8_t        keys[KDF_BYTES];
    uint8_t        kdk_in[NONCE_LEN + 6 + NONCE_LEN];
    uint8_t        enc[AES_BLOCK + 16 * AES_BLOCK];
    uint8_t        plain[16 * AES_BLOCK];
    uint8_t        mac[EVP_MAX_MD_SIZE];
    unsigned int   mac_len = 0;
    te_dbuf        both = TE_DBUF_INIT(0);
    static const uint8_t version = 0x10;
    static const uint8_t msg_type = WSC_MSG_M2;
    static const uint8_t band_5 = 0x02;
    te_errno       rc = TE_RC(TE_TAPI, TE_EFAIL);

    n1 = attr_get(m1, m1_len, ATTR_ENROLLEE_NONCE, &n1_len);
    emac = attr_get(m1, m1_len, ATTR_MAC_ADDR, &emac_len);
    pke = attr_get(m1, m1_len, ATTR_PUBLIC_KEY, &pke_len);
    bands = attr_get(m1, m1_len, ATTR_RF_BANDS, &bands_len);
    if (n1 == NULL || n1_len != NONCE_LEN || emac == NULL || emac_len != 6 ||
        pke == NULL || pke_len == 0 || pke_len > DH_LEN)
    {
        ERROR("the M1 has no valid Enrollee Nonce, MAC or Public Key");
        return TE_RC(TE_TAPI, TE_EPROTO);
    }
    if (n_blocks == 0 || n_blocks > 16)
        return TE_RC(TE_TAPI, TE_EINVAL);

    bn = BN_CTX_new();
    p = BN_new();
    g = BN_new();
    b = BN_new();
    s = BN_new();
    r = BN_new();
    e = BN_bin2bn(pke, (int)pke_len, NULL);
    if (bn == NULL || p == NULL || g == NULL || b == NULL || s == NULL ||
        r == NULL || e == NULL || BN_hex2bn(&p, dh5_p) == 0 ||
        BN_set_word(g, 2) != 1)
        goto out;

    /* a secret whose shared value has no leading zero byte: then the
     * agent gets the same 192 bytes whether its DH pads or not */
    do {
        if (BN_rand(b, 384, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY) != 1 ||
            BN_mod_exp(s, e, b, p, bn) != 1 ||
            BN_bn2binpad(s, shared, DH_LEN) != DH_LEN)
            goto out;
    } while (shared[0] == 0);
    if (BN_mod_exp(r, g, b, p, bn) != 1 ||
        BN_bn2binpad(r, pkr, DH_LEN) != DH_LEN ||
        RAND_bytes(n2, sizeof(n2)) != 1)
        goto out;

    SHA256(shared, sizeof(shared), dhkey);
    memcpy(kdk_in, n1, NONCE_LEN);
    memcpy(kdk_in + NONCE_LEN, emac, 6);
    memcpy(kdk_in + NONCE_LEN + 6, n2, NONCE_LEN);
    if (HMAC(EVP_sha256(), dhkey, sizeof(dhkey), kdk_in, sizeof(kdk_in),
             kdk, &mac_len) == NULL ||
        !wsc_kdf(kdk, keys))
        goto out;

    memset(plain, 0, sizeof(plain));
    plain[n_blocks * AES_BLOCK - 1] = pad;
    if (RAND_bytes(enc, AES_BLOCK) != 1 ||
        !aes_cbc(keys + 32, enc, plain, n_blocks * AES_BLOCK,
                 enc + AES_BLOCK))
        goto out;

    attr_put(m2, ATTR_VERSION, &version, 1);
    attr_put(m2, ATTR_MSG_TYPE, &msg_type, 1);
    attr_put(m2, ATTR_ENROLLEE_NONCE, n1, NONCE_LEN);
    attr_put(m2, ATTR_REGISTRAR_NONCE, n2, NONCE_LEN);
    attr_put(m2, ATTR_PUBLIC_KEY, pkr, DH_LEN);
    if (bands != NULL)
        attr_put(m2, ATTR_RF_BANDS, bands, bands_len);
    else
        attr_put(m2, ATTR_RF_BANDS, &band_5, 1);
    attr_put(m2, ATTR_ENCR_SETTINGS, enc, AES_BLOCK + n_blocks * AES_BLOCK);

    te_dbuf_append(&both, m1, m1_len);
    te_dbuf_append(&both, m2->ptr, m2->len);
    if (HMAC(EVP_sha256(), keys, 32, both.ptr, both.len, mac,
             &mac_len) == NULL)
        goto out;
    attr_put(m2, ATTR_AUTHENTICATOR, mac, AUTH_LEN);
    rc = 0;

out:
    if (rc != 0)
        ERROR("OpenSSL failed to build the M2");
    te_dbuf_free(&both);
    BN_free(p);
    BN_free(g);
    BN_clear_free(b);
    BN_free(e);
    BN_clear_free(s);
    BN_free(r);
    BN_CTX_free(bn);
    return rc;
}
