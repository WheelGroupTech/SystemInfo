/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Compares the portable providers with the operating system's, over valid
 * signatures and many altered ones. Windows only so far. */
#include "wgt_test.h"

#include "wgt/wgt_platform.h"

#if defined(WGT_OS_WINDOWS)
#include <stdlib.h>
#include <string.h>

#include "data/fixtures.h"
#include "wgt/wgt_compare.h"
#include "wgt/wgt_os_crypto.h"
#include "wgt/wgt_selftest.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

static unsigned g_results[4];
static const char *g_what;

static void observe(void *ctx, const wgt_cmp_event *e)
{
    WGT_UNUSED(ctx);
    g_results[e->result]++;
    if (e->result == WGT_CMP_CONFLICT || e->result == WGT_CMP_ERROR) {
        fprintf(stderr, "os_crypto: %s of %s: %s (soft %s, OS %s)\n", wgt_cmp_op_name(e->op),
                g_what, wgt_cmp_result_name(e->result), wgt_status_name(e->primary),
                wgt_status_name(e->secondary));
        wgt_test_failures++;
    }
}

static void try_sig(const wgt_compare *c, const wgt_pubkey *key, wgt_sig_scheme scheme,
                    wgt_hash_alg hash, uint32_t salt, const uint8_t *digest, const uint8_t *sig,
                    size_t len, const char *what)
{
    wgt_sig_alg alg;

    alg.scheme = scheme;
    alg.hash = alg.mgf_hash = hash;
    alg.salt_len = salt;
    g_what = what;
    (void)wgt_pubkey_verify(&c->pubkey, &wgt_test_heap, key, &alg, digest, wgt_hash_size(hash),
                            wgt_span_make(sig, len));
}

/* A signature as it is, then altered in the ways a forger might try. */
static void sweep(const wgt_compare *c, const wgt_pubkey *key, wgt_sig_scheme scheme,
                  wgt_hash_alg hash, const uint8_t *sig, size_t len, const char *what)
{
    static uint8_t buf[2048];
    uint8_t d[WGT_HASH_MAX_SIZE];
    uint32_t salt = (uint32_t)wgt_hash_size(hash);
    size_t i;

    WGT_CHECK(len + 1 <= sizeof buf);
    WGT_CHECK(wgt_hash_span(wgt_soft_hash_provider(), &wgt_test_heap, hash,
                            wgt_span_make("abc", 3), d, sizeof d) == WGT_OK);
    try_sig(c, key, scheme, hash, salt, d, sig, len, what);
    memcpy(buf, sig, len);
    for (i = 0; i < len; i += len > 128 ? 37 : 1) {
        buf[i] ^= (uint8_t)(1u << (i % 8u));
        try_sig(c, key, scheme, hash, salt, d, buf, len, what);
        buf[i] = sig[i];
    }
    try_sig(c, key, scheme, hash, salt, d, sig, 0, "an empty signature");
    try_sig(c, key, scheme, hash, salt, d, sig, len - 1, "a short signature");
    buf[len] = 0;
    try_sig(c, key, scheme, hash, salt, d, buf, len + 1, "a long signature");
    memset(buf, 0, len);
    try_sig(c, key, scheme, hash, salt, d, buf, len, "a zero signature");
    memset(buf, 0xFF, len);
    try_sig(c, key, scheme, hash, salt, d, buf, len, "a signature of ones");
    if (scheme == WGT_SIG_RSA_PSS) {
        try_sig(c, key, scheme, hash, 0, d, sig, len, "PSS with no salt");
        try_sig(c, key, scheme, hash, salt - 1, d, sig, len, "PSS with a shorter salt");
        try_sig(c, key, scheme, hash, 100000, d, sig, len, "PSS with a huge salt");
    }
    d[0] ^= 0x80u;
    try_sig(c, key, scheme, hash, salt, d, sig, len, "another digest");
}

static void rsa_sweeps(const wgt_compare *c)
{
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k_rsa_vectors); i++) {
        const fx_rsa *v = &k_rsa_vectors[i];
        wgt_pubkey key;
        uint8_t d[WGT_HASH_MAX_SIZE];

        memset(&key, 0, sizeof key);
        key.type = WGT_KEY_RSA;
        key.n = wgt_span_make(v->n, v->n_len);
        key.e = wgt_span_make(v->e, v->e_len);
        key.bits = v->bits;
        sweep(c, &key, WGT_SIG_RSA_PKCS1, v->hash, v->sig, v->sig_len, "RSA PKCS#1");
        sweep(c, &key, WGT_SIG_RSA_PSS, v->hash, v->pss, v->pss_len, "RSA PSS");
        sweep(c, &key, WGT_SIG_RSA_PKCS1_BARE, v->hash, v->sig, v->sig_len,
              "RSA PKCS#1 checked as bare");
        if (v->bits == 2048)
            sweep(c, &key, WGT_SIG_RSA_PKCS1_BARE, WGT_HASH_SHA1, k_rsa2048_bare_sha1_sig,
                  sizeof k_rsa2048_bare_sha1_sig, "RSA bare digest");
        /* Exactly the modulus: out of range. */
        memset(d, 0x5A, sizeof d);
        try_sig(c, &key, WGT_SIG_RSA_PKCS1, v->hash, 0, d, v->n, v->n_len, "s = n");
    }
}

/* SEQUENCE { INTEGER, INTEGER } from two values of up to 120 octets in all. */
static size_t der_sig(uint8_t *o, const uint8_t *r, size_t rn, const uint8_t *s, size_t sn)
{
    size_t n = 0;

    o[n++] = 0x30;
    o[n++] = (uint8_t)(4 + rn + sn);
    o[n++] = 0x02;
    o[n++] = (uint8_t)rn;
    memcpy(o + n, r, rn);
    n += rn;
    o[n++] = 0x02;
    o[n++] = (uint8_t)sn;
    memcpy(o + n, s, sn);
    return n + sn;
}

static void ec_sweeps(const wgt_compare *c)
{
    static const uint8_t zero[1] = { 0 }, one[1] = { 1 }, neg[1] = { 0x80 };
    /* The order of P-256, with the leading zero octet DER needs. */
    static const uint8_t n256[33] = {
        0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC,
        0x63, 0x25, 0x51,
    };
    uint8_t d[WGT_HASH_MAX_SIZE], sig[128], pt[133];
    size_t i, n;

    memset(d, 0x5A, sizeof d);
    for (i = 0; i < WGT_ARRAY_COUNT(k_ec_vectors); i++) {
        const fx_ec *v = &k_ec_vectors[i];
        wgt_pubkey key;

        WGT_CHECK(wgt_pubkey_parse(wgt_span_make(v->spki, v->spki_len), &key) == WGT_OK);
        sweep(c, &key, WGT_SIG_ECDSA, v->hash, v->sig, v->sig_len, wgt_curve_name(key.curve));
        n = der_sig(sig, zero, 1, one, 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "r = 0");
        n = der_sig(sig, one, 1, zero, 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "s = 0");
        n = der_sig(sig, zero, 1, zero, 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "r = s = 0");
        n = der_sig(sig, one, 1, one, 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "r = s = 1");
        n = der_sig(sig, one, 1, neg, 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "s < 0");
        if (key.curve == WGT_CURVE_P256) {
            n = der_sig(sig, n256, sizeof n256, one, 1);
            try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "r = n");
            n = der_sig(sig, one, 1, n256, sizeof n256);
            try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, sig, n, "s = n");
        }
        /* A digest of zeros, so e = 0. */
        memset(d, 0, sizeof d);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, v->sig, v->sig_len, "a zero digest");
        memset(d, 0x5A, sizeof d);

        /* Public points that are not on the curve. */
        WGT_CHECK(key.point.len <= sizeof pt);
        memcpy(pt, key.point.p, key.point.len);
        pt[key.point.len - 1] ^= 1u;
        key.point.p = pt;
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, v->sig, v->sig_len, "a point off the curve");
        memset(pt + 1, 0, key.point.len - 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, v->sig, v->sig_len, "the point (0, 0)");
        memset(pt + 1, 0xFF, key.point.len - 1);
        try_sig(c, &key, WGT_SIG_ECDSA, v->hash, 0, d, v->sig, v->sig_len, "coordinates above p");
    }
}

/* Every length around the block sizes, in one piece and in two. */
static void hash_sweeps(const wgt_compare *c)
{
    static const wgt_hash_alg k_algs[] = {
        WGT_HASH_MD5, WGT_HASH_SHA1, WGT_HASH_SHA256, WGT_HASH_SHA384, WGT_HASH_SHA512,
    };
    static uint8_t data[300];
    uint8_t d[WGT_HASH_MAX_SIZE];
    size_t i, n;
    void *state = malloc(c->hash.state_size);

    WGT_CHECK(state != NULL);
    if (state == NULL)
        return;
    for (i = 0; i < sizeof data; i++)
        data[i] = (uint8_t)(i * 167u + 13u);
    for (i = 0; i < WGT_ARRAY_COUNT(k_algs); i++) {
        g_what = wgt_hash_name(k_algs[i]);
        for (n = 0; n <= sizeof data; n++) {
            WGT_CHECK(c->hash.init_fn(c->hash.ctx, state, k_algs[i]) == WGT_OK);
            WGT_CHECK(c->hash.update_fn(c->hash.ctx, state, data, n / 3) == WGT_OK);
            WGT_CHECK(c->hash.update_fn(c->hash.ctx, state, data + n / 3, n - n / 3) == WGT_OK);
            WGT_CHECK(c->hash.final_fn(c->hash.ctx, state, d, sizeof d) == WGT_OK);
        }
    }
    free(state);
}

void test_os_crypto(void)
{
    wgt_os_crypto os;
    wgt_selftest_result r;
    wgt_compare c;

    WGT_CHECK(wgt_os_crypto_open(NULL) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_os_crypto_open(&os) == WGT_OK);
    if (os.hash == NULL)
        return;
    WGT_CHECK(wgt_selftest(os.hash, os.pubkey, &wgt_test_heap, &r) == WGT_OK);
    if (r.failed != 0)
        fprintf(stderr, "os_crypto: self-test %s: %s\n", r.first_failed,
                wgt_status_name(r.first_status));
    WGT_CHECK_EQ(r.unsupported, 0);
    WGT_CHECK(wgt_compare_init(&c, wgt_soft_hash_provider(), wgt_soft_pubkey_provider(), os.hash,
                               os.pubkey, observe, NULL) == WGT_OK);
    hash_sweeps(&c);
    rsa_sweeps(&c);
    ec_sweeps(&c);
    WGT_CHECK_EQ(g_results[WGT_CMP_NOT_COMPARED], 0);
    WGT_CHECK(g_results[WGT_CMP_AGREE] > 1500);
}
#else
void test_os_crypto(void)
{
}
#endif
