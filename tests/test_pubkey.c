/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for SubjectPublicKeyInfo parsing and the portable RSA and ECDSA
 * verifiers, against signatures made by .NET (CNG) in
 * tests/data/make-fixtures.ps1.
 */
#include <stdio.h>
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_der.h"
#include "wgt/wgt_pubkey.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

typedef struct dbuf {
    uint8_t b[1200];
    size_t n;
} dbuf;

static void put(dbuf *o, const void *p, size_t n)
{
    WGT_CHECK(o->n + n <= sizeof o->b);
    if (o->n + n > sizeof o->b)
        return;
    if (n != 0)
        memcpy(o->b + o->n, p, n);
    o->n += n;
}

static void tlv_raw(dbuf *o, uint8_t tag, const void *p, size_t n)
{
    uint8_t h[4];
    size_t k = 0;

    h[k++] = tag;
    if (n < 0x80) {
        h[k++] = (uint8_t)n;
    } else if (n < 0x100) {
        h[k++] = 0x81;
        h[k++] = (uint8_t)n;
    } else {
        h[k++] = 0x82;
        h[k++] = (uint8_t)(n >> 8);
        h[k++] = (uint8_t)n;
    }
    put(o, h, k);
    put(o, p, n);
}

static void tlv(dbuf *o, uint8_t tag, const dbuf *v)
{
    tlv_raw(o, tag, v->b, v->n);
}

static const uint8_t oid_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const uint8_t oid_ec[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const uint8_t oid_p256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const uint8_t oid_dsa[] = { 0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01 };

/*
 * SubjectPublicKeyInfo for RSA. n and e are INTEGER contents octets as
 * given; with_null adds NULL parameters; unused is the BIT STRING's
 * unused-bits octet.
 */
static void rsa_spki(dbuf *o, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                     bool with_null, uint8_t unused)
{
    static dbuf key, bits, alg, body;

    key.n = bits.n = alg.n = body.n = 0;
    {
        dbuf ints;
        ints.n = 0;
        tlv_raw(&ints, 0x02, n, nlen);
        tlv_raw(&ints, 0x02, e, elen);
        tlv(&key, 0x30, &ints);
    }
    put(&bits, &unused, 1);
    put(&bits, key.b, key.n);
    tlv_raw(&alg, 0x06, oid_rsa, sizeof oid_rsa);
    if (with_null)
        tlv_raw(&alg, 0x05, NULL, 0);
    tlv(&body, 0x30, &alg);
    tlv(&body, 0x03, &bits);
    o->n = 0;
    tlv(o, 0x30, &body);
}

static void ec_spki(dbuf *o, const uint8_t *alg_oid, size_t alg_len, const uint8_t *curve,
                    size_t curve_len)
{
    dbuf alg, bits, body;
    uint8_t point[66];

    memset(point, 0x11, sizeof point);
    point[0] = 0x00; /* unused bits */
    point[1] = 0x04; /* uncompressed */
    alg.n = bits.n = body.n = 0;
    tlv_raw(&alg, 0x06, alg_oid, alg_len);
    if (curve != NULL)
        tlv_raw(&alg, 0x06, curve, curve_len);
    put(&bits, point, sizeof point);
    tlv(&body, 0x30, &alg);
    tlv(&body, 0x03, &bits);
    o->n = 0;
    tlv(o, 0x30, &body);
}

static wgt_status verify_pss(const wgt_pubkey *key, wgt_hash_alg alg, wgt_hash_alg mgf,
                             uint32_t salt, const uint8_t *digest, wgt_span sig)
{
    wgt_sig_alg a;

    a.scheme = WGT_SIG_RSA_PSS;
    a.hash = alg;
    a.mgf_hash = mgf;
    a.salt_len = salt;
    return wgt_pubkey_verify(wgt_soft_pubkey_provider(), &wgt_test_heap, key, &a, digest,
                             wgt_hash_size(alg), sig);
}

/* PSS uses the message hash for MGF1 and a salt of its length, as CNG signs. */
static wgt_status verify(const wgt_pubkey *key, wgt_sig_scheme scheme, wgt_hash_alg alg,
                         const uint8_t *digest, wgt_span sig)
{
    wgt_sig_alg a;

    a.scheme = scheme;
    a.hash = a.mgf_hash = alg;
    a.salt_len = (uint32_t)wgt_hash_size(alg);
    return wgt_pubkey_verify(wgt_soft_pubkey_provider(), &wgt_test_heap, key, &a, digest,
                             wgt_hash_size(alg), sig);
}

static void digest_abc(wgt_hash_alg alg, uint8_t *d)
{
    WGT_CHECK(wgt_hash_span(wgt_soft_hash_provider(), &wgt_test_heap, alg,
                            wgt_span_make("abc", 3), d, WGT_HASH_MAX_SIZE) == WGT_OK);
}

static void test_rsa_vectors(void)
{
    static uint8_t sig[1100];
    uint8_t d[WGT_HASH_MAX_SIZE];
    wgt_pubkey key;
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k_rsa_vectors); i++) {
        const fx_rsa *v = &k_rsa_vectors[i];
        wgt_span s = wgt_span_make(v->sig, v->sig_len);

        memset(&key, 0, sizeof key);
        key.type = WGT_KEY_RSA;
        key.n = wgt_span_make(v->n, v->n_len);
        key.e = wgt_span_make(v->e, v->e_len);
        key.bits = v->bits;
        digest_abc(v->hash, d);

        {
            wgt_status st = verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s);
            WGT_CHECK(st == WGT_OK);
            if (st != WGT_OK)
                fprintf(stderr, "  rsa%u: %s\n", v->bits, wgt_status_name(st));
        }

        /* A changed digest, signature, or hash algorithm fails. */
        d[0] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_BAD_SIGNATURE);
        d[0] ^= 1;
        memcpy(sig, v->sig, v->sig_len);
        sig[v->sig_len - 1] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d,
                         wgt_span_make(sig, v->sig_len)) == WGT_E_BAD_SIGNATURE);
        {
            wgt_hash_alg other = v->hash == WGT_HASH_SHA256 ? WGT_HASH_SHA384 : WGT_HASH_SHA256;
            uint8_t d2[WGT_HASH_MAX_SIZE];
            digest_abc(other, d2);
            WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, other, d2, s) == WGT_E_BAD_SIGNATURE);
        }

        /* Representatives at or above n, and over-long signatures. */
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, key.n) == WGT_E_BAD_SIGNATURE);
        sig[0] = 0;
        memcpy(sig + 1, v->sig, v->sig_len);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d,
                         wgt_span_make(sig, v->sig_len + 1)) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, wgt_span_make(sig, 0)) ==
                  WGT_E_BAD_SIGNATURE);

        /* A shorter signature is the same integer when its first octet is zero. */
        if (v->sig[0] == 0)
            WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d,
                             wgt_span_make(v->sig + 1, v->sig_len - 1)) == WGT_OK);
    }
}

/*
 * An OpenSSL RSASSA-PSS signature over "abc" with a 1025-bit modulus, whose
 * encoded message is a byte shorter than the modulus: SHA-256, MGF1 with
 * SHA-1, and no salt. e = 65537.
 */
static const uint8_t k_pss1025_n[129] = {
    0x01, 0xa9, 0x2a, 0x19, 0x78, 0xfc, 0xaa, 0xdf, 0xd4, 0x98, 0xde, 0x92,
    0xf5, 0x03, 0x51, 0xb1, 0x46, 0xb2, 0x68, 0xe2, 0x35, 0x19, 0x52, 0xa4,
    0xb6, 0x2d, 0x96, 0x58, 0x8f, 0x5a, 0xcb, 0xe6, 0x08, 0xa7, 0x49, 0x51,
    0x87, 0x50, 0x31, 0x84, 0xff, 0x8b, 0xe9, 0x1b, 0xcd, 0x21, 0xc1, 0x22,
    0x11, 0xe7, 0x97, 0x14, 0x26, 0x70, 0x5a, 0xbb, 0xba, 0xf3, 0x89, 0x60,
    0x17, 0xc0, 0x14, 0x30, 0x96, 0x43, 0x61, 0x9a, 0xaf, 0x66, 0xff, 0x98,
    0x18, 0xf9, 0x07, 0xbe, 0x9d, 0x4f, 0xf0, 0x94, 0xe8, 0x30, 0x24, 0x4e,
    0x69, 0x5b, 0x2c, 0xe0, 0x65, 0xee, 0x40, 0x26, 0x8b, 0x7a, 0xad, 0x54,
    0xe5, 0xfd, 0xda, 0x85, 0xcd, 0xa1, 0x6d, 0xc5, 0x4e, 0xa1, 0xfc, 0x2a,
    0xce, 0xaf, 0xd8, 0x9e, 0x05, 0x1f, 0x11, 0xee, 0x2f, 0xf3, 0x79, 0x0f,
    0x93, 0x3c, 0x08, 0x9d, 0x75, 0x72, 0x4c, 0x34, 0x55,
};
static const uint8_t k_pss1025_sig[129] = {
    0x00, 0xcf, 0xd1, 0xac, 0x9f, 0xf4, 0xe1, 0xe9, 0x5e, 0xca, 0xf1, 0x63,
    0x6d, 0x2d, 0x2a, 0xb6, 0x80, 0xeb, 0x0f, 0x6d, 0xa3, 0x65, 0xd4, 0xf7,
    0xd0, 0x25, 0x7c, 0x5e, 0x37, 0xff, 0xce, 0xa4, 0xa9, 0x8a, 0xfb, 0x73,
    0x3c, 0x8f, 0x55, 0x46, 0xf9, 0xaf, 0x04, 0x3c, 0xef, 0x6a, 0x70, 0xfb,
    0xef, 0x11, 0x1f, 0x2f, 0xe8, 0x0d, 0x8a, 0x9b, 0x0b, 0xca, 0x50, 0x57,
    0xb6, 0x63, 0x65, 0x02, 0xca, 0x49, 0x77, 0xfe, 0x75, 0x3a, 0x76, 0x54,
    0x49, 0xda, 0x08, 0x6c, 0x51, 0xd7, 0x94, 0x45, 0xf5, 0x54, 0x53, 0x1e,
    0xff, 0x50, 0x2e, 0x94, 0x39, 0x38, 0xa5, 0xde, 0xdd, 0x98, 0x78, 0x67,
    0x12, 0x62, 0x94, 0x08, 0xb4, 0x6b, 0x08, 0x8b, 0x72, 0x95, 0x89, 0xb2,
    0x8d, 0x82, 0x86, 0x5b, 0xc7, 0x2b, 0x52, 0x4f, 0x17, 0x4b, 0xbb, 0xa5,
    0x78, 0x5f, 0xcc, 0xa4, 0xa4, 0x6e, 0x90, 0xa0, 0x12,
};

static void test_rsa_pss(void)
{
    static uint8_t sig[1100];
    uint8_t d[WGT_HASH_MAX_SIZE];
    wgt_pubkey key;
    wgt_span s;
    size_t i;
    uint32_t hl;

    for (i = 0; i < WGT_ARRAY_COUNT(k_rsa_vectors); i++) {
        const fx_rsa *v = &k_rsa_vectors[i];

        s = wgt_span_make(v->pss, v->pss_len);
        hl = (uint32_t)wgt_hash_size(v->hash);
        memset(&key, 0, sizeof key);
        key.type = WGT_KEY_RSA;
        key.n = wgt_span_make(v->n, v->n_len);
        key.e = wgt_span_make(v->e, v->e_len);
        key.bits = v->bits;
        digest_abc(v->hash, d);
        {
            wgt_status st = verify(&key, WGT_SIG_RSA_PSS, v->hash, d, s);
            WGT_CHECK(st == WGT_OK);
            if (st != WGT_OK)
                fprintf(stderr, "  rsa%u pss: %s\n", v->bits, wgt_status_name(st));
        }

        /* Each part counts: digest, signature, salt length, MGF1 hash, scheme. */
        d[0] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PSS, v->hash, d, s) == WGT_E_BAD_SIGNATURE);
        d[0] ^= 1;
        memcpy(sig, v->pss, v->pss_len);
        sig[v->pss_len / 2] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PSS, v->hash, d, wgt_span_make(sig, v->pss_len)) ==
                  WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify_pss(&key, v->hash, v->hash, hl - 1, d, s) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify_pss(&key, v->hash, v->hash, hl + 1, d, s) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify_pss(&key, v->hash, v->hash, 0, d, s) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify_pss(&key, v->hash, v->hash, 100000, d, s) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify_pss(&key, v->hash,
                             v->hash == WGT_HASH_SHA1 ? WGT_HASH_SHA256 : WGT_HASH_SHA1, hl, d,
                             s) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PSS, v->hash, d, wgt_span_make(v->sig, v->sig_len)) ==
                  WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PSS, v->hash, d, key.n) == WGT_E_BAD_SIGNATURE);

        /* A key for PSS only takes no PKCS#1 v1.5 signature. */
        key.pss_only = true;
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PSS, v->hash, d, s) == WGT_OK);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, wgt_span_make(v->sig, v->sig_len)) ==
                  WGT_E_BAD_SIGNATURE);
    }

    memset(&key, 0, sizeof key);
    key.type = WGT_KEY_RSA;
    key.n = wgt_span_make(k_pss1025_n, sizeof k_pss1025_n);
    key.e = wgt_span_make("\x01\x00\x01", 3);
    key.bits = 1025;
    s = wgt_span_make(k_pss1025_sig, sizeof k_pss1025_sig);
    digest_abc(WGT_HASH_SHA256, d);
    WGT_CHECK(verify_pss(&key, WGT_HASH_SHA256, WGT_HASH_SHA1, 0, d, s) == WGT_OK);
    WGT_CHECK(verify_pss(&key, WGT_HASH_SHA256, WGT_HASH_SHA256, 0, d, s) == WGT_E_BAD_SIGNATURE);
    WGT_CHECK(verify_pss(&key, WGT_HASH_SHA256, WGT_HASH_SHA1, 1, d, s) == WGT_E_BAD_SIGNATURE);
    d[31] ^= 1;
    WGT_CHECK(verify_pss(&key, WGT_HASH_SHA256, WGT_HASH_SHA1, 0, d, s) == WGT_E_BAD_SIGNATURE);

    /* The helper wants an MGF1 hash. */
    digest_abc(WGT_HASH_SHA256, d);
    WGT_CHECK(verify_pss(&key, WGT_HASH_SHA256, WGT_HASH_NONE, 0, d, s) == WGT_E_INVALID_ARG);
}

/* The bare-digest form, with no DigestInfo, verifies only as that scheme. */
static void test_rsa_bare(void)
{
    static uint8_t sig[sizeof k_rsa2048_bare_sha1_sig];
    wgt_span s = wgt_span_make(k_rsa2048_bare_sha1_sig, sizeof k_rsa2048_bare_sha1_sig);
    uint8_t d[WGT_HASH_MAX_SIZE];
    const fx_rsa *v = NULL;
    wgt_pubkey key;
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k_rsa_vectors); i++)
        if (k_rsa_vectors[i].bits == 2048)
            v = &k_rsa_vectors[i];
    WGT_CHECK(v != NULL);
    if (v == NULL)
        return;
    memset(&key, 0, sizeof key);
    key.type = WGT_KEY_RSA;
    key.n = wgt_span_make(v->n, v->n_len);
    key.e = wgt_span_make(v->e, v->e_len);
    key.bits = v->bits;

    digest_abc(WGT_HASH_SHA1, d);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1_BARE, WGT_HASH_SHA1, d, s) == WGT_OK);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, WGT_HASH_SHA1, d, s) == WGT_E_BAD_SIGNATURE);
    d[19] ^= 1;
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1_BARE, WGT_HASH_SHA1, d, s) == WGT_E_BAD_SIGNATURE);
    d[19] ^= 1;
    memcpy(sig, k_rsa2048_bare_sha1_sig, sizeof sig);
    sig[sizeof sig - 1] ^= 1;
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1_BARE, WGT_HASH_SHA1, d,
                     wgt_span_make(sig, sizeof sig)) == WGT_E_BAD_SIGNATURE);

    /* An ordinary signature, with its DigestInfo, is not in the bare form. */
    digest_abc(v->hash, d);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1_BARE, v->hash, d,
                     wgt_span_make(v->sig, v->sig_len)) == WGT_E_BAD_SIGNATURE);
}

static void test_rsa_limits(void)
{
    static uint8_t big[1100];
    const fx_rsa *v = &k_rsa_vectors[2];
    uint8_t d[WGT_HASH_MAX_SIZE], e[9];
    wgt_span s = wgt_span_make(v->sig, v->sig_len);
    wgt_pubkey key;

    digest_abc(v->hash, d);
    memset(&key, 0, sizeof key);
    key.type = WGT_KEY_RSA;
    key.n = wgt_span_make(v->n, v->n_len);
    key.e = wgt_span_make(v->e, v->e_len);

    /* Sizes and exponents outside what the soft provider takes. */
    memset(big, 0xFF, sizeof big);
    key.n = wgt_span_make(big, 1025);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_UNSUPPORTED);
    key.n = wgt_span_make(big, 63);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_UNSUPPORTED);
    key.n = wgt_span_make(v->n, v->n_len);
    memset(e, 0x01, sizeof e);
    key.e = wgt_span_make(e, sizeof e);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_UNSUPPORTED);
    key.e = wgt_span_make("\x01", 1);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_MALFORMED);
    key.e = wgt_span_make("\x01\x00\x00", 3);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_MALFORMED);
    key.e = wgt_span_make(v->e, v->e_len);

    /* An even modulus is not RSA. */
    memcpy(big, v->n, v->n_len);
    big[v->n_len - 1] &= 0xFE;
    key.n = wgt_span_make(big, v->n_len);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, s) == WGT_E_MALFORMED);
    key.n = wgt_span_make(v->n, v->n_len);

    /* Schemes the provider does not offer, or that do not fit the key. */
    WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, s) == WGT_E_INVALID_ARG);
    key.type = WGT_KEY_EC;
    WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, s) == WGT_E_UNSUPPORTED);
    key.type = WGT_KEY_RSA;

    /* The helper checks the digest length against the hash. */
    {
        wgt_sig_alg a;

        memset(&a, 0, sizeof a);
        a.scheme = WGT_SIG_RSA_PKCS1;
        a.hash = v->hash;
        WGT_CHECK(wgt_pubkey_verify(wgt_soft_pubkey_provider(), &wgt_test_heap, &key, &a, d,
                                    20, s) == WGT_E_INVALID_ARG);
        WGT_CHECK(wgt_pubkey_verify(NULL, &wgt_test_heap, &key, &a, d, wgt_hash_size(v->hash),
                                    s) == WGT_E_INVALID_ARG);
        WGT_CHECK(wgt_pubkey_verify(wgt_soft_pubkey_provider(), &wgt_test_heap, &key, NULL, d,
                                    wgt_hash_size(v->hash), s) == WGT_E_INVALID_ARG);
    }
}

/* Builds SEQUENCE { INTEGER r, INTEGER s } from raw big-endian values. */
static void ecdsa_sig(dbuf *o, const uint8_t *r, size_t rn, const uint8_t *s, size_t sn)
{
    static dbuf body;

    body.n = 0;
    tlv_raw(&body, 0x02, r, rn);
    tlv_raw(&body, 0x02, s, sn);
    o->n = 0;
    tlv(o, 0x30, &body);
}

static void test_ec_vectors(void)
{
    static dbuf o;
    static uint8_t pt[200];
    uint8_t d[WGT_HASH_MAX_SIZE];
    const uint8_t one = 1, zero = 0;
    wgt_pubkey key;
    wgt_der_elem seq, r, s;
    wgt_span body;
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k_ec_vectors); i++) {
        const fx_ec *v = &k_ec_vectors[i];
        wgt_span sig = wgt_span_make(v->sig, v->sig_len);

        WGT_CHECK(wgt_pubkey_parse(wgt_span_make(v->spki, v->spki_len), &key) == WGT_OK);
        WGT_CHECK_EQ(key.type, WGT_KEY_EC);
        digest_abc(v->hash, d);
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_OK);

        /* Another digest, or another hash of the same length, fails. */
        d[0] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_E_BAD_SIGNATURE);
        d[0] ^= 1;
        d[wgt_hash_size(v->hash) - 1] ^= 0x80;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) ==
                  (key.curve == WGT_CURVE_P256 && v->hash == WGT_HASH_SHA512
                       ? WGT_OK /* past the 256 bits that are used */
                       : WGT_E_BAD_SIGNATURE));
        d[wgt_hash_size(v->hash) - 1] ^= 0x80;

        /* r and s swapped, or s replaced by 1; r or s zero, or as large as n. */
        body = sig;
        WGT_CHECK(wgt_der_expect(&body, 0x30, &seq) == WGT_OK);
        body = seq.value;
        WGT_CHECK(wgt_der_expect(&body, 0x02, &r) == WGT_OK);
        WGT_CHECK(wgt_der_expect(&body, 0x02, &s) == WGT_OK);
        ecdsa_sig(&o, s.value.p, s.value.len, r.value.p, r.value.len);
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, o.n)) ==
                  WGT_E_BAD_SIGNATURE);
        ecdsa_sig(&o, r.value.p, r.value.len, &one, 1);
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, o.n)) ==
                  WGT_E_BAD_SIGNATURE);
        ecdsa_sig(&o, &zero, 1, s.value.p, s.value.len);
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, o.n)) ==
                  WGT_E_BAD_SIGNATURE);
        memset(pt, 0xFF, 67);
        pt[0] = 0;
        ecdsa_sig(&o, r.value.p, r.value.len, pt, 67); /* above n on every curve */
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, o.n)) ==
                  WGT_E_BAD_SIGNATURE);
        pt[0] = 0xFF;
        ecdsa_sig(&o, r.value.p, r.value.len, pt, 1); /* negative */
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, o.n)) ==
                  WGT_E_BAD_SIGNATURE);
        /* Leading zero octets are tolerated. */
        pt[0] = 0;
        memcpy(pt + 1, s.value.p, s.value.len);
        ecdsa_sig(&o, r.value.p, r.value.len, pt, s.value.len + 1);
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, o.n)) == WGT_OK);

        /* Encodings that are not one Ecdsa-Sig-Value. */
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(v->sig, v->sig_len - 1)) ==
                  WGT_E_BAD_SIGNATURE);
        memcpy(o.b, v->sig, v->sig_len);
        o.b[v->sig_len] = 0;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, v->sig_len + 1)) ==
                  WGT_E_BAD_SIGNATURE);
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, wgt_span_make(o.b, 0)) ==
                  WGT_E_BAD_SIGNATURE);

        /* Public points off the curve, compressed, or of the wrong size. */
        WGT_CHECK(key.point.len <= sizeof pt);
        memcpy(pt, key.point.p, key.point.len);
        key.point = wgt_span_make(pt, key.point.len);
        pt[key.point.len - 1] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_E_MALFORMED);
        pt[key.point.len - 1] ^= 1;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_OK);
        memset(pt + 1, 0xFF, (key.point.len - 1) / 2); /* x above p */
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_E_MALFORMED);
        pt[0] = 0x02;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_E_UNSUPPORTED);
        pt[0] = 0x04;
        key.point.len--;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_E_MALFORMED);
        key.point.len = 0;
        WGT_CHECK(verify(&key, WGT_SIG_ECDSA, v->hash, d, sig) == WGT_E_MALFORMED);
        WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, sig) == WGT_E_INVALID_ARG);
    }

    /* The same key under another curve has the wrong point size. */
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(k_ec_vectors[0].spki, k_ec_vectors[0].spki_len),
                               &key) == WGT_OK);
    digest_abc(k_ec_vectors[0].hash, d);
    key.curve = WGT_CURVE_P384;
    WGT_CHECK(verify(&key, WGT_SIG_ECDSA, k_ec_vectors[0].hash, d,
                     wgt_span_make(k_ec_vectors[0].sig, k_ec_vectors[0].sig_len)) ==
              WGT_E_MALFORMED);
    key.curve = WGT_CURVE_NONE;
    WGT_CHECK(verify(&key, WGT_SIG_ECDSA, k_ec_vectors[0].hash, d,
                     wgt_span_make(k_ec_vectors[0].sig, k_ec_vectors[0].sig_len)) ==
              WGT_E_UNSUPPORTED);
}

static void test_spki(void)
{
    static dbuf o;
    const fx_rsa *v = &k_rsa_vectors[2];
    uint8_t n[600], d[WGT_HASH_MAX_SIZE];
    wgt_pubkey key;

    /* The modulus gets the leading zero octet DER needs for a positive value. */
    n[0] = 0;
    memcpy(n + 1, v->n, v->n_len);
    rsa_spki(&o, n, v->n_len + 1, v->e, v->e_len, true, 0);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_OK);
    WGT_CHECK_EQ(key.type, WGT_KEY_RSA);
    WGT_CHECK_EQ(key.bits, 2048);
    WGT_CHECK_EQ(key.n.len, v->n_len);
    WGT_CHECK(memcmp(key.n.p, v->n, v->n_len) == 0);
    WGT_CHECK_EQ(key.e.len, 3);
    WGT_CHECK_EQ(key.spki.len, o.n);
    digest_abc(v->hash, d);
    WGT_CHECK(verify(&key, WGT_SIG_RSA_PKCS1, v->hash, d, wgt_span_make(v->sig, v->sig_len)) ==
              WGT_OK);

    /* Parameters left out are accepted. */
    rsa_spki(&o, n, v->n_len + 1, v->e, v->e_len, false, 0);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_OK);

    /* Negative or zero integers, unused bits, and trailing bytes. */
    rsa_spki(&o, v->n, v->n_len, v->e, v->e_len, true, 0); /* top bit set: negative */
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_E_MALFORMED);
    rsa_spki(&o, n, v->n_len + 1, (const uint8_t *)"\x00", 1, true, 0);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_E_MALFORMED);
    rsa_spki(&o, n, v->n_len + 1, v->e, v->e_len, true, 1);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_E_MALFORMED);
    rsa_spki(&o, n, v->n_len + 1, v->e, v->e_len, true, 0);
    o.b[o.n++] = 0;
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_E_MALFORMED);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n - 10), &key) == WGT_E_TRUNCATED);

    /* EC keys with a named curve; other algorithms and curves are unsupported. */
    ec_spki(&o, oid_ec, sizeof oid_ec, oid_p256, sizeof oid_p256);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_OK);
    WGT_CHECK_EQ(key.type, WGT_KEY_EC);
    WGT_CHECK_EQ(key.curve, WGT_CURVE_P256);
    WGT_CHECK_EQ(key.bits, 256);
    WGT_CHECK_EQ(key.point.len, 65);
    WGT_CHECK_EQ(key.point.p[0], 0x04);
    ec_spki(&o, oid_ec, sizeof oid_ec, oid_dsa, sizeof oid_dsa);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_E_UNSUPPORTED);
    ec_spki(&o, oid_dsa, sizeof oid_dsa, NULL, 0);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), &key) == WGT_E_UNSUPPORTED);
    WGT_CHECK(wgt_pubkey_parse(wgt_span_make(o.b, o.n), NULL) == WGT_E_INVALID_ARG);

    WGT_CHECK(strcmp(wgt_key_type_name(WGT_KEY_RSA), "rsa") == 0);
    WGT_CHECK(strcmp(wgt_curve_name(WGT_CURVE_P384), "p384") == 0);
    WGT_CHECK(strcmp(wgt_curve_name((wgt_curve)99), "unknown") == 0);
}

void test_pubkey(void)
{
    test_rsa_vectors();
    test_rsa_pss();
    test_rsa_bare();
    test_rsa_limits();
    test_ec_vectors();
    test_spki();
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}
