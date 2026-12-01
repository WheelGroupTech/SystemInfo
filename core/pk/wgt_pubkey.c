/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pubkey.c - SubjectPublicKeyInfo parsing (RFC 5280 4.1.2.7, RFC 3279,
 * RFC 5480) and the verify helper.
 */
#include "wgt/wgt_pubkey.h"
#include "wgt/wgt_der.h"

static const uint8_t oid_rsa[] = { /* 1.2.840.113549.1.1.1 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const uint8_t oid_rsa_pss[] = { /* 1.2.840.113549.1.1.10 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
static const uint8_t oid_ec[] = { /* 1.2.840.10045.2.1 */
    0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };

static const struct {
    wgt_curve curve;
    uint32_t bits;
    uint8_t len;
    uint8_t oid[8];
} k_curves[] = {
    { WGT_CURVE_P256, 256, 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 } },
    { WGT_CURVE_P384, 384, 5, { 0x2B, 0x81, 0x04, 0x00, 0x22 } },
    { WGT_CURVE_P521, 521, 5, { 0x2B, 0x81, 0x04, 0x00, 0x23 } },
};

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

const char *wgt_key_type_name(wgt_key_type t)
{
    switch (t) {
    case WGT_KEY_RSA:  return "rsa";
    case WGT_KEY_EC:   return "ec";
    case WGT_KEY_NONE:
    default:           return "unknown";
    }
}

const char *wgt_curve_name(wgt_curve c)
{
    switch (c) {
    case WGT_CURVE_P256: return "p256";
    case WGT_CURVE_P384: return "p384";
    case WGT_CURVE_P521: return "p521";
    case WGT_CURVE_NONE:
    default:             return "unknown";
    }
}

/* A positive INTEGER's magnitude without leading zero octets. */
static wgt_status positive_int(wgt_span *in, wgt_span *out)
{
    wgt_der_elem e;
    wgt_span v;

    CHECK(wgt_der_expect(in, WGT_DER_INTEGER, &e));
    v = e.value;
    if (v.len == 0 || (v.p[0] & 0x80u) != 0)
        return WGT_E_MALFORMED; /* empty or negative */
    while (v.len != 0 && v.p[0] == 0) {
        v.p++;
        v.len--;
    }
    if (v.len == 0)
        return WGT_E_MALFORMED; /* zero */
    *out = v;
    return WGT_OK;
}

/* BIT STRING contents with no unused bits, without the unused-bits octet. */
static wgt_status whole_bits(wgt_span *in, wgt_span *out)
{
    wgt_der_elem e;

    CHECK(wgt_der_expect(in, WGT_DER_BIT_STRING, &e));
    if (e.value.len < 1 || e.value.p[0] != 0)
        return WGT_E_MALFORMED;
    out->p = e.value.p + 1;
    out->len = e.value.len - 1;
    return WGT_OK;
}

static uint32_t bit_length(wgt_span v)
{
    uint32_t bits = (uint32_t)(v.len - 1) * 8u;
    uint8_t top = v.p[0];

    while (top != 0) {
        bits++;
        top >>= 1;
    }
    return bits;
}

/*
 * SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier,
 *   subjectPublicKey BIT STRING }
 * RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
 * ECParameters ::= CHOICE { namedCurve OID, ... }
 */
wgt_status wgt_pubkey_parse(wgt_span spki, wgt_pubkey *out)
{
    wgt_der_elem e, alg, oid, rsa;
    wgt_span in, body, algs, key, k;
    size_t i;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    in = spki;
    CHECK(wgt_der_expect(&in, WGT_DER_SEQUENCE, &e));
    if (in.len != 0)
        return WGT_E_MALFORMED;
    out->spki = e.whole;
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &alg));
    CHECK(whole_bits(&body, &key));
    if (body.len != 0)
        return WGT_E_MALFORMED;
    algs = alg.value;
    CHECK(wgt_der_expect(&algs, WGT_DER_OID, &oid));

    if (wgt_der_oid_is(&oid, oid_rsa_pss, sizeof oid_rsa_pss)) {
        /* parameters: absent, or RSASSA-PSS-params restricting its use */
        if (algs.len != 0) {
            CHECK(wgt_der_expect(&algs, WGT_DER_SEQUENCE, &e));
            if (algs.len != 0)
                return WGT_E_MALFORMED;
        }
        out->pss_only = true;
    } else if (wgt_der_oid_is(&oid, oid_rsa, sizeof oid_rsa)) {
        /* parameters: NULL, though some encoders leave it out */
        if (algs.len != 0) {
            CHECK(wgt_der_expect(&algs, WGT_DER_NULL, &e));
            if (e.value.len != 0 || algs.len != 0)
                return WGT_E_MALFORMED;
        }
    }
    if (out->pss_only || wgt_der_oid_is(&oid, oid_rsa, sizeof oid_rsa)) {
        CHECK(wgt_der_expect(&key, WGT_DER_SEQUENCE, &rsa));
        if (key.len != 0)
            return WGT_E_MALFORMED;
        k = rsa.value;
        CHECK(positive_int(&k, &out->n));
        CHECK(positive_int(&k, &out->e));
        if (k.len != 0)
            return WGT_E_MALFORMED;
        if (out->n.len > 0x10000u)
            return WGT_E_UNSUPPORTED; /* over 512 Kbit */
        out->bits = bit_length(out->n);
        out->type = WGT_KEY_RSA;
        return WGT_OK;
    }

    if (wgt_der_oid_is(&oid, oid_ec, sizeof oid_ec)) {
        CHECK(wgt_der_read(&algs, &e));
        if (e.tag != WGT_DER_OID || algs.len != 0)
            return WGT_E_UNSUPPORTED; /* explicit or implicit curve parameters */
        for (i = 0; i < WGT_ARRAY_COUNT(k_curves); i++) {
            if (wgt_der_oid_is(&e, k_curves[i].oid, k_curves[i].len)) {
                if (key.len == 0)
                    return WGT_E_MALFORMED;
                out->curve = k_curves[i].curve;
                out->bits = k_curves[i].bits;
                out->point = key;
                out->type = WGT_KEY_EC;
                return WGT_OK;
            }
        }
        return WGT_E_UNSUPPORTED;
    }
    return WGT_E_UNSUPPORTED;
}

wgt_status wgt_pubkey_verify(const wgt_pubkey_provider *kp, const wgt_alloc *a,
                             const wgt_pubkey *key, const wgt_sig_alg *alg,
                             const uint8_t *digest, size_t digest_len, wgt_span sig)
{
    void *scratch = NULL;
    wgt_status st;

    if (kp == NULL || a == NULL || key == NULL || alg == NULL || digest == NULL ||
        digest_len != wgt_hash_size(alg->hash) || digest_len == 0)
        return WGT_E_INVALID_ARG;
    if (alg->scheme == WGT_SIG_RSA_PSS && wgt_hash_size(alg->mgf_hash) == 0)
        return WGT_E_INVALID_ARG;
    if (key->pss_only && alg->scheme != WGT_SIG_RSA_PSS)
        return WGT_E_BAD_SIGNATURE; /* the key may only make PSS signatures */
    if (kp->scratch_size != 0) {
        scratch = wgt_alloc_bytes(a, kp->scratch_size);
        if (scratch == NULL)
            return WGT_E_NO_MEMORY;
    }
    st = kp->verify_fn(kp->ctx, scratch, key, alg, digest, digest_len, sig);
    if (scratch != NULL)
        wgt_free_bytes(a, scratch, kp->scratch_size);
    return st;
}
