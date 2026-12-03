/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_x509.c - X.509 certificate parsing (RFC 5280 4.1), signature
 * algorithm identifiers (RFC 3279, RFC 4055, RFC 5758), and display names.
 */
#include "wgt/wgt_x509.h"
#include "wgt/wgt_text.h"

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

/* Extension OIDs (2.5.29.n). */
static const uint8_t oid_ski[] = { 0x55, 0x1D, 0x0E };
static const uint8_t oid_ku[] = { 0x55, 0x1D, 0x0F };
static const uint8_t oid_san[] = { 0x55, 0x1D, 0x11 };
static const uint8_t oid_bc[] = { 0x55, 0x1D, 0x13 };
static const uint8_t oid_nc[] = { 0x55, 0x1D, 0x1E };
static const uint8_t oid_cp[] = { 0x55, 0x1D, 0x20 };
static const uint8_t oid_pc[] = { 0x55, 0x1D, 0x24 };
static const uint8_t oid_aki[] = { 0x55, 0x1D, 0x23 };
static const uint8_t oid_eku[] = { 0x55, 0x1D, 0x25 };
static const uint8_t oid_cdp[] = { 0x55, 0x1D, 0x1F };
static const uint8_t oid_eku_any[] = { 0x55, 0x1D, 0x25, 0x00 };
static const uint8_t oid_kp_time_stamping[] = { /* 1.3.6.1.5.5.7.3.8 */
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 };
static const uint8_t oid_kp_code_signing[] = { /* 1.3.6.1.5.5.7.3.3 */
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
static const uint8_t oid_kp_lifetime_signing[] = { /* 1.3.6.1.4.1.311.10.3.13 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x0D };

/* Name attribute types (2.5.4.n). */
static const uint8_t oid_cn[] = { 0x55, 0x04, 0x03 };
static const uint8_t oid_o[] = { 0x55, 0x04, 0x0A };
static const uint8_t oid_ou[] = { 0x55, 0x04, 0x0B };

static const struct {
    wgt_sig_scheme scheme;
    wgt_hash_alg hash;
    uint8_t len;
    uint8_t oid[9];
} k_sig_algs[] = {
    /* rsaEncryption and the PKCS#1 hash-with-RSA OIDs (1.2.840.113549.1.1.n) */
    { WGT_SIG_RSA_PKCS1, WGT_HASH_NONE,   9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 } },
    { WGT_SIG_RSA_PKCS1, WGT_HASH_MD5,    9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04 } },
    { WGT_SIG_RSA_PKCS1, WGT_HASH_SHA1,   9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05 } },
    { WGT_SIG_RSA_PKCS1, WGT_HASH_SHA256, 9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B } },
    { WGT_SIG_RSA_PKCS1, WGT_HASH_SHA384, 9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C } },
    { WGT_SIG_RSA_PKCS1, WGT_HASH_SHA512, 9, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D } },
    /* sha1WithRSASignature from OIW (1.3.14.3.2.29), used by old signers */
    { WGT_SIG_RSA_PKCS1, WGT_HASH_SHA1,   5, { 0x2B, 0x0E, 0x03, 0x02, 0x1D } },
    /* id-ecPublicKey (1.2.840.10045.2.1): Windows CMS signers use the key OID */
    { WGT_SIG_ECDSA,     WGT_HASH_NONE,   7, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 } },
    /* ecdsa-with-SHA1 (1.2.840.10045.4.1), -SHA256/384/512 (1.2.840.10045.4.3.n) */
    { WGT_SIG_ECDSA,     WGT_HASH_SHA1,   7, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01 } },
    { WGT_SIG_ECDSA,     WGT_HASH_SHA256, 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 } },
    { WGT_SIG_ECDSA,     WGT_HASH_SHA384, 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 } },
    { WGT_SIG_ECDSA,     WGT_HASH_SHA512, 8, { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 } },
};

static const uint8_t oid_rsa_pss[] = { /* id-RSASSA-PSS, 1.2.840.113549.1.1.10 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
static const uint8_t oid_mgf1[] = { /* id-mgf1, 1.2.840.113549.1.1.8 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08 };

/* Hash OIDs RSA-PSS may name: SHA-1 (1.3.14.3.2.26), SHA-2 (2.16.840.1.101.3.4.2.n). */
static const struct {
    wgt_hash_alg alg;
    uint8_t len;
    uint8_t oid[9];
} k_pss_hashes[] = {
    { WGT_HASH_SHA1,   5, { 0x2B, 0x0E, 0x03, 0x02, 0x1A } },
    { WGT_HASH_SHA256, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 } },
    { WGT_HASH_SHA384, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 } },
    { WGT_HASH_SHA512, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 } },
};

/* The one element inside an EXPLICIT [n]; *in must hold [n] next. */
static wgt_status explicit_elem(wgt_span *in, uint8_t n, wgt_der_elem *out)
{
    wgt_der_elem tag;
    wgt_span v;

    CHECK(wgt_der_expect(in, WGT_DER_CTX_CONS(n), &tag));
    v = tag.value;
    CHECK(wgt_der_read(&v, out));
    return v.len == 0 ? WGT_OK : WGT_E_MALFORMED;
}

/*
 * HashAlgorithm ::= AlgorithmIdentifier, parameters NULL or absent
 * (e is the SEQUENCE). WGT_E_UNSUPPORTED for a hash not listed above.
 */
static wgt_status pss_hash(const wgt_der_elem *e, wgt_hash_alg *out)
{
    wgt_der_elem oid, null;
    wgt_span body;
    size_t i;

    if (e->tag != WGT_DER_SEQUENCE)
        return WGT_E_MALFORMED;
    body = e->value;
    CHECK(wgt_der_expect(&body, WGT_DER_OID, &oid));
    if (body.len != 0) {
        CHECK(wgt_der_expect(&body, WGT_DER_NULL, &null));
        if (null.value.len != 0 || body.len != 0)
            return WGT_E_MALFORMED;
    }
    for (i = 0; i < WGT_ARRAY_COUNT(k_pss_hashes); i++) {
        if (wgt_der_oid_is(&oid, k_pss_hashes[i].oid, k_pss_hashes[i].len)) {
            *out = k_pss_hashes[i].alg;
            return WGT_OK;
        }
    }
    return WGT_E_UNSUPPORTED;
}

/* A small non-negative INTEGER (e is the element). */
static wgt_status small_uint(const wgt_der_elem *e, uint32_t *out)
{
    size_t i;
    uint32_t v = 0;

    if (e->tag != WGT_DER_INTEGER || e->value.len == 0 || e->value.len > 3 ||
        (e->value.p[0] & 0x80u) != 0)
        return WGT_E_MALFORMED;
    for (i = 0; i < e->value.len; i++)
        v = (v << 8) | e->value.p[i];
    *out = v;
    return WGT_OK;
}

/*
 * RSASSA-PSS-params ::= SEQUENCE {
 *   hashAlgorithm    [0] HashAlgorithm    DEFAULT sha1,
 *   maskGenAlgorithm [1] MaskGenAlgorithm DEFAULT mgf1SHA1,
 *   saltLength       [2] INTEGER          DEFAULT 20,
 *   trailerField     [3] TrailerField     DEFAULT trailerFieldBC (1) }
 * Absent parameters mean all the defaults.
 */
static wgt_status pss_params(wgt_span params, wgt_sig_alg *out)
{
    wgt_der_elem seq, e, mgf, oid;
    wgt_span body, m;
    uint32_t trailer = 1;

    out->scheme = WGT_SIG_RSA_PSS;
    out->hash = out->mgf_hash = WGT_HASH_SHA1;
    out->salt_len = 20;
    if (params.len == 0)
        return WGT_OK;
    CHECK(wgt_der_expect(&params, WGT_DER_SEQUENCE, &seq));
    if (params.len != 0)
        return WGT_E_MALFORMED;
    body = seq.value;
    if (wgt_der_peek(body, WGT_DER_CTX_CONS(0))) {
        CHECK(explicit_elem(&body, 0, &e));
        CHECK(pss_hash(&e, &out->hash));
    }
    if (wgt_der_peek(body, WGT_DER_CTX_CONS(1))) {
        CHECK(explicit_elem(&body, 1, &mgf));
        if (mgf.tag != WGT_DER_SEQUENCE)
            return WGT_E_MALFORMED;
        m = mgf.value;
        CHECK(wgt_der_expect(&m, WGT_DER_OID, &oid));
        if (!wgt_der_oid_is(&oid, oid_mgf1, sizeof oid_mgf1))
            return WGT_E_UNSUPPORTED;
        CHECK(wgt_der_read(&m, &e));
        if (m.len != 0)
            return WGT_E_MALFORMED;
        CHECK(pss_hash(&e, &out->mgf_hash));
    }
    if (wgt_der_peek(body, WGT_DER_CTX_CONS(2))) {
        CHECK(explicit_elem(&body, 2, &e));
        CHECK(small_uint(&e, &out->salt_len));
    }
    if (wgt_der_peek(body, WGT_DER_CTX_CONS(3))) {
        CHECK(explicit_elem(&body, 3, &e));
        CHECK(small_uint(&e, &trailer));
    }
    if (body.len != 0)
        return WGT_E_MALFORMED;
    return trailer == 1 ? WGT_OK : WGT_E_UNSUPPORTED;
}

wgt_status wgt_x509_sig_alg(wgt_span alg_id, wgt_sig_alg *out)
{
    wgt_der_elem seq, oid;
    wgt_span body;
    size_t i;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    CHECK(wgt_der_expect(&alg_id, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OID, &oid));
    if (wgt_der_oid_is(&oid, oid_rsa_pss, sizeof oid_rsa_pss)) {
        wgt_status st = pss_params(body, out);

        if (WGT_FAILED(st))
            wgt_memset(out, 0, sizeof *out);
        return st;
    }
    for (i = 0; i < WGT_ARRAY_COUNT(k_sig_algs); i++) {
        if (wgt_der_oid_is(&oid, k_sig_algs[i].oid, k_sig_algs[i].len)) {
            out->scheme = k_sig_algs[i].scheme;
            out->hash = k_sig_algs[i].hash;
            return WGT_OK;
        }
    }
    return WGT_E_UNSUPPORTED;
}

/* ---- Extensions --------------------------------------------------------- */

static bool oid_eq(const wgt_der_elem *e, const uint8_t *oid, size_t len)
{
    return wgt_der_oid_is(e, oid, len);
}

#define OID_IS(e, o) oid_eq((e), (o), sizeof(o))

/* BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen INTEGER OPTIONAL } */
static wgt_status ext_basic_constraints(wgt_span v, wgt_x509 *out)
{
    wgt_der_elem seq, b;
    wgt_span body;

    CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    if (wgt_der_peek(body, WGT_DER_BOOLEAN)) {
        CHECK(wgt_der_read(&body, &b));
        if (b.value.len != 1)
            return WGT_E_MALFORMED;
        if (b.value.p[0] != 0)
            out->flags |= WGT_X509_F_CA;
    }
    if (wgt_der_peek(body, WGT_DER_INTEGER))
        CHECK(wgt_der_read(&body, &b));
    return body.len == 0 && v.len == 0 ? WGT_OK : WGT_E_MALFORMED;
}

/* KeyUsage ::= BIT STRING { digitalSignature (0), ..., keyCertSign (5), cRLSign (6), ... } */
static wgt_status ext_key_usage(wgt_span v, wgt_x509 *out)
{
    wgt_der_elem bits;

    CHECK(wgt_der_expect(&v, WGT_DER_BIT_STRING, &bits));
    if (bits.value.len < 1 || bits.value.p[0] > 7 || v.len != 0)
        return WGT_E_MALFORMED;
    out->flags |= WGT_X509_F_KU;
    if (bits.value.len >= 2) {
        if (bits.value.p[1] & 0x80u)
            out->flags |= WGT_X509_F_KU_SIGN;
        if (bits.value.p[1] & 0x04u)
            out->flags |= WGT_X509_F_KU_CERT_SIGN;
        if (bits.value.p[1] & 0x02u)
            out->flags |= WGT_X509_F_KU_CRL_SIGN;
    }
    return WGT_OK;
}

/* ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId */
static wgt_status ext_eku(wgt_span v, wgt_x509 *out)
{
    wgt_der_elem seq, oid;
    wgt_span body;

    CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &seq));
    if (v.len != 0)
        return WGT_E_MALFORMED;
    out->flags |= WGT_X509_F_EKU;
    body = seq.value;
    out->eku = body;
    while (body.len != 0) {
        CHECK(wgt_der_expect(&body, WGT_DER_OID, &oid));
        if (OID_IS(&oid, oid_kp_code_signing))
            out->flags |= WGT_X509_F_EKU_CODE_SIGN;
        else if (OID_IS(&oid, oid_kp_time_stamping))
            out->flags |= WGT_X509_F_EKU_TIME_STAMP;
        else if (OID_IS(&oid, oid_eku_any))
            out->flags |= WGT_X509_F_EKU_ANY;
        else if (OID_IS(&oid, oid_kp_lifetime_signing))
            out->flags |= WGT_X509_F_EKU_LIFETIME;
    }
    return WGT_OK;
}

/* AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... } */
static wgt_status ext_aki(wgt_span v, wgt_x509 *out)
{
    wgt_der_elem seq, id;
    wgt_span body;

    CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &seq));
    if (v.len != 0)
        return WGT_E_MALFORMED;
    body = seq.value;
    if (wgt_der_peek(body, WGT_DER_CTX(0))) {
        CHECK(wgt_der_read(&body, &id));
        out->aki = id.value;
    }
    return WGT_OK; /* authorityCertIssuer and serial are not used */
}

/* Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING } */
static wgt_status parse_extensions(wgt_span exts, wgt_x509 *out)
{
    wgt_der_elem seq, oid, b, val;
    wgt_span body, v;
    uint32_t seen = 0, bit;
    bool critical;

    while (exts.len != 0) {
        CHECK(wgt_der_expect(&exts, WGT_DER_SEQUENCE, &seq));
        body = seq.value;
        CHECK(wgt_der_expect(&body, WGT_DER_OID, &oid));
        critical = false;
        if (wgt_der_peek(body, WGT_DER_BOOLEAN)) {
            CHECK(wgt_der_read(&body, &b));
            if (b.value.len != 1)
                return WGT_E_MALFORMED;
            critical = b.value.p[0] != 0;
        }
        CHECK(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &val));
        if (body.len != 0)
            return WGT_E_MALFORMED;
        v = val.value;

        bit = 0;
        if (OID_IS(&oid, oid_bc)) {
            bit = 1u << 0;
            CHECK(ext_basic_constraints(v, out));
        } else if (OID_IS(&oid, oid_ku)) {
            bit = 1u << 1;
            CHECK(ext_key_usage(v, out));
        } else if (OID_IS(&oid, oid_eku)) {
            bit = 1u << 2;
            CHECK(ext_eku(v, out));
        } else if (OID_IS(&oid, oid_ski)) {
            bit = 1u << 3;
            CHECK(wgt_der_expect(&v, WGT_DER_OCTET_STRING, &b));
            if (v.len != 0)
                return WGT_E_MALFORMED;
            out->ski = b.value;
        } else if (OID_IS(&oid, oid_aki)) {
            bit = 1u << 4;
            CHECK(ext_aki(v, out));
        } else if (OID_IS(&oid, oid_cdp)) {
            /* CRLDistributionPoints ::= SEQUENCE SIZE (1..MAX) OF DistributionPoint;
             * wgt_crl_covers reads the points. */
            bit = 1u << 5;
            CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &b));
            if (v.len != 0 || b.value.len == 0)
                return WGT_E_MALFORMED;
            out->flags |= WGT_X509_F_CDP;
            out->cdp = b.value;
        } else if (critical && !OID_IS(&oid, oid_san) && !OID_IS(&oid, oid_cp) &&
                   !OID_IS(&oid, oid_nc) && !OID_IS(&oid, oid_pc)) {
            /* Policy extensions a chain validator knows about are not
             * flagged; anything else critical is. */
            out->flags |= WGT_X509_F_UNKNOWN_CRIT;
        }
        if (bit != 0) {
            if (seen & bit)
                return WGT_E_MALFORMED; /* RFC 5280: at most one of each */
            seen |= bit;
        }
    }
    return WGT_OK;
}

/* ---- Certificate -------------------------------------------------------- */

/*
 * Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }
 * TBSCertificate ::= SEQUENCE { version [0] EXPLICIT INTEGER DEFAULT v1,
 *   serialNumber INTEGER, signature AlgorithmIdentifier, issuer Name,
 *   validity SEQUENCE { notBefore Time, notAfter Time }, subject Name,
 *   subjectPublicKeyInfo, issuerUniqueID [1] IMPLICIT OPTIONAL,
 *   subjectUniqueID [2] IMPLICIT OPTIONAL, extensions [3] EXPLICIT OPTIONAL }
 */
wgt_status wgt_x509_parse(wgt_span *in, wgt_x509 *out)
{
    wgt_der_elem cert, tbs, e, t;
    wgt_span c, b, v;

    if (in == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    CHECK(wgt_der_expect(in, WGT_DER_SEQUENCE, &cert));
    out->whole = cert.whole;
    c = cert.value;
    CHECK(wgt_der_expect(&c, WGT_DER_SEQUENCE, &tbs));
    out->tbs = tbs.whole;
    CHECK(wgt_der_expect(&c, WGT_DER_SEQUENCE, &e));
    out->sig_alg = e.whole;
    CHECK(wgt_der_expect(&c, WGT_DER_BIT_STRING, &e));
    if (e.value.len < 1 || e.value.p[0] != 0 || c.len != 0)
        return WGT_E_MALFORMED;
    out->sig.p = e.value.p + 1;
    out->sig.len = e.value.len - 1;

    b = tbs.value;
    out->version = 1;
    if (wgt_der_peek(b, WGT_DER_CTX_CONS(0))) {
        CHECK(wgt_der_read(&b, &e));
        v = e.value;
        CHECK(wgt_der_expect(&v, WGT_DER_INTEGER, &t));
        if (v.len != 0 || t.value.len != 1)
            return WGT_E_MALFORMED;
        if (t.value.p[0] > 2)
            return WGT_E_UNSUPPORTED;
        out->version = (uint32_t)t.value.p[0] + 1u;
    }
    CHECK(wgt_der_expect(&b, WGT_DER_INTEGER, &e));
    out->serial = e.value;
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e)); /* signature, repeated */
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e));
    out->issuer = e.whole;
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e));
    v = e.value;
    CHECK(wgt_der_read(&v, &t));
    if (t.tag != WGT_DER_UTC_TIME && t.tag != WGT_DER_GENERALIZED_TIME)
        return WGT_E_MALFORMED;
    out->not_before = t.whole;
    CHECK(wgt_der_read(&v, &t));
    if ((t.tag != WGT_DER_UTC_TIME && t.tag != WGT_DER_GENERALIZED_TIME) || v.len != 0)
        return WGT_E_MALFORMED;
    out->not_after = t.whole;
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e));
    out->subject = e.whole;
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e));
    out->spki = e.whole;
    if (wgt_der_peek(b, WGT_DER_CTX(1)))
        CHECK(wgt_der_read(&b, &e));
    if (wgt_der_peek(b, WGT_DER_CTX(2)))
        CHECK(wgt_der_read(&b, &e));
    if (wgt_der_peek(b, WGT_DER_CTX_CONS(3))) {
        CHECK(wgt_der_read(&b, &e));
        v = e.value;
        CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &t));
        if (v.len != 0)
            return WGT_E_MALFORMED;
        CHECK(parse_extensions(t.value, out));
    }
    if (b.len != 0)
        return WGT_E_MALFORMED;
    if (out->issuer.len == out->subject.len &&
        wgt_memcmp(out->issuer.p, out->subject.p, out->issuer.len) == 0)
        out->flags |= WGT_X509_F_SELF_ISSUED;
    return WGT_OK;
}

wgt_status wgt_x509_check_issued(const wgt_x509 *cert, const wgt_x509 *issuer,
                                 const wgt_hash_provider *hp,
                                 const wgt_pubkey_provider *kp, const wgt_alloc *a)
{
    uint8_t digest[WGT_HASH_MAX_SIZE];
    wgt_sig_alg alg;
    wgt_pubkey key;

    if (cert == NULL || issuer == NULL || hp == NULL || kp == NULL || a == NULL)
        return WGT_E_INVALID_ARG;
    CHECK(wgt_x509_sig_alg(cert->sig_alg, &alg));
    if (alg.hash == WGT_HASH_NONE)
        return WGT_E_UNSUPPORTED; /* a certificate signature must name its hash */
    CHECK(wgt_pubkey_parse(issuer->spki, &key));
    CHECK(wgt_hash_span(hp, a, alg.hash, cert->tbs, digest, sizeof digest));
    return wgt_pubkey_verify(kp, a, &key, &alg, digest, wgt_hash_size(alg.hash), cert->sig);
}

bool wgt_x509_eku_allows(const wgt_x509 *cert, const uint8_t *purpose, size_t len)
{
    wgt_der_elem oid;
    wgt_span l;

    if (cert == NULL || (cert->flags & WGT_X509_F_EKU) == 0 ||
        (cert->flags & WGT_X509_F_EKU_ANY) != 0)
        return true;
    if (purpose == NULL)
        return false;
    l = cert->eku;
    while (WGT_SUCCEEDED(wgt_der_expect(&l, WGT_DER_OID, &oid)))
        if (wgt_der_oid_is(&oid, purpose, len))
            return true;
    return false;
}

wgt_status wgt_x509_valid_at(const wgt_x509 *cert, int64_t t)
{
    wgt_der_elem e;
    wgt_span s;
    int64_t from, to;

    if (cert == NULL)
        return WGT_E_INVALID_ARG;
    s = cert->not_before;
    CHECK(wgt_der_read(&s, &e));
    CHECK(wgt_der_time(&e, &from));
    s = cert->not_after;
    CHECK(wgt_der_read(&s, &e));
    CHECK(wgt_der_time(&e, &to));
    return t >= from && t <= to ? WGT_OK : WGT_E_EXPIRED;
}

/* ---- Names -------------------------------------------------------------- */

/* Appends cp as UTF-8 if it fits; false when buf is full. */
static bool put_cp(char *buf, size_t cap, size_t *len, uint32_t cp)
{
    uint8_t u[4];
    size_t n, i;

    if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu))
        cp = 0xFFFDu;
    if (cp < 0x80u) {
        u[0] = (uint8_t)cp;
        n = 1;
    } else if (cp < 0x800u) {
        u[0] = (uint8_t)(0xC0u | (cp >> 6));
        u[1] = (uint8_t)(0x80u | (cp & 0x3Fu));
        n = 2;
    } else if (cp < 0x10000u) {
        u[0] = (uint8_t)(0xE0u | (cp >> 12));
        u[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        u[2] = (uint8_t)(0x80u | (cp & 0x3Fu));
        n = 3;
    } else {
        u[0] = (uint8_t)(0xF0u | (cp >> 18));
        u[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        u[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        u[3] = (uint8_t)(0x80u | (cp & 0x3Fu));
        n = 4;
    }
    if (cap - *len < n)
        return false;
    for (i = 0; i < n; i++)
        buf[*len + i] = (char)u[i];
    *len += n;
    return true;
}

/* DirectoryString and the other string types seen in Names, to UTF-8. */
static void string_utf8(const wgt_der_elem *s, char *buf, size_t cap, size_t *len)
{
    const uint8_t *p = s->value.p;
    size_t n = s->value.len, i = 0, k;
    uint32_t cp, lo;

    while (i < n) {
        switch (s->tag) {
        case WGT_DER_UTF8_STRING:
            k = wgt_utf8_decode(p + i, n - i, &cp);
            if (k == 0) {
                cp = 0xFFFDu;
                k = 1;
            }
            i += k;
            break;
        case WGT_DER_BMP_STRING: /* UTF-16BE */
            if (n - i < 2) {
                cp = 0xFFFDu;
                i = n;
                break;
            }
            cp = ((uint32_t)p[i] << 8) | p[i + 1];
            i += 2;
            if (cp >= 0xD800u && cp <= 0xDBFFu && n - i >= 2) {
                lo = ((uint32_t)p[i] << 8) | p[i + 1];
                if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                    cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                    i += 2;
                }
            }
            break;
        case WGT_DER_UNIVERSAL_STRING: /* UTF-32BE */
            if (n - i < 4) {
                cp = 0xFFFDu;
                i = n;
                break;
            }
            cp = ((uint32_t)p[i] << 24) | ((uint32_t)p[i + 1] << 16) |
                 ((uint32_t)p[i + 2] << 8) | p[i + 3];
            i += 4;
            break;
        default: /* PrintableString, IA5String, TeletexString (as Latin-1), ... */
            cp = p[i++];
            break;
        }
        if (!put_cp(buf, cap, len, cp))
            return;
    }
}

/* First value of attribute type oid in a Name, if any. */
static bool find_attr(wgt_span name, const uint8_t *oid, size_t oid_len, wgt_der_elem *value)
{
    wgt_der_elem seq, rdn, atv, type;
    wgt_span rdns, set, body;

    if (WGT_FAILED(wgt_der_expect(&name, WGT_DER_SEQUENCE, &seq)))
        return false;
    rdns = seq.value;
    while (rdns.len != 0) {
        if (WGT_FAILED(wgt_der_expect(&rdns, WGT_DER_SET, &rdn)))
            return false;
        set = rdn.value;
        while (set.len != 0) {
            if (WGT_FAILED(wgt_der_expect(&set, WGT_DER_SEQUENCE, &atv)))
                return false;
            body = atv.value;
            if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_OID, &type)) ||
                WGT_FAILED(wgt_der_read(&body, value)))
                return false;
            if (wgt_der_oid_is(&type, oid, oid_len))
                return true;
        }
    }
    return false;
}

wgt_status wgt_x509_display_name(wgt_span name, char *buf, size_t cap, size_t *len)
{
    wgt_der_elem v;

    if (len == NULL || (buf == NULL && cap != 0))
        return WGT_E_INVALID_ARG;
    *len = 0;
    if (find_attr(name, oid_cn, sizeof oid_cn, &v) ||
        find_attr(name, oid_o, sizeof oid_o, &v) ||
        find_attr(name, oid_ou, sizeof oid_ou, &v))
        string_utf8(&v, buf, cap, len);
    return WGT_OK;
}

wgt_status wgt_x509_name_ou(wgt_span name, char *buf, size_t cap, size_t *len)
{
    wgt_der_elem v;

    if (len == NULL || (buf == NULL && cap != 0))
        return WGT_E_INVALID_ARG;
    *len = 0;
    if (!find_attr(name, oid_ou, sizeof oid_ou, &v))
        return WGT_E_NOT_FOUND;
    string_utf8(&v, buf, cap, len);
    return WGT_OK;
}
