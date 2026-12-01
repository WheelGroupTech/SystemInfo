/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_ctl.c - Microsoft certificate trust lists: the list, identifiers of
 * certificates as a list names them, and the root program's restrictions.
 */
#include "wgt/wgt_ctl.h"
#include "wgt/wgt_der.h"
#include "wgt/wgt_x509.h"
#include "wgt_sig_int.h"

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

#define OID_IS(e, o) wgt_der_oid_is((e), (o), sizeof(o))

/* OBJECT IDENTIFIER contents octets. */
static const uint8_t oid_ctl[] = { /* 1.3.6.1.4.1.311.10.1 szOID_CTL */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01 };
static const uint8_t oid_catalog_list[] = { /* 1.3.6.1.4.1.311.12.1.1 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x01 };
static const uint8_t oid_root_list[] = { /* 1.3.6.1.4.1.311.10.3.9 szOID_ROOT_LIST_SIGNER */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x09 };
static const uint8_t oid_disallowed_list[] = { /* 1.3.6.1.4.1.311.10.3.30 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x1E };
static const uint8_t oid_kp_code_signing[] = { /* 1.3.6.1.5.5.7.3.3 */
    0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
static const uint8_t oid_kp_ctl_signing[] = { /* 1.3.6.1.4.1.311.10.3.1 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x01 };
static const uint8_t oid_kp_root_list_signer[] = { /* 1.3.6.1.4.1.311.10.3.9 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x03, 0x09 };
static const uint8_t oid_sha1[] = { 0x2B, 0x0E, 0x03, 0x02, 0x1A }; /* 1.3.14.3.2.26 */
static const uint8_t oid_md5[] = { /* 1.2.840.113549.2.5 */
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 };
static const uint8_t oid_sha256[] = { /* 2.16.840.1.101.3.4.2.1 */
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
/* 1.3.6.1.4.1.311.10.11, szOID_CERT_PROP_ID_PREFIX: .<id> names property <id> */
static const uint8_t prop_prefix[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B };

/* Windows certificate property IDs a list may identify certificates by. */
#define PROP_SHA1_HASH       3u
#define PROP_MD5_HASH        4u
#define PROP_SIGNATURE_HASH  15u
#define PROP_KEY_MD5_HASH    25u
#define PROP_SHA256_HASH     107u

static bool span_is(wgt_span s, const uint8_t *oid, size_t len)
{
    return s.len == len && wgt_memcmp(s.p, oid, len) == 0;
}

/*
 * The property ID that the OID contents o name under prop_prefix, or 0
 * when o is not under it (or is too large to be one).
 */
static uint32_t prop_id(wgt_span o)
{
    uint32_t id = 0;
    size_t i;

    if (o.len <= sizeof prop_prefix || o.len > sizeof prop_prefix + 4 ||
        wgt_memcmp(o.p, prop_prefix, sizeof prop_prefix) != 0)
        return 0;
    for (i = sizeof prop_prefix; i < o.len; i++) {
        id = id << 7 | (o.p[i] & 0x7Fu);
        if ((o.p[i] & 0x80u) == 0)
            return i + 1 == o.len ? id : 0;
    }
    return 0; /* the last octet continues */
}

static bool is_time(wgt_span in)
{
    return wgt_der_peek(in, WGT_DER_UTC_TIME) || wgt_der_peek(in, WGT_DER_GENERALIZED_TIME);
}

/* The kind of list a subjectUsage (SEQUENCE OF OID contents) makes. */
static wgt_status usage_kind(wgt_span usage, uint32_t *kind)
{
    wgt_der_elem e;
    uint32_t k = WGT_CTL_OTHER;

    while (usage.len != 0) {
        CHECK(wgt_der_expect(&usage, WGT_DER_OID, &e));
        if (OID_IS(&e, oid_catalog_list))
            k = WGT_CTL_CATALOG;
        else if (OID_IS(&e, oid_root_list) && k != WGT_CTL_CATALOG)
            k = WGT_CTL_ROOTS;
        else if (OID_IS(&e, oid_disallowed_list) && k == WGT_CTL_OTHER)
            k = WGT_CTL_DISALLOWED;
    }
    *kind = k;
    return WGT_OK;
}

wgt_status wgt_ctl_next_attr(wgt_span *attrs, wgt_span *type, wgt_span *values)
{
    wgt_der_elem e, t, v;
    wgt_span a;

    if (attrs == NULL || type == NULL || values == NULL)
        return WGT_E_INVALID_ARG;
    if (attrs->len == 0)
        return WGT_E_NOT_FOUND;
    CHECK(wgt_der_expect(attrs, WGT_DER_SEQUENCE, &e));
    a = e.value;
    CHECK(wgt_der_expect(&a, WGT_DER_OID, &t));
    CHECK(wgt_der_expect(&a, WGT_DER_SET, &v));
    if (a.len != 0)
        return WGT_E_MALFORMED;
    *type = t.value;
    *values = v.value;
    return WGT_OK;
}

wgt_status wgt_ctl_next(wgt_span *list, wgt_ctl_entry *out)
{
    wgt_der_elem e;
    wgt_span body;

    if (list == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    if (list->len == 0)
        return WGT_E_NOT_FOUND;
    CHECK(wgt_der_expect(list, WGT_DER_SEQUENCE, &e));
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &e));
    out->id = e.value;
    if (body.len != 0) {
        CHECK(wgt_der_expect(&body, WGT_DER_SET, &e));
        out->attrs = e.value;
    }
    return body.len == 0 ? WGT_OK : WGT_E_MALFORMED;
}

wgt_status wgt_ctl_parse(wgt_span der, wgt_ctl *out)
{
    wgt_der_elem e;
    wgt_span ctl, t, type, values;
    wgt_ctl_entry ent;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    CHECK(wgt_sig_content(der, oid_ctl, sizeof oid_ctl, &ctl));

    if (wgt_der_peek(ctl, WGT_DER_INTEGER))
        CHECK(wgt_der_read(&ctl, &e)); /* version */
    CHECK(wgt_der_expect(&ctl, WGT_DER_SEQUENCE, &e)); /* subjectUsage */
    out->usage = e.value;
    CHECK(usage_kind(out->usage, &out->kind));
    if (wgt_der_peek(ctl, WGT_DER_OCTET_STRING)) {
        CHECK(wgt_der_read(&ctl, &e));
        out->list_id = e.value;
    }
    if (wgt_der_peek(ctl, WGT_DER_INTEGER))
        CHECK(wgt_der_read(&ctl, &e)); /* sequenceNumber */
    CHECK(wgt_der_read(&ctl, &e));
    CHECK(wgt_der_time(&e, &out->this_update));
    if (is_time(ctl)) {
        CHECK(wgt_der_read(&ctl, &e));
        CHECK(wgt_der_time(&e, &out->next_update));
        out->has_next_update = true;
    }
    CHECK(wgt_der_expect(&ctl, WGT_DER_SEQUENCE, &e)); /* subjectAlgorithm */
    t = e.value;
    CHECK(wgt_der_expect(&t, WGT_DER_OID, &e));
    out->subject_alg = e.value;
    if (wgt_der_peek(ctl, WGT_DER_SEQUENCE)) {
        CHECK(wgt_der_read(&ctl, &e));
        out->list = e.value;
    }
    if (wgt_der_peek(ctl, WGT_DER_CTX_CONS(0)))
        CHECK(wgt_der_read(&ctl, &e)); /* extensions */
    if (ctl.len != 0)
        return WGT_E_MALFORMED;

    t = out->list;
    while ((st = wgt_ctl_next(&t, &ent)) == WGT_OK) {
        while ((st = wgt_ctl_next_attr(&ent.attrs, &type, &values)) == WGT_OK)
            ;
        if (st != WGT_E_NOT_FOUND)
            return st;
        if (out->entries == 0xFFFFFFFFu)
            return WGT_E_UNSUPPORTED;
        out->entries++;
    }
    return st == WGT_E_NOT_FOUND ? WGT_OK : st;
}

/* MD5 of the public key bits: the BIT STRING in the SubjectPublicKeyInfo,
 * without its unused-bits octet. */
static wgt_status key_md5(const wgt_x509 *c, const wgt_hash_provider *hp, const wgt_alloc *a,
                          uint8_t *out, size_t cap)
{
    wgt_der_elem seq, e;
    wgt_span body = c->spki;

    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &e));
    CHECK(wgt_der_expect(&body, WGT_DER_BIT_STRING, &e));
    if (e.value.len == 0)
        return WGT_E_MALFORMED;
    return wgt_hash_span(hp, a, WGT_HASH_MD5, wgt_span_make(e.value.p + 1, e.value.len - 1),
                         out, cap);
}

wgt_status wgt_ctl_cert_id(wgt_span subject_alg, wgt_span cert, const wgt_hash_provider *hp,
                           const wgt_alloc *a, uint8_t *out, size_t cap, size_t *len)
{
    wgt_hash_alg alg = WGT_HASH_NONE;
    wgt_sig_alg sa;
    wgt_x509 c;
    wgt_span in = cert;
    uint32_t id = prop_id(subject_alg);
    size_t n;

    if (hp == NULL || a == NULL || out == NULL || len == NULL)
        return WGT_E_INVALID_ARG;
    *len = 0;
    if (span_is(subject_alg, oid_sha1, sizeof oid_sha1) || id == PROP_SHA1_HASH)
        alg = WGT_HASH_SHA1;
    else if (span_is(subject_alg, oid_md5, sizeof oid_md5) || id == PROP_MD5_HASH)
        alg = WGT_HASH_MD5;
    else if (span_is(subject_alg, oid_sha256, sizeof oid_sha256) || id == PROP_SHA256_HASH)
        alg = WGT_HASH_SHA256;
    else if (id != PROP_SIGNATURE_HASH && id != PROP_KEY_MD5_HASH)
        return WGT_E_UNSUPPORTED;

    if (WGT_FAILED(wgt_x509_parse(&in, &c)) || in.len != 0)
        return WGT_E_MALFORMED;
    if (id == PROP_KEY_MD5_HASH)
        alg = WGT_HASH_MD5;
    else if (id == PROP_SIGNATURE_HASH) {
        if (WGT_FAILED(wgt_x509_sig_alg(c.sig_alg, &sa)))
            return WGT_E_UNSUPPORTED;
        alg = sa.hash;
    }
    n = wgt_hash_size(alg);
    if (n == 0)
        return WGT_E_UNSUPPORTED;
    if (cap < n)
        return WGT_E_BUFFER_TOO_SMALL;
    if (id == PROP_KEY_MD5_HASH)
        CHECK(key_md5(&c, hp, a, out, cap));
    else
        CHECK(wgt_hash_span(hp, a, alg, id == PROP_SIGNATURE_HASH ? c.tbs : cert, out, cap));
    *len = n;
    return WGT_OK;
}

wgt_status wgt_ctl_root_policy(wgt_span attrs, wgt_trust_policy *out)
{
    wgt_span type, values;
    wgt_der_elem v;
    wgt_status st;
    uint32_t id;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    while ((st = wgt_ctl_next_attr(&attrs, &type, &values)) == WGT_OK) {
        id = prop_id(type);
        if (id != WGT_PROP_ENHKEY_USAGE && id != WGT_PROP_DISALLOWED_FILETIME &&
            id != WGT_PROP_DISALLOWED_ENHKEY_USAGE && id != WGT_PROP_NOT_BEFORE_FILETIME &&
            id != WGT_PROP_NOT_BEFORE_ENHKEY_USAGE)
            continue; /* names, hashes, and properties that do not restrict trust */
        CHECK(wgt_der_expect(&values, WGT_DER_OCTET_STRING, &v));
        if (values.len != 0)
            return WGT_E_MALFORMED; /* one value only */
        CHECK(wgt_trust_policy_set(out, id, v.value));
    }
    return st == WGT_E_NOT_FOUND ? WGT_OK : st;
}

/* The kind of the CTL in der, reading only as far as its subject usage. */
static uint32_t peek_kind(wgt_span der)
{
    wgt_der_elem e;
    wgt_span ctl;
    uint32_t kind = WGT_CTL_OTHER;

    if (WGT_FAILED(wgt_sig_content(der, oid_ctl, sizeof oid_ctl, &ctl)))
        return WGT_CTL_OTHER;
    if (wgt_der_peek(ctl, WGT_DER_INTEGER) && WGT_FAILED(wgt_der_read(&ctl, &e)))
        return WGT_CTL_OTHER;
    if (WGT_FAILED(wgt_der_expect(&ctl, WGT_DER_SEQUENCE, &e)) ||
        WGT_FAILED(usage_kind(e.value, &kind)))
        return WGT_CTL_OTHER;
    return kind;
}

wgt_status wgt_ctl_verify(wgt_span der, const wgt_alloc *a, const wgt_ac_params *p,
                          wgt_ac_sig *out)
{
    if (out == NULL)
        return WGT_E_INVALID_ARG;
    if (!wgt_sig_params_ok(a, p)) {
        wgt_memset(out, 0, sizeof *out);
        out->status = WGT_E_INVALID_ARG;
        return out->status;
    }
    /*
     * Catalogs are signed for code signing, Microsoft's root and disallowed
     * lists by its root list signer, and other lists for CTL signing.
     */
    switch (peek_kind(der)) {
    case WGT_CTL_CATALOG:
        return wgt_sig_check(a, p, der, oid_ctl, sizeof oid_ctl, oid_kp_code_signing,
                             sizeof oid_kp_code_signing, out);
    case WGT_CTL_ROOTS:
    case WGT_CTL_DISALLOWED:
        return wgt_sig_check(a, p, der, oid_ctl, sizeof oid_ctl, oid_kp_root_list_signer,
                             sizeof oid_kp_root_list_signer, out);
    default:
        return wgt_sig_check(a, p, der, oid_ctl, sizeof oid_ctl, oid_kp_ctl_signing,
                             sizeof oid_kp_ctl_signing, out);
    }
}
