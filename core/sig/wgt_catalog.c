/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_catalog.c - Windows catalog files: a PKCS#7 SignedData over a
 * certificate trust list of file hashes.
 *
 * There is no published specification. The structure below is the one
 * wincrypt.h declares for CTL_INFO and that makecat writes:
 *
 *   CertificateTrustList ::= SEQUENCE {
 *     version INTEGER DEFAULT 0, subjectUsage SEQUENCE OF OID,
 *     listIdentifier OCTET STRING OPTIONAL, sequenceNumber INTEGER OPTIONAL,
 *     thisUpdate Time, nextUpdate Time OPTIONAL,
 *     subjectAlgorithm AlgorithmIdentifier,
 *     trustedSubjects SEQUENCE OF TrustedSubject OPTIONAL,
 *     extensions [0] EXPLICIT Extensions OPTIONAL }
 *   TrustedSubject ::= SEQUENCE { subjectIdentifier OCTET STRING,
 *     subjectAttributes SET OF Attribute OPTIONAL }
 *
 * A member's hash is in its SpcIndirectDataContent attribute, the same
 * structure an embedded Authenticode signature uses.
 */
#include "wgt/wgt_catalog.h"
#include "wgt/wgt_der.h"
#include "wgt_sig_int.h"

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

#define OID_IS(e, o) wgt_der_oid_is((e), (o), sizeof(o))

/* OBJECT IDENTIFIER contents octets, all under 1.3.6.1.4.1.311 (Microsoft). */
static const uint8_t oid_ctl[] = { /* .10.1 szOID_CTL */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01 };
static const uint8_t oid_catalog_list[] = { /* .12.1.1 szOID_CATALOG_LIST */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x01 };
static const uint8_t oid_member_v1[] = { /* .12.1.2 szOID_CATALOG_LIST_MEMBER */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x02 };
static const uint8_t oid_member_v2[] = { /* .12.1.3 szOID_CATALOG_LIST_MEMBER2 */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x03 };
static const uint8_t oid_spc_indirect_data[] = { /* .2.1.4 SPC_INDIRECT_DATA_OBJID */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };
static const uint8_t oid_spc_pe_image[] = { /* .2.1.15 SPC_PE_IMAGE_DATA_OBJID */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F };
static const uint8_t oid_spc_flat[] = { /* .2.1.25 SPC_CAB_DATA_OBJID, used for flat files */
    0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x19 };

static bool is_time(wgt_span in)
{
    return wgt_der_peek(in, WGT_DER_UTC_TIME) || wgt_der_peek(in, WGT_DER_GENERALIZED_TIME);
}

/*
 * SpcIndirectDataContent ::= SEQUENCE { data SEQUENCE { type OID, value
 *   ANY OPTIONAL }, messageDigest DigestInfo }, the single value in values.
 */
static wgt_status parse_indirect(wgt_span values, wgt_cat_member *m)
{
    wgt_der_elem e, type;
    wgt_span body, t;

    CHECK(wgt_der_expect(&values, WGT_DER_SEQUENCE, &e));
    if (values.len != 0)
        return WGT_E_MALFORMED;
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &e));
    t = e.value;
    CHECK(wgt_der_expect(&t, WGT_DER_OID, &type));
    m->kind = OID_IS(&type, oid_spc_pe_image) ? WGT_CAT_M_PE
              : OID_IS(&type, oid_spc_flat)   ? WGT_CAT_M_FLAT
                                              : WGT_CAT_M_OTHER;
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &e)); /* DigestInfo */
    if (body.len != 0)
        return WGT_E_MALFORMED;
    t = e.value;
    CHECK(wgt_sig_digest_alg(&t, &m->alg));
    CHECK(wgt_der_expect(&t, WGT_DER_OCTET_STRING, &e));
    if (t.len != 0)
        return WGT_E_MALFORMED;
    m->digest = e.value;
    if (m->alg != WGT_HASH_NONE && m->digest.len != wgt_hash_size(m->alg))
        return WGT_E_MALFORMED;
    return WGT_OK;
}

wgt_status wgt_catalog_next(wgt_span *list, wgt_cat_member *m)
{
    wgt_der_elem e, type, values;
    wgt_span body, attrs, a;

    if (list == NULL || m == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(m, 0, sizeof *m);
    if (list->len == 0)
        return WGT_E_NOT_FOUND;
    CHECK(wgt_der_expect(list, WGT_DER_SEQUENCE, &e));
    body = e.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &e));
    m->tag = e.value;
    attrs = wgt_span_make(NULL, 0);
    if (body.len != 0) {
        CHECK(wgt_der_expect(&body, WGT_DER_SET, &e));
        attrs = e.value;
    }
    if (body.len != 0)
        return WGT_E_MALFORMED;
    /* Attribute ::= SEQUENCE { type OID, values SET OF ANY } */
    while (attrs.len != 0) {
        CHECK(wgt_der_expect(&attrs, WGT_DER_SEQUENCE, &e));
        a = e.value;
        CHECK(wgt_der_expect(&a, WGT_DER_OID, &type));
        CHECK(wgt_der_expect(&a, WGT_DER_SET, &values));
        if (a.len != 0)
            return WGT_E_MALFORMED;
        if (!OID_IS(&type, oid_spc_indirect_data))
            continue; /* names, member info, and other attributes */
        if (m->kind != WGT_CAT_M_NONE)
            return WGT_E_MALFORMED; /* two hashes for one member */
        CHECK(parse_indirect(values.value, m));
    }
    return WGT_OK;
}

wgt_status wgt_catalog_parse(wgt_span der, wgt_catalog *out)
{
    wgt_der_elem e;
    wgt_span ctl, t;
    wgt_cat_member m;
    wgt_status st;
    bool listed = false;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    CHECK(wgt_sig_content(der, oid_ctl, sizeof oid_ctl, &ctl));

    if (wgt_der_peek(ctl, WGT_DER_INTEGER))
        CHECK(wgt_der_read(&ctl, &e)); /* version */
    CHECK(wgt_der_expect(&ctl, WGT_DER_SEQUENCE, &e)); /* subjectUsage */
    t = e.value;
    while (t.len != 0) {
        CHECK(wgt_der_expect(&t, WGT_DER_OID, &e));
        if (OID_IS(&e, oid_catalog_list))
            listed = true;
    }
    if (!listed)
        return WGT_E_UNSUPPORTED; /* a trust list of certificates, say */
    if (wgt_der_peek(ctl, WGT_DER_OCTET_STRING))
        CHECK(wgt_der_read(&ctl, &e)); /* listIdentifier */
    if (wgt_der_peek(ctl, WGT_DER_INTEGER))
        CHECK(wgt_der_read(&ctl, &e)); /* sequenceNumber */
    CHECK(wgt_der_read(&ctl, &e));
    CHECK(wgt_der_time(&e, &out->this_update));
    if (is_time(ctl))
        CHECK(wgt_der_read(&ctl, &e)); /* nextUpdate */

    CHECK(wgt_der_expect(&ctl, WGT_DER_SEQUENCE, &e)); /* subjectAlgorithm */
    t = e.value;
    CHECK(wgt_der_expect(&t, WGT_DER_OID, &e));
    if (OID_IS(&e, oid_member_v1))
        out->version = WGT_CAT_V1;
    else if (OID_IS(&e, oid_member_v2))
        out->version = WGT_CAT_V2;
    else
        return WGT_E_UNSUPPORTED;

    if (wgt_der_peek(ctl, WGT_DER_SEQUENCE)) {
        CHECK(wgt_der_read(&ctl, &e));
        out->list = e.value;
    }
    if (wgt_der_peek(ctl, WGT_DER_CTX_CONS(0)))
        CHECK(wgt_der_read(&ctl, &e)); /* extensions: the catalog's own name-value pairs */
    if (ctl.len != 0)
        return WGT_E_MALFORMED;

    t = out->list;
    while ((st = wgt_catalog_next(&t, &m)) == WGT_OK) {
        if (out->members == 0xFFFFFFFFu)
            return WGT_E_UNSUPPORTED;
        out->members++;
    }
    return st == WGT_E_NOT_FOUND ? WGT_OK : st;
}

wgt_status wgt_catalog_verify(wgt_span der, const wgt_alloc *a, const wgt_ac_params *p,
                              wgt_ac_sig *out)
{
    if (out == NULL)
        return WGT_E_INVALID_ARG;
    if (a == NULL || p == NULL || p->hash == NULL ||
        (p->trust != NULL && p->trust->find_fn == NULL)) {
        wgt_memset(out, 0, sizeof *out);
        out->status = WGT_E_INVALID_ARG;
        return out->status;
    }
    return wgt_sig_check(a, p, der, oid_ctl, sizeof oid_ctl, out);
}
