/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_catalog.c - Windows catalog files: a certificate trust list
 * (wgt_ctl.h) of file hashes, as makecat writes them.
 *
 * A member's hash is in its SpcIndirectDataContent attribute, the same
 * structure an embedded Authenticode signature uses.
 */
#include "wgt/wgt_catalog.h"
#include "wgt/wgt_ctl.h"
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

static bool span_is(wgt_span s, const uint8_t *oid, size_t len)
{
    return s.len == len && wgt_memcmp(s.p, oid, len) == 0;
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
    wgt_ctl_entry e;
    wgt_span type, values;
    wgt_status st;

    if (list == NULL || m == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(m, 0, sizeof *m);
    CHECK(wgt_ctl_next(list, &e));
    m->tag = e.id;
    while ((st = wgt_ctl_next_attr(&e.attrs, &type, &values)) == WGT_OK) {
        if (!span_is(type, oid_spc_indirect_data, sizeof oid_spc_indirect_data))
            continue; /* names, member info, and other attributes */
        if (m->kind != WGT_CAT_M_NONE)
            return WGT_E_MALFORMED; /* two hashes for one member */
        CHECK(parse_indirect(values, m));
    }
    return st == WGT_E_NOT_FOUND ? WGT_OK : st;
}

wgt_status wgt_catalog_parse(wgt_span der, wgt_catalog *out)
{
    wgt_ctl ctl;
    wgt_span t;
    wgt_cat_member m;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    CHECK(wgt_ctl_parse(der, &ctl));
    if (ctl.kind != WGT_CTL_CATALOG)
        return WGT_E_UNSUPPORTED; /* a trust list of certificates, say */
    if (span_is(ctl.subject_alg, oid_member_v1, sizeof oid_member_v1))
        out->version = WGT_CAT_V1;
    else if (span_is(ctl.subject_alg, oid_member_v2, sizeof oid_member_v2))
        out->version = WGT_CAT_V2;
    else
        return WGT_E_UNSUPPORTED;
    out->this_update = ctl.this_update;
    out->list = ctl.list;

    t = out->list;
    while ((st = wgt_catalog_next(&t, &m)) == WGT_OK)
        out->members++; /* at most ctl.entries */
    return st == WGT_E_NOT_FOUND ? WGT_OK : st;
}

wgt_status wgt_catalog_verify(wgt_span der, const wgt_alloc *a, const wgt_ac_params *p,
                              wgt_ac_sig *out)
{
    return wgt_ctl_verify(der, a, p, out);
}
