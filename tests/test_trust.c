/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for what decides trust beyond the anchors: restrictions on anchors
 * as Microsoft's root program sets them, distrusted certificates,
 * certificate trust lists (authroot.stl and disallowedcert.stl formats),
 * intermediates from outside the signature, and lifetime signing. The
 * lists and images come from tests/data/make-fixtures.ps1.
 */
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_catalog.h"
#include "wgt/wgt_ctl.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"
#include "wgt/wgt_x509.h"

#define T_2100 4102444800LL

/* Purpose lists: SEQUENCE OF OBJECT IDENTIFIER. */
static const uint8_t k_server[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05,
                                    0x05, 0x07, 0x03, 0x01 };
static const uint8_t k_code[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05,
                                  0x05, 0x07, 0x03, 0x03 };
static const uint8_t k_ts[] = { 0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05,
                                0x05, 0x07, 0x03, 0x08 };
static const uint8_t k_code_ts[] = { 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
                                     0x03, 0x03, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
                                     0x03, 0x08 };
static const uint8_t k_any[] = { 0x30, 0x06, 0x06, 0x04, 0x55, 0x1D, 0x25, 0x00 };
static const uint8_t k_none[] = { 0x30, 0x00 };
static const uint8_t k_kp_code[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };

/* Subject algorithms: SHA-1, and Windows properties 4 (MD5), 15, 25, 107. */
static const uint8_t k_alg_sha1[] = { 0x2B, 0x0E, 0x03, 0x02, 0x1A };
static const uint8_t k_alg_prop4[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B, 0x04 };
static const uint8_t k_alg_prop15[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B, 0x0F };
static const uint8_t k_alg_prop25[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B, 0x19 };
static const uint8_t k_alg_prop107[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B, 0x6B };
static const uint8_t k_alg_prop999[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B,
                                         0x87, 0x67 };

static uint8_t g_buf[sizeof k_ctl_roots > sizeof k_ctl_disallowed ? sizeof k_ctl_roots
                                                                    : sizeof k_ctl_disallowed];

/* A FILETIME (8 bytes, little-endian, 100 ns since 1601) for t seconds since 1970. */
static wgt_span filetime(int64_t t, uint8_t out[8])
{
    uint64_t ft = ((uint64_t)t + 11644473600u) * 10000000u;
    int i;

    for (i = 0; i < 8; i++, ft >>= 8)
        out[i] = (uint8_t)ft;
    return wgt_span_make(out, 8);
}

static void test_policy_set(void)
{
    static const uint8_t trailing[] = { 0x30, 0x00, 0x00 };
    static const uint8_t not_oid[] = { 0x30, 0x03, 0x02, 0x01, 0x01 };
    static const uint8_t zero[8] = { 0 };
    static const uint8_t short_ft[4] = { 1, 2, 3, 4 };
    wgt_trust_policy p, q;
    uint8_t ft[8];

    memset(&p, 0, sizeof p);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_ENHKEY_USAGE, wgt_span_make(k_code, sizeof k_code)) ==
              WGT_OK);
    WGT_CHECK_EQ(p.flags, WGT_TP_PURPOSES);
    WGT_CHECK(p.purposes.p == k_code && p.purposes.len == sizeof k_code);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_DISALLOWED_FILETIME, filetime(FX_TS_TIME, ft)) ==
              WGT_OK);
    WGT_CHECK_EQ(p.flags, WGT_TP_PURPOSES | WGT_TP_DISABLED);
    WGT_CHECK_EQ(p.disabled, FX_TS_TIME);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_NOT_BEFORE_FILETIME, filetime(0, ft)) == WGT_OK);
    WGT_CHECK_EQ(p.not_before, 0); /* 1970 exactly */
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_DISALLOWED_ENHKEY_USAGE,
                                   wgt_span_make(k_ts, sizeof k_ts)) == WGT_OK);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_NOT_BEFORE_ENHKEY_USAGE,
                                   wgt_span_make(k_none, sizeof k_none)) == WGT_OK);
    WGT_CHECK_EQ(p.disabled_purposes.len, sizeof k_ts);
    WGT_CHECK_EQ(p.not_before_purposes.len, sizeof k_none);
    WGT_CHECK_EQ(p.flags, WGT_TP_PURPOSES | WGT_TP_DISABLED | WGT_TP_NOT_BEFORE);

    /* Empty and zero FILETIMEs set nothing, as Windows leaves some. */
    memset(&q, 0, sizeof q);
    WGT_CHECK(wgt_trust_policy_set(&q, WGT_PROP_DISALLOWED_FILETIME, wgt_span_make(zero, 8)) ==
              WGT_OK);
    WGT_CHECK(wgt_trust_policy_set(&q, WGT_PROP_NOT_BEFORE_FILETIME, wgt_span_make(NULL, 0)) ==
              WGT_OK);
    WGT_CHECK_EQ(q.flags, 0);
    /* Other properties are ignored. */
    WGT_CHECK(wgt_trust_policy_set(&q, 11, wgt_span_make(short_ft, sizeof short_ft)) == WGT_OK);
    WGT_CHECK_EQ(q.flags, 0);

    /* Bad values fail and change nothing. */
    q = p;
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_NOT_BEFORE_FILETIME,
                                   wgt_span_make(short_ft, sizeof short_ft)) == WGT_E_MALFORMED);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(trailing, sizeof trailing)) == WGT_E_MALFORMED);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(not_oid, sizeof not_oid)) == WGT_E_MALFORMED);
    WGT_CHECK(wgt_trust_policy_set(&p, WGT_PROP_ENHKEY_USAGE, wgt_span_make(NULL, 0)) ==
              WGT_E_MALFORMED);
    WGT_CHECK(memcmp(&p, &q, sizeof p) == 0);
    WGT_CHECK(wgt_trust_policy_set(NULL, WGT_PROP_ENHKEY_USAGE, wgt_span_make(k_code, sizeof k_code)) ==
              WGT_E_INVALID_ARG);

    /* Purpose lists: a listed purpose, anyExtendedKeyUsage, and none. */
    WGT_CHECK(wgt_trust_purposes_have(wgt_span_make(k_code, sizeof k_code), k_kp_code,
                                      sizeof k_kp_code));
    WGT_CHECK(!wgt_trust_purposes_have(wgt_span_make(k_server, sizeof k_server), k_kp_code,
                                       sizeof k_kp_code));
    WGT_CHECK(wgt_trust_purposes_have(wgt_span_make(k_any, sizeof k_any), k_kp_code,
                                      sizeof k_kp_code));
    WGT_CHECK(!wgt_trust_purposes_have(wgt_span_make(k_none, sizeof k_none), k_kp_code,
                                       sizeof k_kp_code));
    WGT_CHECK(!wgt_trust_purposes_have(wgt_span_make(not_oid, sizeof not_oid), k_kp_code,
                                       sizeof k_kp_code));
}

/* ---- Policies in chains -------------------------------------------------- */

/*
 * A store over k_cert_root (and k_cert_old_root after pstore_init2), each
 * with a policy, and an optional distrusted certificate.
 */
typedef struct pstore {
    wgt_span certs[2], subjects[2];
    wgt_trust_policy pol[2];
    wgt_trust_list list;
    const uint8_t *bad;
    size_t bad_len;
    unsigned distrust_calls;
} pstore;

static bool pstore_distrust(void *ctx, wgt_span cert)
{
    pstore *s = (pstore *)ctx;

    s->distrust_calls++;
    return s->bad != NULL && cert.len == s->bad_len && memcmp(cert.p, s->bad, cert.len) == 0;
}

static wgt_status pstore_find(void *ctx, wgt_span subject, size_t index, wgt_span *cert)
{
    pstore *s = (pstore *)ctx;
    return s->list.store.find_fn(s->list.store.ctx, subject, index, cert);
}

static wgt_status pstore_policy(void *ctx, wgt_span cert, wgt_trust_policy *out)
{
    pstore *s = (pstore *)ctx;

    if (s->list.store.policy_fn == NULL)
        return WGT_E_NOT_FOUND;
    return s->list.store.policy_fn(s->list.store.ctx, cert, out);
}

static wgt_trust_store g_store;

static const wgt_trust_store *pstore_init(pstore *s)
{
    size_t bad;

    memset(s, 0, sizeof *s);
    s->certs[0] = wgt_span_make(k_cert_root, sizeof k_cert_root);
    wgt_trust_list_init(&s->list, s->certs, s->subjects, 1, &bad);
    wgt_trust_list_set_policies(&s->list, s->pol);
    memset(&g_store, 0, sizeof g_store);
    g_store.ctx = s;
    g_store.find_fn = pstore_find;
    g_store.policy_fn = pstore_policy;
    g_store.distrust_fn = pstore_distrust;
    return &g_store;
}

static const wgt_trust_store *pstore_init2(pstore *s)
{
    const wgt_trust_store *ts = pstore_init(s);
    size_t bad;

    s->certs[1] = wgt_span_make(k_cert_old_root, sizeof k_cert_old_root);
    wgt_trust_list_init(&s->list, s->certs, s->subjects, 2, &bad);
    wgt_trust_list_set_policies(&s->list, s->pol);
    return ts;
}

static wgt_status check_img(const uint8_t *img, size_t n, int64_t now, const wgt_trust_store *ts,
                            const wgt_trust_store *more, wgt_authenticode *ac)
{
    wgt_mem_reader m;
    wgt_ac_params p;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = now;
    p.trust = ts;
    p.intermediates = more;
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    return wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, ac);
}

static void test_policy_chains(void)
{
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0];
    const wgt_ac_signer *r = &g->signer, *tsa = &g->ts.tsa;
    const uint8_t *img = k_pe_ts_nested;
    const size_t n = sizeof k_pe_ts_nested;
    const wgt_trust_store *ts;
    pstore s;
    uint8_t ft[8], ft2[8];

    /* Unrestricted: as with a plain list, and every certificate is offered to distrust_fn. */
    ts = pstore_init(&s);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK(r->flags & WGT_AC_S_TRUSTED);
    WGT_CHECK_EQ(r->distrust, 0);
    WGT_CHECK(g->ts.flags & WGT_AC_TS_VERIFIED);
    WGT_CHECK(s.distrust_calls >= 5); /* leaf, intermediate, root; authority, root */

    /* Purposes: the signer needs code signing, the timestamp's authority time stamping. */
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_server, sizeof k_server)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_DISTRUSTED);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_PURPOSE);
    WGT_CHECK_EQ(r->flags & WGT_AC_S_TRUSTED, 0);
    WGT_CHECK(r->flags & WGT_AC_S_CHAIN_OK);
    WGT_CHECK(r->root_name_len != 0);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_PURPOSE);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_code, sizeof k_code)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_PURPOSE);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_code_ts, sizeof k_code_ts)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK);
    WGT_CHECK(g->ts.flags & WGT_AC_TS_VERIFIED);
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_any, sizeof k_any)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);

    /* Disabled after the timestamp: signatures made before still count. */
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_DISALLOWED_FILETIME,
                                   filetime(FX_TS_TIME + 1, ft)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK);
    WGT_CHECK(g->flags & WGT_AC_TIME_FROM_TS);
    /*
     * Disabled at the timestamp's time, for every purpose: the authority is
     * distrusted too, so the timestamp does not count and the signer is
     * judged in 2100, when the anchor is disabled and its chain expired.
     */
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_DISALLOWED_FILETIME,
                                   filetime(FX_TS_TIME, ft)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_DISABLED);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    WGT_CHECK_EQ(g->flags & WGT_AC_TIME_FROM_TS, 0);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_DISABLED);
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED);
    /* Disabled only for time stamping: the authority, not the signer. */
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_DISALLOWED_ENHKEY_USAGE,
                                   wgt_span_make(k_ts, sizeof k_ts)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_DISABLED);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    /* Disabled for server authentication: neither. */
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_DISALLOWED_ENHKEY_USAGE,
                                   wgt_span_make(k_server, sizeof k_server)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK);
    /* Disabled for code signing: the signer, not the authority. */
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_DISALLOWED_ENHKEY_USAGE,
                                   wgt_span_make(k_code, sizeof k_code)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_DISABLED);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK);
    WGT_CHECK(g->flags & WGT_AC_TIME_FROM_TS);

    /* Not before: the certificates were issued at FX_CERT_NOT_BEFORE. */
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_NOT_BEFORE_FILETIME,
                                   filetime(FX_CERT_NOT_BEFORE + 1, ft)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK);
    ts = pstore_init(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_NOT_BEFORE_FILETIME,
                                   filetime(FX_CERT_NOT_BEFORE, ft2)) == WGT_OK);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_NOT_BEFORE_ENHKEY_USAGE,
                                   wgt_span_make(k_code, sizeof k_code)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_NOT_BEFORE);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK); /* the rule is for code signing only */
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_NOT_BEFORE_ENHKEY_USAGE,
                                   wgt_span_make(k_server, sizeof k_server)) == WGT_OK);
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);

    /* A distrusted certificate anywhere in the chain, the anchor included. */
    ts = pstore_init(&s);
    s.bad = k_cert_inter;
    s.bad_len = sizeof k_cert_inter;
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_DISTRUSTED);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_DISALLOWED);
    WGT_CHECK_EQ(tsa->trust_status, WGT_OK); /* its chain skips the intermediate */
    ts = pstore_init(&s);
    s.bad = k_cert_root;
    s.bad_len = sizeof k_cert_root;
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_DISALLOWED);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_DISALLOWED);
    /* Even where no anchor is reached. */
    ts = pstore_init(&s);
    s.certs[0] = wgt_span_make(k_cert_old_root, sizeof k_cert_old_root);
    wgt_trust_list_init(&s.list, s.certs, s.subjects, 1, NULL);
    s.bad = k_cert_inter;
    s.bad_len = sizeof k_cert_inter;
    WGT_CHECK(check_img(img, n, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_DISTRUSTED);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_DISALLOWED);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* ---- Extended key usage, other paths, and RSA-PSS ------------------------ */

static void test_usage_paths(void)
{
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0];
    const wgt_ac_signer *r = &g->signer, *tsa = &g->ts.tsa;
    const wgt_trust_store *ts;
    pstore s;

    /* An intermediate whose extended key usage leaves out code signing. */
    ts = pstore_init(&s);
    WGT_CHECK(check_img(k_pe_eku_inter, sizeof k_pe_eku_inter, FX_TS_TIME, ts, NULL, &ac) ==
              WGT_OK);
    WGT_CHECK_EQ(r->status, WGT_OK);
    WGT_CHECK(r->flags & WGT_AC_S_CHAIN_OK);
    WGT_CHECK(r->flags & WGT_AC_S_EKU); /* the signer's own certificate is fine */
    WGT_CHECK_EQ(r->trust_status, WGT_E_DISTRUSTED);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_USAGE);
    WGT_CHECK_EQ(r->chain_len, 3);

    /* A timestamp's authority under an intermediate for code signing only. */
    ts = pstore_init(&s);
    WGT_CHECK(check_img(k_pe_ts_usage, sizeof k_pe_ts_usage, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->ts.kind, WGT_AC_TS_RFC3161);
    WGT_CHECK(tsa->flags & WGT_AC_S_SIG_OK);
    WGT_CHECK(tsa->flags & WGT_AC_S_EKU);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_USAGE);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED); /* judged in 2100 */

    /*
     * Another path: the root is not trusted for code signing, but the
     * signature carries a cross-certificate for its key from the old root,
     * which is. As Windows does with Certum Trusted Network CA 2.
     */
    ts = pstore_init2(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_server, sizeof k_server)) == WGT_OK);
    WGT_CHECK(check_img(k_pe_cross_valid, sizeof k_pe_cross_valid, FX_TS_TIME, ts, NULL, &ac) ==
              WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(r->distrust, 0);
    WGT_CHECK_EQ(r->chain_len, 4); /* leaf, intermediate, cross-certificate, old root */
    WGT_CHECK(r->root_name_len >= 15 && memcmp(r->root_name, "SystemInfo Old ", 15) == 0);
    WGT_CHECK_EQ(r->time_status, WGT_OK);
    /* When the old root is restricted too, the first path's reason stands. */
    WGT_CHECK(wgt_trust_policy_set(&s.pol[1], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_server, sizeof k_server)) == WGT_OK);
    WGT_CHECK(check_img(k_pe_cross_valid, sizeof k_pe_cross_valid, FX_TS_TIME, ts, NULL, &ac) ==
              WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_DISTRUSTED);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_PURPOSE);
    WGT_CHECK_EQ(r->chain_len, 3);
    /* Without the cross-certificate there is no other path. */
    ts = pstore_init2(&s);
    WGT_CHECK(wgt_trust_policy_set(&s.pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_server, sizeof k_server)) == WGT_OK);
    WGT_CHECK(check_img(k_pe_rsa_chain, sizeof k_pe_rsa_chain, FX_TS_TIME, ts, NULL, &ac) ==
              WGT_OK);
    WGT_CHECK_EQ(r->distrust, WGT_AC_D_PURPOSE);

    /* RSA-PSS for the signer and for the leaf certificate. */
    ts = pstore_init(&s);
    WGT_CHECK(check_img(k_pe_pss, sizeof k_pe_pss, FX_TS_TIME, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->status, WGT_OK);
    WGT_CHECK(g->flags & WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(r->status, WGT_OK);
    WGT_CHECK(r->flags & WGT_AC_S_PSS);
    WGT_CHECK(r->flags & WGT_AC_S_CHAIN_OK);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(r->key, WGT_KEY_RSA);
    WGT_CHECK(g->flags & WGT_AC_DIGEST_OK);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* ---- Intermediates and lifetime signing ---------------------------------- */

static void test_intermediates(void)
{
    static wgt_authenticode ac;
    const wgt_ac_signer *r = &ac.sig[0].signer;
    wgt_span certs[2], subjects[2], ca[2], ca_subjects[2];
    wgt_trust_list trust, more;
    wgt_trust_store broken;
    wgt_mem_reader m;
    wgt_ac_params p;

    certs[0] = wgt_span_make(k_cert_root, sizeof k_cert_root);
    wgt_trust_list_init(&trust, certs, subjects, 1, NULL);
    ca[0] = wgt_span_make(k_cert_old_root, sizeof k_cert_old_root); /* not an issuer */
    ca[1] = wgt_span_make(k_cert_inter, sizeof k_cert_inter);
    wgt_trust_list_init(&more, ca, ca_subjects, 2, NULL);

    /* Only the leaf is carried: the chain stops at it. */
    WGT_CHECK(check_img(k_pe_leaf_only, sizeof k_pe_leaf_only, FX_TS_TIME, &trust.store, NULL,
                        &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.sig[0].certs, 1);
    WGT_CHECK(r->flags & WGT_AC_S_SIG_OK);
    WGT_CHECK_EQ(r->chain_len, 1);
    WGT_CHECK_EQ(r->trust_status, WGT_E_NOT_FOUND);
    /* With the intermediate offered from outside, it reaches the root. */
    WGT_CHECK(check_img(k_pe_leaf_only, sizeof k_pe_leaf_only, FX_TS_TIME, &trust.store,
                        &more.store, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK(r->flags & WGT_AC_S_VALID);
    /* Offered intermediates are not anchors: without one, no trust. */
    WGT_CHECK(check_img(k_pe_leaf_only, sizeof k_pe_leaf_only, FX_TS_TIME, NULL, &more.store,
                        &ac) == WGT_OK);
    WGT_CHECK_EQ(r->chain_len, 2);
    WGT_CHECK_EQ(r->trust_status, WGT_E_UNSUPPORTED);
    /* Carried certificates are used as before. */
    WGT_CHECK(check_img(k_pe_rsa_chain, sizeof k_pe_rsa_chain, FX_TS_TIME, &trust.store,
                        &more.store, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);

    /* A store without find_fn is refused. */
    memset(&broken, 0, sizeof broken);
    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.intermediates = &broken;
    wgt_mem_reader_init(&m, wgt_span_make(k_pe_rsa_chain, sizeof k_pe_rsa_chain));
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_lifetime(void)
{
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0];
    wgt_span certs[1], subjects[1];
    wgt_trust_list trust;

    certs[0] = wgt_span_make(k_cert_root, sizeof k_cert_root);
    wgt_trust_list_init(&trust, certs, subjects, 1, NULL);

    /* The timestamp verifies, but validity is judged now. */
    WGT_CHECK(check_img(k_pe_lifetime, sizeof k_pe_lifetime, T_2100, &trust.store, NULL, &ac) ==
              WGT_OK);
    WGT_CHECK(g->ts.flags & WGT_AC_TS_VERIFIED);
    WGT_CHECK(g->flags & WGT_AC_LIFETIME);
    WGT_CHECK_EQ(g->flags & WGT_AC_TIME_FROM_TS, 0);
    WGT_CHECK_EQ(g->signer.time_status, WGT_E_EXPIRED);
    WGT_CHECK(g->signer.flags & WGT_AC_S_EKU);
    WGT_CHECK(check_img(k_pe_lifetime, sizeof k_pe_lifetime, FX_TS_TIME, &trust.store, NULL,
                        &ac) == WGT_OK);
    WGT_CHECK(g->flags & WGT_AC_LIFETIME);
    WGT_CHECK_EQ(g->signer.time_status, WGT_OK);
    WGT_CHECK_EQ(g->signer.trust_status, WGT_OK);

    /* An ordinary signer with a timestamp is judged at the timestamp. */
    WGT_CHECK(check_img(k_pe_ts_nested, sizeof k_pe_ts_nested, T_2100, &trust.store, NULL, &ac) ==
              WGT_OK);
    WGT_CHECK_EQ(g->flags & WGT_AC_LIFETIME, 0);
    WGT_CHECK(g->flags & WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(g->signer.time_status, WGT_OK);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* ---- Certificate trust lists -------------------------------------------- */

static void test_ctl_parse(void)
{
    static const uint8_t prop_prefix[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x0B };
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    uint8_t id[WGT_HASH_MAX_SIZE], want[WGT_HASH_MAX_SIZE];
    wgt_span der = wgt_span_make(k_ctl_roots, sizeof k_ctl_roots), t, attrs, type, values;
    wgt_trust_policy pol;
    wgt_ctl_entry e;
    wgt_catalog cat;
    wgt_x509 x;
    wgt_ctl c;
    size_t n, k;
    unsigned names;

    WGT_CHECK(wgt_ctl_parse(der, &c) == WGT_OK);
    WGT_CHECK_EQ(c.kind, WGT_CTL_ROOTS);
    WGT_CHECK_EQ(c.entries, 3);
    WGT_CHECK_EQ(c.this_update, FX_TS_TIME);
    WGT_CHECK(!c.has_next_update);
    WGT_CHECK(c.subject_alg.len == sizeof k_alg_sha1 &&
              memcmp(c.subject_alg.p, k_alg_sha1, sizeof k_alg_sha1) == 0);
    WGT_CHECK(c.list_id.len != 0);
    WGT_CHECK(wgt_catalog_parse(der, &cat) == WGT_E_UNSUPPORTED); /* not a catalog */

    /* The first entry is k_cert_root by SHA-1, with its restrictions. */
    t = c.list;
    WGT_CHECK(wgt_ctl_next(&t, &e) == WGT_OK);
    WGT_CHECK(wgt_ctl_cert_id(c.subject_alg, wgt_span_make(k_cert_root, sizeof k_cert_root), hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_OK);
    WGT_CHECK(n == 20 && e.id.len == 20 && memcmp(e.id.p, id, 20) == 0);
    names = 0;
    attrs = e.attrs;
    while (wgt_ctl_next_attr(&attrs, &type, &values) == WGT_OK)
        if (type.len == sizeof prop_prefix + 1 && memcmp(type.p, prop_prefix, sizeof prop_prefix) == 0 &&
            type.p[sizeof prop_prefix] == 11)
            names++;
    WGT_CHECK_EQ(names, 1);
    WGT_CHECK(wgt_ctl_root_policy(e.attrs, &pol) == WGT_OK);
    WGT_CHECK_EQ(pol.flags, WGT_TP_PURPOSES | WGT_TP_NOT_BEFORE); /* the zero disable time is not one */
    WGT_CHECK(wgt_trust_purposes_have(pol.purposes, k_kp_code, sizeof k_kp_code));
    WGT_CHECK_EQ(pol.not_before, FX_CTL_NOT_BEFORE);
    WGT_CHECK(wgt_trust_purposes_have(pol.not_before_purposes, k_kp_code, sizeof k_kp_code));
    WGT_CHECK_EQ(pol.disabled_purposes.len, 0);

    /* The second, k_cert_old_root, disabled for time stamping. */
    WGT_CHECK(wgt_ctl_next(&t, &e) == WGT_OK);
    WGT_CHECK(wgt_ctl_cert_id(c.subject_alg, wgt_span_make(k_cert_old_root, sizeof k_cert_old_root),
                              hp, &wgt_test_heap, id, sizeof id, &n) == WGT_OK);
    WGT_CHECK(e.id.len == n && memcmp(e.id.p, id, n) == 0);
    WGT_CHECK(wgt_ctl_root_policy(e.attrs, &pol) == WGT_OK);
    WGT_CHECK_EQ(pol.flags, WGT_TP_DISABLED);
    WGT_CHECK_EQ(pol.disabled, FX_CTL_DISABLED);
    WGT_CHECK(pol.disabled_purposes.len != 0);
    WGT_CHECK(!wgt_trust_purposes_have(pol.disabled_purposes, k_kp_code, sizeof k_kp_code));

    /* The third has no attributes, and there is no fourth. */
    WGT_CHECK(wgt_ctl_next(&t, &e) == WGT_OK);
    WGT_CHECK_EQ(e.id.len, 20);
    WGT_CHECK_EQ(e.attrs.len, 0);
    WGT_CHECK(wgt_ctl_root_policy(e.attrs, &pol) == WGT_OK);
    WGT_CHECK_EQ(pol.flags, 0);
    WGT_CHECK(wgt_ctl_next(&t, &e) == WGT_E_NOT_FOUND);

    /* The disallowed list names k_cert_inter by its signature hash. */
    der = wgt_span_make(k_ctl_disallowed, sizeof k_ctl_disallowed);
    WGT_CHECK(wgt_ctl_parse(der, &c) == WGT_OK);
    WGT_CHECK_EQ(c.kind, WGT_CTL_DISALLOWED);
    WGT_CHECK_EQ(c.entries, 2);
    WGT_CHECK(c.subject_alg.len == sizeof k_alg_prop15 &&
              memcmp(c.subject_alg.p, k_alg_prop15, sizeof k_alg_prop15) == 0);
    WGT_CHECK(wgt_ctl_cert_id(c.subject_alg, wgt_span_make(k_cert_inter, sizeof k_cert_inter), hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_OK);
    WGT_CHECK(n == sizeof k_cert_inter_sig_hash && memcmp(id, k_cert_inter_sig_hash, n) == 0);
    t = c.list;
    WGT_CHECK(wgt_ctl_next(&t, &e) == WGT_OK);
    WGT_CHECK_EQ(e.id.len, 16);
    WGT_CHECK(wgt_ctl_next(&t, &e) == WGT_OK);
    WGT_CHECK(e.id.len == n && memcmp(e.id.p, id, n) == 0);

    /* The other identifiers: against Windows' own properties, or plain hashes. */
    der = wgt_span_make(k_cert_inter, sizeof k_cert_inter);
    WGT_CHECK(wgt_ctl_cert_id(wgt_span_make(k_alg_prop25, sizeof k_alg_prop25), der, hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_OK);
    WGT_CHECK(n == sizeof k_cert_inter_key_md5 && memcmp(id, k_cert_inter_key_md5, n) == 0);
    WGT_CHECK(wgt_ctl_cert_id(wgt_span_make(k_alg_prop4, sizeof k_alg_prop4), der, hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_OK);
    WGT_CHECK(wgt_hash_span(hp, &wgt_test_heap, WGT_HASH_MD5, der, want, sizeof want) == WGT_OK);
    WGT_CHECK(n == 16 && memcmp(id, want, 16) == 0);
    WGT_CHECK(wgt_ctl_cert_id(wgt_span_make(k_alg_prop107, sizeof k_alg_prop107), der, hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_OK);
    WGT_CHECK(wgt_hash_span(hp, &wgt_test_heap, WGT_HASH_SHA256, der, want, sizeof want) == WGT_OK);
    WGT_CHECK(n == 32 && memcmp(id, want, 32) == 0);
    t = der;
    WGT_CHECK(wgt_x509_parse(&t, &x) == WGT_OK);
    WGT_CHECK(wgt_ctl_cert_id(wgt_span_make(k_alg_prop999, sizeof k_alg_prop999), der, hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_E_UNSUPPORTED);
    WGT_CHECK(wgt_ctl_cert_id(wgt_span_make(k_alg_sha1, sizeof k_alg_sha1), der, hp,
                              &wgt_test_heap, id, 19, &n) == WGT_E_BUFFER_TOO_SMALL);
    WGT_CHECK(wgt_ctl_cert_id(wgt_span_make(k_alg_sha1, sizeof k_alg_sha1),
                              wgt_span_make(k_cert_inter, sizeof k_cert_inter - 1), hp,
                              &wgt_test_heap, id, sizeof id, &n) == WGT_E_MALFORMED);

    /* Catalogs are CTLs too. */
    WGT_CHECK(wgt_ctl_parse(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &c) == WGT_OK);
    WGT_CHECK_EQ(c.kind, WGT_CTL_CATALOG);
    WGT_CHECK(wgt_catalog_parse(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &cat) == WGT_OK);
    WGT_CHECK_EQ(c.entries, cat.members);

    /* Damaged lists: every truncation fails cleanly; so do flipped bytes. */
    for (k = 0; k < sizeof k_ctl_roots; k += 7)
        WGT_CHECK(wgt_ctl_parse(wgt_span_make(k_ctl_roots, k), &c) != WGT_OK);
    for (k = 0; k < sizeof k_ctl_roots; k += 3) {
        memcpy(g_buf, k_ctl_roots, sizeof k_ctl_roots);
        g_buf[k] ^= 0x80;
        if (wgt_ctl_parse(wgt_span_make(g_buf, sizeof k_ctl_roots), &c) == WGT_OK) {
            t = c.list;
            while (wgt_ctl_next(&t, &e) == WGT_OK)
                (void)wgt_ctl_root_policy(e.attrs, &pol);
        }
    }
    WGT_CHECK(wgt_ctl_parse(der, NULL) == WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_ctl_verify(void)
{
    static wgt_ac_sig sig;
    wgt_span certs[1], subjects[1];
    wgt_trust_policy pol[1];
    wgt_trust_list trust;
    wgt_ac_params p;

    certs[0] = wgt_span_make(k_cert_root, sizeof k_cert_root);
    wgt_trust_list_init(&trust, certs, subjects, 1, NULL);
    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = FX_TS_TIME;
    p.trust = &trust.store;

    WGT_CHECK(wgt_ctl_verify(wgt_span_make(k_ctl_roots, sizeof k_ctl_roots), &wgt_test_heap, &p,
                             &sig) == WGT_OK);
    WGT_CHECK(sig.flags & WGT_AC_CONTENT_OK);
    WGT_CHECK(sig.signer.flags & WGT_AC_S_SIG_OK);
    WGT_CHECK_EQ(sig.signer.trust_status, WGT_OK);
    WGT_CHECK_EQ(sig.ts.status, WGT_E_NOT_FOUND);
    WGT_CHECK(wgt_ctl_verify(wgt_span_make(k_ctl_disallowed, sizeof k_ctl_disallowed),
                             &wgt_test_heap, &p, &sig) == WGT_OK);
    WGT_CHECK(sig.flags & WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(sig.signer.trust_status, WGT_OK);

    /* Lists are judged for root list signing, catalogs for code signing. */
    memset(pol, 0, sizeof pol);
    WGT_CHECK(wgt_trust_policy_set(&pol[0], WGT_PROP_ENHKEY_USAGE,
                                   wgt_span_make(k_code, sizeof k_code)) == WGT_OK);
    wgt_trust_list_set_policies(&trust, pol);
    WGT_CHECK(wgt_ctl_verify(wgt_span_make(k_ctl_roots, sizeof k_ctl_roots), &wgt_test_heap, &p,
                             &sig) == WGT_OK);
    WGT_CHECK_EQ(sig.signer.distrust, WGT_AC_D_PURPOSE);
    p.now = FX_TS_TIME + 86400;
    WGT_CHECK(wgt_ctl_verify(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &wgt_test_heap, &p, &sig) ==
              WGT_OK);
    WGT_CHECK_EQ(sig.signer.trust_status, WGT_OK);

    /* A changed entry breaks the signature over the list. */
    memcpy(g_buf, k_ctl_disallowed, sizeof k_ctl_disallowed);
    g_buf[sizeof k_ctl_disallowed / 4] ^= 1;
    if (wgt_ctl_verify(wgt_span_make(g_buf, sizeof k_ctl_disallowed), &wgt_test_heap, &p, &sig) ==
        WGT_OK)
        WGT_CHECK((sig.flags & WGT_AC_CONTENT_OK) == 0 || (sig.signer.flags & WGT_AC_S_SIG_OK) == 0);
    WGT_CHECK(wgt_ctl_verify(wgt_span_make(k_ctl_roots, sizeof k_ctl_roots), &wgt_test_heap, NULL,
                             &sig) == WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

void test_policy(void)
{
    test_policy_set();
    test_policy_chains();
    test_usage_paths();
    test_intermediates();
    test_lifetime();
    test_ctl_parse();
    test_ctl_verify();
}
