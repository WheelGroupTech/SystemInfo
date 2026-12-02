/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for certificate revocation lists: parsing, scope, the issuer's
 * signature, judging a certificate against a set of CRLs, and revocation
 * in Authenticode chains. The CRLs and images come from
 * tests/data/make-fixtures.ps1.
 */
#include <stdarg.h>
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_crl.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"
#include "wgt/wgt_x509.h"

#define T_2100 4102444800LL

#define SPAN(a) wgt_span_make((a), sizeof(a))

static void parse_cert(const uint8_t *der, size_t n, wgt_x509 *out)
{
    wgt_span in = wgt_span_make(der, n);

    WGT_CHECK(wgt_x509_parse(&in, out) == WGT_OK);
}

static void parse_crl(wgt_span der, wgt_crl *out)
{
    WGT_CHECK(wgt_crl_parse(&der, out) == WGT_OK);
    WGT_CHECK_EQ(der.len, 0);
}

static bool span_is(wgt_span s, wgt_span t)
{
    return s.len == t.len && memcmp(s.p, t.p, s.len) == 0;
}

static void test_crl_parse(void)
{
    static const uint8_t other_serial[] = { 0x00, 0x9F, 0x01 };
    static uint8_t buf[sizeof k_crl_leaf_later];
    wgt_x509 inter, leaf;
    wgt_crl c;
    wgt_crl_entry e;
    wgt_span it, in;
    size_t n;

    parse_cert(k_cert_inter, sizeof k_cert_inter, &inter);
    parse_cert(k_cert_leaf, sizeof k_cert_leaf, &leaf);

    parse_crl(SPAN(k_crl_leaf_later), &c);
    WGT_CHECK_EQ(c.version, 2);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE);
    WGT_CHECK_EQ(c.count, 2);
    WGT_CHECK_EQ(c.this_update, FX_CRL_THIS);
    WGT_CHECK_EQ(c.next_update, FX_CRL_NEXT);
    WGT_CHECK(span_is(c.issuer, inter.subject));
    WGT_CHECK(span_is(c.aki, inter.ski));
    WGT_CHECK_EQ(c.idp_names.len, 0);
    it = c.entries;
    WGT_CHECK(wgt_crl_next(&it, &e) == WGT_OK);
    WGT_CHECK(span_is(e.serial, SPAN(other_serial)));
    WGT_CHECK_EQ(e.time, FX_REV_BEFORE);
    WGT_CHECK_EQ(e.reason, WGT_CRL_REASON_NONE);
    WGT_CHECK(wgt_crl_next(&it, &e) == WGT_OK);
    WGT_CHECK(span_is(e.serial, leaf.serial));
    WGT_CHECK_EQ(e.time, FX_REV_LATER);
    WGT_CHECK_EQ(e.reason, WGT_CRL_REASON_KEY_COMPROMISE);
    WGT_CHECK(wgt_crl_next(&it, &e) == WGT_E_NOT_FOUND);
    WGT_CHECK(wgt_crl_next(&it, &e) == WGT_E_NOT_FOUND);

    memset(&e, 0, sizeof e);
    WGT_CHECK(wgt_crl_find(&c, leaf.serial, &e) == WGT_OK);
    WGT_CHECK_EQ(e.time, FX_REV_LATER);
    WGT_CHECK(wgt_crl_find(&c, inter.serial, &e) == WGT_E_NOT_FOUND);
    WGT_CHECK(wgt_crl_find(NULL, inter.serial, &e) == WGT_E_INVALID_ARG);

    parse_crl(SPAN(k_crl_inter_empty), &c);
    WGT_CHECK_EQ(c.count, 0);
    WGT_CHECK_EQ(c.entries.len, 0);
    WGT_CHECK(wgt_crl_find(&c, leaf.serial, &e) == WGT_E_NOT_FOUND);
    parse_crl(SPAN(k_crl_root), &c);
    WGT_CHECK_EQ(c.this_update, FX_CRL_THIS - 86400);
    parse_crl(SPAN(k_crl_root_tsa), &c);
    WGT_CHECK(wgt_crl_next(&c.entries, &e) == WGT_OK);
    WGT_CHECK_EQ(e.reason, WGT_CRL_REASON_HOLD);

    parse_crl(SPAN(k_crl_delta), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_DELTA);
    parse_crl(SPAN(k_crl_unknown_crit), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_UNKNOWN_CRIT);
    parse_crl(SPAN(k_crl_idp_ca), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_IDP | WGT_CRL_F_ONLY_CA);
    parse_crl(SPAN(k_crl_idp_user), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_IDP | WGT_CRL_F_ONLY_USER);
    parse_crl(SPAN(k_crl_idp_reasons), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_IDP | WGT_CRL_F_SOME_REASONS);
    parse_crl(SPAN(k_crl_idp_names), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_IDP | WGT_CRL_F_IDP_NAMES);
    WGT_CHECK(c.idp_names.len > 0);
    parse_crl(SPAN(k_crl_entry_issuer), &c);
    WGT_CHECK_EQ(c.flags, WGT_CRL_F_NEXT_UPDATE | WGT_CRL_F_INDIRECT);
    WGT_CHECK_EQ(c.count, 2);

    /* Every proper prefix fails, and so does a damaged length. */
    for (n = 0; n < sizeof k_crl_leaf_later; n++) {
        in = wgt_span_make(k_crl_leaf_later, n);
        WGT_CHECK(WGT_FAILED(wgt_crl_parse(&in, &c)));
    }
    memcpy(buf, k_crl_leaf_later, sizeof buf);
    buf[1] ^= 0x01;
    in = SPAN(buf);
    WGT_CHECK(WGT_FAILED(wgt_crl_parse(&in, &c)) || in.len != 0);
    /* A certificate is not a CRL. */
    in = SPAN(k_cert_leaf);
    WGT_CHECK(WGT_FAILED(wgt_crl_parse(&in, &c)));
    WGT_CHECK(wgt_crl_parse(NULL, &c) == WGT_E_INVALID_ARG);

    WGT_CHECK(wgt_crl_reason_name(WGT_CRL_REASON_NONE) == NULL);
    WGT_CHECK(strcmp(wgt_crl_reason_name(WGT_CRL_REASON_KEY_COMPROMISE), "key_compromise") == 0);
    WGT_CHECK(strcmp(wgt_crl_reason_name(WGT_CRL_REASON_HOLD), "certificate_hold") == 0);
    WGT_CHECK(strcmp(wgt_crl_reason_name(WGT_CRL_REASON_AA_COMPROMISE), "aa_compromise") == 0);
    WGT_CHECK(strcmp(wgt_crl_reason_name(99), "unknown") == 0);
}

static void test_crl_covers(void)
{
    wgt_x509 leaf, cdp_leaf, inter;
    wgt_crl c;

    parse_cert(k_cert_leaf, sizeof k_cert_leaf, &leaf);
    parse_cert(k_cert_cdp_leaf, sizeof k_cert_cdp_leaf, &cdp_leaf);
    parse_cert(k_cert_inter, sizeof k_cert_inter, &inter);
    WGT_CHECK(cdp_leaf.flags & WGT_X509_F_CDP);
    WGT_CHECK(cdp_leaf.cdp.len > 0);
    WGT_CHECK_EQ(leaf.flags & WGT_X509_F_CDP, 0);
    WGT_CHECK(inter.flags & WGT_X509_F_KU_CRL_SIGN);
    WGT_CHECK_EQ(leaf.flags & WGT_X509_F_KU_CRL_SIGN, 0);

    parse_crl(SPAN(k_crl_leaf_later), &c);
    WGT_CHECK(wgt_crl_covers(&c, &leaf));
    WGT_CHECK(wgt_crl_covers(&c, &cdp_leaf)); /* no distribution point: the whole CA */
    WGT_CHECK(!wgt_crl_covers(&c, &inter));   /* another issuer's certificate */
    WGT_CHECK(!wgt_crl_covers(NULL, &leaf));
    WGT_CHECK(!wgt_crl_covers(&c, NULL));
    parse_crl(SPAN(k_crl_delta), &c);
    WGT_CHECK(!wgt_crl_covers(&c, &leaf));
    parse_crl(SPAN(k_crl_unknown_crit), &c);
    WGT_CHECK(!wgt_crl_covers(&c, &leaf));
    parse_crl(SPAN(k_crl_idp_reasons), &c);
    WGT_CHECK(!wgt_crl_covers(&c, &leaf));
    parse_crl(SPAN(k_crl_entry_issuer), &c);
    WGT_CHECK(!wgt_crl_covers(&c, &leaf));
    parse_crl(SPAN(k_crl_idp_ca), &c);
    WGT_CHECK(!wgt_crl_covers(&c, &leaf));
    parse_crl(SPAN(k_crl_idp_user), &c);
    WGT_CHECK(wgt_crl_covers(&c, &leaf));
    parse_crl(SPAN(k_crl_idp_names), &c);
    WGT_CHECK(!wgt_crl_covers(&c, &leaf));
    WGT_CHECK(wgt_crl_covers(&c, &cdp_leaf));
}

static void test_crl_signed(void)
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    const wgt_pubkey_provider *kp = wgt_soft_pubkey_provider();
    wgt_x509 inter, root, no_crl_sign;
    wgt_crl c;

    parse_cert(k_cert_inter, sizeof k_cert_inter, &inter);
    parse_cert(k_cert_root, sizeof k_cert_root, &root);

    parse_crl(SPAN(k_crl_leaf_later), &c);
    WGT_CHECK(wgt_crl_check_signed(&c, &inter, hp, kp, &wgt_test_heap) == WGT_OK);
    WGT_CHECK(wgt_crl_check_signed(&c, &root, hp, kp, &wgt_test_heap) == WGT_E_NOT_FOUND);
    no_crl_sign = inter;
    no_crl_sign.flags &= ~WGT_X509_F_KU_CRL_SIGN;
    WGT_CHECK(wgt_crl_check_signed(&c, &no_crl_sign, hp, kp, &wgt_test_heap) ==
              WGT_E_DISTRUSTED);
    no_crl_sign.flags &= ~WGT_X509_F_KU;
    WGT_CHECK(wgt_crl_check_signed(&c, &no_crl_sign, hp, kp, &wgt_test_heap) == WGT_OK);
    WGT_CHECK(wgt_crl_check_signed(&c, &inter, NULL, kp, &wgt_test_heap) == WGT_E_INVALID_ARG);

    parse_crl(SPAN(k_crl_root_tsa), &c);
    WGT_CHECK(wgt_crl_check_signed(&c, &root, hp, kp, &wgt_test_heap) == WGT_OK);
    parse_crl(SPAN(k_crl_bad_sig), &c);
    WGT_CHECK(wgt_crl_check_signed(&c, &inter, hp, kp, &wgt_test_heap) == WGT_E_BAD_SIGNATURE);
    parse_crl(SPAN(k_crl_other_key), &c);
    WGT_CHECK(wgt_crl_check_signed(&c, &inter, hp, kp, &wgt_test_heap) == WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* wgt_crl_status of cert, issued by issuer, against crls[0..n). */
static wgt_rev_info status_of(const wgt_span *crls, size_t n, const uint8_t *cert, size_t cert_len,
                              const uint8_t *issuer, size_t issuer_len)
{
    wgt_x509 c, i;
    wgt_rev_info r;

    parse_cert(cert, cert_len, &c);
    parse_cert(issuer, issuer_len, &i);
    memset(&r, 0xA5, sizeof r);
    wgt_crl_status(crls, n, &c, &i, wgt_soft_hash_provider(), wgt_soft_pubkey_provider(),
                   &wgt_test_heap, &r);
    return r;
}

#define LEAF k_cert_leaf, sizeof k_cert_leaf
#define INTER k_cert_inter, sizeof k_cert_inter
#define ROOT k_cert_root, sizeof k_cert_root

static void test_crl_status(void)
{
    wgt_span crls[8];
    wgt_rev_info r;

    crls[0] = SPAN(k_crl_leaf_later);
    r = status_of(crls, 1, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_REVOKED);
    WGT_CHECK_EQ(r.time, FX_REV_LATER);
    WGT_CHECK_EQ(r.reason, WGT_CRL_REASON_KEY_COMPROMISE);
    WGT_CHECK_EQ(r.as_of, FX_CRL_THIS);

    /* The earliest revocation wins. */
    crls[1] = SPAN(k_crl_leaf_before);
    r = status_of(crls, 2, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_REVOKED);
    WGT_CHECK_EQ(r.time, FX_REV_BEFORE);
    WGT_CHECK_EQ(r.reason, WGT_CRL_REASON_NONE);

    crls[0] = SPAN(k_crl_inter_empty);
    r = status_of(crls, 1, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_GOOD);
    WGT_CHECK_EQ(r.as_of, FX_CRL_THIS);
    r = status_of(crls, 2, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_REVOKED);

    /* CRLs that list the leaf but cannot be used for it. */
    crls[0] = SPAN(k_crl_bad_sig);
    crls[1] = SPAN(k_crl_delta);
    crls[2] = SPAN(k_crl_unknown_crit);
    crls[3] = SPAN(k_crl_idp_ca);
    crls[4] = SPAN(k_crl_idp_reasons);
    crls[5] = SPAN(k_crl_idp_names);
    crls[6] = SPAN(k_crl_entry_issuer);
    crls[7] = SPAN(k_crl_other_key);
    r = status_of(crls, 8, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_UNKNOWN);
    WGT_CHECK_EQ(r.reason, WGT_CRL_REASON_NONE);
    /* The root's CRLs say nothing about the leaf; the intermediate's nothing
     * about the intermediate. */
    crls[0] = SPAN(k_crl_root);
    crls[1] = SPAN(k_crl_root_tsa);
    r = status_of(crls, 2, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_UNKNOWN);
    r = status_of(crls, 2, INTER, ROOT);
    WGT_CHECK_EQ(r.state, WGT_REV_GOOD);
    WGT_CHECK_EQ(r.as_of, FX_CRL_THIS); /* the newer of the two */
    crls[0] = SPAN(k_crl_leaf_later);
    r = status_of(crls, 1, INTER, ROOT);
    WGT_CHECK_EQ(r.state, WGT_REV_UNKNOWN);

    crls[0] = SPAN(k_crl_idp_user);
    r = status_of(crls, 1, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_REVOKED);
    crls[0] = SPAN(k_crl_idp_names);
    r = status_of(crls, 1, k_cert_cdp_leaf, sizeof k_cert_cdp_leaf, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_GOOD);
    r = status_of(crls, 0, LEAF, INTER);
    WGT_CHECK_EQ(r.state, WGT_REV_UNKNOWN);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* ---- Authenticode ------------------------------------------------------- */

static wgt_span g_crls[8], g_issuers[8];
static wgt_crl_list g_list;

/* A wgt_crl_list over the n CRLs (wgt_span) given. */
static const wgt_revocation_source *crl_source(size_t n, ...)
{
    va_list ap;
    size_t i, bad;

    va_start(ap, n);
    for (i = 0; i < n; i++)
        g_crls[i] = va_arg(ap, wgt_span);
    va_end(ap);
    wgt_crl_list_init(&g_list, g_crls, g_issuers, n, wgt_soft_hash_provider(),
                      wgt_soft_pubkey_provider(), &wgt_test_heap, &bad);
    WGT_CHECK_EQ(bad, 0);
    return &g_list.source;
}

static wgt_status check_img(const uint8_t *img, size_t n, int64_t now, const wgt_trust_store *ts,
                            const wgt_revocation_source *rs, wgt_authenticode *ac)
{
    wgt_mem_reader m;
    wgt_ac_params p;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = now;
    p.trust = ts;
    p.revocation = rs;
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    return wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, ac);
}

#define TS_NESTED k_pe_ts_nested, sizeof k_pe_ts_nested
#define RSA_CHAIN k_pe_rsa_chain, sizeof k_pe_rsa_chain

static void test_crl_authenticode(void)
{
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0];
    const wgt_ac_signer *s = &g->signer, *tsa = &g->ts.tsa;
    wgt_span certs[1], subjects[1];
    wgt_trust_list trust;
    wgt_revocation_source broken;
    const wgt_trust_store *ts;

    certs[0] = SPAN(k_cert_root);
    wgt_trust_list_init(&trust, certs, subjects, 1, NULL);
    ts = &trust.store;

    /* No source: not checked. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts, NULL, &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_NOT_CHECKED);
    WGT_CHECK_EQ(s->rev_reason, WGT_CRL_REASON_NONE);
    WGT_CHECK_EQ(tsa->rev, WGT_AC_REV_NOT_CHECKED);

    /* Both links of each chain covered and clean. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts,
                        crl_source(2, SPAN(k_crl_inter_empty), SPAN(k_crl_root)), &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_GOOD);
    WGT_CHECK_EQ(tsa->rev, WGT_AC_REV_GOOD);
    WGT_CHECK(s->flags & WGT_AC_S_TRUSTED);
    WGT_CHECK(g->ts.flags & WGT_AC_TS_VERIFIED);
    WGT_CHECK_EQ(s->revoked_name_len, 0);

    /* The intermediate's link is not covered. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts, crl_source(1, SPAN(k_crl_inter_empty)), &ac) ==
              WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_UNKNOWN);
    WGT_CHECK_EQ(tsa->rev, WGT_AC_REV_UNKNOWN);
    WGT_CHECK(s->flags & WGT_AC_S_TRUSTED);

    /* Revoked a day after the timestamp: reported, still trusted. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts,
                        crl_source(2, SPAN(k_crl_leaf_later), SPAN(k_crl_root)), &ac) == WGT_OK);
    WGT_CHECK(g->flags & WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_LATER);
    WGT_CHECK_EQ(s->rev_time, FX_REV_LATER);
    WGT_CHECK_EQ(s->rev_reason, WGT_CRL_REASON_KEY_COMPROMISE);
    WGT_CHECK(s->revoked_name_len == s->name_len &&
              memcmp(s->revoked_name, s->name, s->name_len) == 0);
    WGT_CHECK_EQ(s->distrust, 0);
    WGT_CHECK(s->flags & WGT_AC_S_TRUSTED);
    WGT_CHECK_EQ(tsa->rev, WGT_AC_REV_GOOD);

    /* Revoked before it: distrusted, in the nested signature too. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts,
                        crl_source(2, SPAN(k_crl_leaf_before), SPAN(k_crl_root)), &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_REVOKED);
    WGT_CHECK_EQ(s->rev_time, FX_REV_BEFORE);
    WGT_CHECK_EQ(s->distrust, WGT_AC_D_REVOKED);
    WGT_CHECK_EQ(s->trust_status, WGT_E_DISTRUSTED);
    WGT_CHECK_EQ(s->flags & WGT_AC_S_TRUSTED, 0);
    WGT_CHECK(s->flags & WGT_AC_S_CHAIN_OK);
    WGT_CHECK(ac.count >= 2);
    WGT_CHECK_EQ(ac.sig[1].signer.rev, WGT_AC_REV_REVOKED);
    WGT_CHECK_EQ(ac.sig[1].signer.distrust, WGT_AC_D_REVOKED);

    /* Without a trust store revocation is reported but distrusts nothing. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, NULL,
                        crl_source(2, SPAN(k_crl_leaf_before), SPAN(k_crl_root)), &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_REVOKED);
    WGT_CHECK_EQ(s->distrust, 0);
    WGT_CHECK_EQ(s->trust_status, WGT_E_UNSUPPORTED);

    /* The authority revoked (on hold) before its timestamp: the timestamp
     * does not verify, so the signer is judged now. */
    WGT_CHECK(check_img(TS_NESTED, FX_TS_TIME + 60, ts,
                        crl_source(3, SPAN(k_crl_inter_empty), SPAN(k_crl_root),
                                   SPAN(k_crl_root_tsa)),
                        &ac) == WGT_OK);
    WGT_CHECK_EQ(tsa->rev, WGT_AC_REV_REVOKED);
    WGT_CHECK_EQ(tsa->rev_reason, WGT_CRL_REASON_HOLD);
    WGT_CHECK_EQ(tsa->distrust, WGT_AC_D_REVOKED);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    WGT_CHECK_EQ(g->flags & WGT_AC_TIME_FROM_TS, 0);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_GOOD);
    WGT_CHECK(s->flags & WGT_AC_S_TRUSTED);

    /* Without a timestamp the chain is judged now, revocation included. */
    WGT_CHECK(check_img(RSA_CHAIN, FX_REV_LATER - 1, ts,
                        crl_source(2, SPAN(k_crl_leaf_later), SPAN(k_crl_root)), &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_LATER);
    WGT_CHECK(s->flags & WGT_AC_S_TRUSTED);
    WGT_CHECK(check_img(RSA_CHAIN, FX_REV_LATER, ts,
                        crl_source(2, SPAN(k_crl_leaf_later), SPAN(k_crl_root)), &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_REVOKED);
    WGT_CHECK_EQ(s->distrust, WGT_AC_D_REVOKED);

    /* CRLs that cannot be used change nothing. */
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts,
                        crl_source(5, SPAN(k_crl_bad_sig), SPAN(k_crl_delta), SPAN(k_crl_idp_ca),
                                   SPAN(k_crl_other_key), SPAN(k_crl_root)),
                        &ac) == WGT_OK);
    WGT_CHECK_EQ(s->rev, WGT_AC_REV_UNKNOWN);
    WGT_CHECK(s->flags & WGT_AC_S_TRUSTED);

    broken.ctx = NULL;
    broken.check_fn = NULL;
    WGT_CHECK(check_img(TS_NESTED, T_2100, ts, &broken, &ac) == WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

void test_crl(void)
{
    test_crl_parse();
    test_crl_covers();
    test_crl_signed();
    test_crl_status();
    test_crl_authenticode();
}
