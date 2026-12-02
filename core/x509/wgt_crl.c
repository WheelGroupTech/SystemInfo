/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_crl.c - certificate revocation lists: parsing, scope, signatures,
 * and judging a certificate against a set of them.
 */
#include "wgt/wgt_crl.h"
#include "wgt/wgt_der.h"

static const uint8_t oid_aki[] = { 0x55, 0x1D, 0x23 };         /* authorityKeyIdentifier */
static const uint8_t oid_crl_number[] = { 0x55, 0x1D, 0x14 };  /* cRLNumber */
static const uint8_t oid_delta[] = { 0x55, 0x1D, 0x1B };       /* deltaCRLIndicator */
static const uint8_t oid_idp[] = { 0x55, 0x1D, 0x1C };         /* issuingDistributionPoint */
static const uint8_t oid_reason[] = { 0x55, 0x1D, 0x15 };      /* reasonCode */
static const uint8_t oid_hold[] = { 0x55, 0x1D, 0x17 };        /* holdInstructionCode */
static const uint8_t oid_invalidity[] = { 0x55, 0x1D, 0x18 };  /* invalidityDate */
static const uint8_t oid_cert_issuer[] = { 0x55, 0x1D, 0x1D }; /* certificateIssuer */

#define DER_ENUMERATED 0x0Au

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

#define OID_IS(e, o) wgt_der_oid_is((e), (o), sizeof(o))

static bool span_eq(wgt_span a, wgt_span b)
{
    return a.len == b.len && (a.len == 0 || wgt_memcmp(a.p, b.p, a.len) == 0);
}

static wgt_status read_time(wgt_span *in, int64_t *t)
{
    wgt_der_elem e;

    CHECK(wgt_der_read(in, &e));
    if (e.tag != WGT_DER_UTC_TIME && e.tag != WGT_DER_GENERALIZED_TIME)
        return WGT_E_MALFORMED;
    return wgt_der_time(&e, t);
}

/* Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING } */
static wgt_status next_ext(wgt_span *exts, wgt_der_elem *oid, bool *critical, wgt_span *value)
{
    wgt_der_elem seq, b, val;
    wgt_span body;

    CHECK(wgt_der_expect(exts, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    CHECK(wgt_der_expect(&body, WGT_DER_OID, oid));
    *critical = false;
    if (wgt_der_peek(body, WGT_DER_BOOLEAN)) {
        CHECK(wgt_der_read(&body, &b));
        if (b.value.len != 1)
            return WGT_E_MALFORMED;
        *critical = b.value.p[0] != 0;
    }
    CHECK(wgt_der_expect(&body, WGT_DER_OCTET_STRING, &val));
    if (body.len != 0)
        return WGT_E_MALFORMED;
    *value = val.value;
    return WGT_OK;
}

/* Records a [tag] IMPLICIT BOOLEAN DEFAULT FALSE as flag when it is true. */
static wgt_status opt_bool(wgt_span *body, uint8_t tag, uint32_t flag, uint32_t *flags)
{
    wgt_der_elem b;

    if (!wgt_der_peek(*body, tag))
        return WGT_OK;
    CHECK(wgt_der_read(body, &b));
    if (b.value.len != 1)
        return WGT_E_MALFORMED;
    if (b.value.p[0] != 0)
        *flags |= flag;
    return WGT_OK;
}

/*
 * IssuingDistributionPoint ::= SEQUENCE {
 *   distributionPoint [0] DistributionPointName OPTIONAL,
 *   onlyContainsUserCerts [1] BOOLEAN DEFAULT FALSE,
 *   onlyContainsCACerts [2] BOOLEAN DEFAULT FALSE,
 *   onlySomeReasons [3] ReasonFlags OPTIONAL,
 *   indirectCRL [4] BOOLEAN DEFAULT FALSE,
 *   onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }
 * DistributionPointName ::= CHOICE { fullName [0] GeneralNames,
 *   nameRelativeToCRLIssuer [1] RelativeDistinguishedName }
 */
static wgt_status ext_idp(wgt_span v, wgt_crl *out)
{
    wgt_der_elem seq, dp, name, r;
    wgt_span body, d;

    CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &seq));
    if (v.len != 0)
        return WGT_E_MALFORMED;
    out->flags |= WGT_CRL_F_IDP;
    body = seq.value;
    if (wgt_der_peek(body, WGT_DER_CTX_CONS(0))) {
        CHECK(wgt_der_read(&body, &dp));
        d = dp.value;
        CHECK(wgt_der_read(&d, &name));
        if (d.len != 0)
            return WGT_E_MALFORMED;
        if (name.tag == WGT_DER_CTX_CONS(0) && name.value.len != 0) {
            out->flags |= WGT_CRL_F_IDP_NAMES;
            out->idp_names = name.value;
        } else if (name.tag == WGT_DER_CTX_CONS(1)) {
            out->flags |= WGT_CRL_F_IDP_RELATIVE;
        } else {
            return WGT_E_MALFORMED;
        }
    }
    CHECK(opt_bool(&body, WGT_DER_CTX(1), WGT_CRL_F_ONLY_USER, &out->flags));
    CHECK(opt_bool(&body, WGT_DER_CTX(2), WGT_CRL_F_ONLY_CA, &out->flags));
    if (wgt_der_peek(body, WGT_DER_CTX(3))) {
        CHECK(wgt_der_read(&body, &r));
        out->flags |= WGT_CRL_F_SOME_REASONS;
    }
    CHECK(opt_bool(&body, WGT_DER_CTX(4), WGT_CRL_F_INDIRECT, &out->flags));
    CHECK(opt_bool(&body, WGT_DER_CTX(5), WGT_CRL_F_ONLY_ATTR, &out->flags));
    return body.len == 0 ? WGT_OK : WGT_E_MALFORMED;
}

/* AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... } */
static wgt_status ext_aki(wgt_span v, wgt_crl *out)
{
    wgt_der_elem seq, id;

    CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &seq));
    if (v.len != 0)
        return WGT_E_MALFORMED;
    if (wgt_der_peek(seq.value, WGT_DER_CTX(0))) {
        CHECK(wgt_der_read(&seq.value, &id));
        out->aki = id.value;
    }
    return WGT_OK;
}

/* A single INTEGER and nothing after it. */
static wgt_status just_integer(wgt_span v)
{
    wgt_der_elem i;

    CHECK(wgt_der_expect(&v, WGT_DER_INTEGER, &i));
    return v.len == 0 && i.value.len != 0 ? WGT_OK : WGT_E_MALFORMED;
}

static wgt_status crl_extensions(wgt_span exts, wgt_crl *out)
{
    wgt_der_elem oid;
    wgt_span v;
    uint32_t seen = 0, bit;
    bool critical;

    while (exts.len != 0) {
        CHECK(next_ext(&exts, &oid, &critical, &v));
        bit = 0;
        if (OID_IS(&oid, oid_aki)) {
            bit = 1u << 0;
            CHECK(ext_aki(v, out));
        } else if (OID_IS(&oid, oid_crl_number)) {
            bit = 1u << 1;
            CHECK(just_integer(v));
        } else if (OID_IS(&oid, oid_delta)) {
            bit = 1u << 2;
            CHECK(just_integer(v));
            out->flags |= WGT_CRL_F_DELTA;
        } else if (OID_IS(&oid, oid_idp)) {
            bit = 1u << 3;
            CHECK(ext_idp(v, out));
        } else if (critical) {
            out->flags |= WGT_CRL_F_UNKNOWN_CRIT;
        }
        if (bit != 0) {
            if (seen & bit)
                return WGT_E_MALFORMED; /* at most one of each */
            seen |= bit;
        }
    }
    return WGT_OK;
}

/*
 * revokedCertificate ::= SEQUENCE { userCertificate CertificateSerialNumber,
 *   revocationDate Time, crlEntryExtensions Extensions OPTIONAL }
 * Entry extensions that change how the CRL may be used set *flags.
 */
static wgt_status read_entry(wgt_span *iter, wgt_crl_entry *e, uint32_t *flags)
{
    wgt_der_elem seq, x, oid;
    wgt_span body, exts, v;
    uint32_t seen = 0, bit;
    bool critical;

    CHECK(wgt_der_expect(iter, WGT_DER_SEQUENCE, &seq));
    body = seq.value;
    CHECK(wgt_der_expect(&body, WGT_DER_INTEGER, &x));
    if (x.value.len == 0)
        return WGT_E_MALFORMED;
    e->serial = x.value;
    CHECK(read_time(&body, &e->time));
    e->reason = WGT_CRL_REASON_NONE;
    if (body.len == 0)
        return WGT_OK;
    CHECK(wgt_der_expect(&body, WGT_DER_SEQUENCE, &x));
    if (body.len != 0)
        return WGT_E_MALFORMED;
    exts = x.value;
    while (exts.len != 0) {
        CHECK(next_ext(&exts, &oid, &critical, &v));
        bit = 0;
        if (OID_IS(&oid, oid_reason)) {
            bit = 1u << 0;
            /* CRLReason ::= ENUMERATED, 0..10 without 7 */
            CHECK(wgt_der_expect(&v, DER_ENUMERATED, &x));
            if (v.len != 0 || x.value.len != 1 || x.value.p[0] > 10 || x.value.p[0] == 7)
                return WGT_E_MALFORMED;
            e->reason = (int32_t)x.value.p[0];
        } else if (OID_IS(&oid, oid_cert_issuer)) {
            bit = 1u << 1;
            *flags |= WGT_CRL_F_INDIRECT; /* this and later entries are another CA's */
        } else if (OID_IS(&oid, oid_invalidity)) {
            bit = 1u << 2;
        } else if (OID_IS(&oid, oid_hold)) {
            bit = 1u << 3;
        } else if (critical) {
            *flags |= WGT_CRL_F_UNKNOWN_CRIT;
        }
        if (bit != 0) {
            if (seen & bit)
                return WGT_E_MALFORMED;
            seen |= bit;
        }
    }
    return WGT_OK;
}

/*
 * CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue BIT STRING }
 * TBSCertList ::= SEQUENCE { version INTEGER OPTIONAL (v2), signature AlgorithmIdentifier,
 *   issuer Name, thisUpdate Time, nextUpdate Time OPTIONAL,
 *   revokedCertificates SEQUENCE OF revokedCertificate OPTIONAL,
 *   crlExtensions [0] EXPLICIT Extensions OPTIONAL }
 */
wgt_status wgt_crl_parse(wgt_span *in, wgt_crl *out)
{
    wgt_der_elem list, tbs, e, t;
    wgt_span c, b, v, it;
    wgt_crl_entry en;

    if (in == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    CHECK(wgt_der_expect(in, WGT_DER_SEQUENCE, &list));
    out->whole = list.whole;
    c = list.value;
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
    if (wgt_der_peek(b, WGT_DER_INTEGER)) {
        CHECK(wgt_der_read(&b, &e));
        if (e.value.len != 1)
            return WGT_E_MALFORMED;
        if (e.value.p[0] > 1)
            return WGT_E_UNSUPPORTED;
        out->version = (uint32_t)e.value.p[0] + 1u;
    }
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e)); /* signature, repeated */
    CHECK(wgt_der_expect(&b, WGT_DER_SEQUENCE, &e));
    out->issuer = e.whole;
    CHECK(read_time(&b, &out->this_update));
    if (wgt_der_peek(b, WGT_DER_UTC_TIME) || wgt_der_peek(b, WGT_DER_GENERALIZED_TIME)) {
        CHECK(read_time(&b, &out->next_update));
        out->flags |= WGT_CRL_F_NEXT_UPDATE;
    }
    if (wgt_der_peek(b, WGT_DER_SEQUENCE)) {
        CHECK(wgt_der_read(&b, &e));
        out->entries = it = e.value;
        while (it.len != 0) {
            CHECK(read_entry(&it, &en, &out->flags));
            out->count++;
        }
    }
    if (wgt_der_peek(b, WGT_DER_CTX_CONS(0))) {
        CHECK(wgt_der_read(&b, &e));
        v = e.value;
        CHECK(wgt_der_expect(&v, WGT_DER_SEQUENCE, &t));
        if (v.len != 0)
            return WGT_E_MALFORMED;
        CHECK(crl_extensions(t.value, out));
    }
    return b.len == 0 ? WGT_OK : WGT_E_MALFORMED;
}

wgt_status wgt_crl_next(wgt_span *iter, wgt_crl_entry *out)
{
    uint32_t flags = 0;

    if (iter == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    if (iter->len == 0)
        return WGT_E_NOT_FOUND;
    return read_entry(iter, out, &flags);
}

wgt_status wgt_crl_find(const wgt_crl *crl, wgt_span serial, wgt_crl_entry *out)
{
    wgt_span it;
    wgt_status st;

    if (crl == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    it = crl->entries;
    while ((st = wgt_crl_next(&it, out)) == WGT_OK)
        if (span_eq(out->serial, serial))
            return WGT_OK;
    return st == WGT_E_NOT_FOUND ? WGT_E_NOT_FOUND : st;
}

wgt_status wgt_crl_check_signed(const wgt_crl *crl, const wgt_x509 *issuer,
                                const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                                const wgt_alloc *a)
{
    uint8_t digest[WGT_HASH_MAX_SIZE];
    wgt_sig_alg alg;
    wgt_pubkey key;

    if (crl == NULL || issuer == NULL || hp == NULL || kp == NULL || a == NULL)
        return WGT_E_INVALID_ARG;
    if (!span_eq(crl->issuer, issuer->subject))
        return WGT_E_NOT_FOUND;
    if (crl->aki.len != 0 && issuer->ski.len != 0 && !span_eq(crl->aki, issuer->ski))
        return WGT_E_NOT_FOUND; /* the same CA under another key */
    if ((issuer->flags & WGT_X509_F_KU) && !(issuer->flags & WGT_X509_F_KU_CRL_SIGN))
        return WGT_E_DISTRUSTED;
    CHECK(wgt_x509_sig_alg(crl->sig_alg, &alg));
    if (alg.hash == WGT_HASH_NONE)
        return WGT_E_UNSUPPORTED;
    CHECK(wgt_pubkey_parse(issuer->spki, &key));
    CHECK(wgt_hash_span(hp, a, alg.hash, crl->tbs, digest, sizeof digest));
    return wgt_pubkey_verify(kp, a, &key, &alg, digest, wgt_hash_size(alg.hash), crl->sig);
}

/* True when a GeneralName in names (GeneralNames contents) is the same as one in g. */
static bool names_share(wgt_span names, wgt_span g)
{
    wgt_der_elem x, y;
    wgt_span n, h;

    h = g;
    while (WGT_SUCCEEDED(wgt_der_read(&h, &y))) {
        n = names;
        while (WGT_SUCCEEDED(wgt_der_read(&n, &x)))
            if (span_eq(x.whole, y.whole))
                return true;
    }
    return false;
}

/*
 * True when a DistributionPoint in cdp (the cRLDistributionPoints contents)
 * has a fullName that shares a name with names.
 * DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL,
 *   reasons [1] ReasonFlags OPTIONAL, cRLIssuer [2] GeneralNames OPTIONAL }
 */
static bool dp_matches(wgt_span names, wgt_span cdp)
{
    wgt_der_elem dp, dpn, full;
    wgt_span body, d;

    while (WGT_SUCCEEDED(wgt_der_expect(&cdp, WGT_DER_SEQUENCE, &dp))) {
        body = dp.value;
        if (!wgt_der_peek(body, WGT_DER_CTX_CONS(0)) || WGT_FAILED(wgt_der_read(&body, &dpn)))
            continue;
        d = dpn.value;
        if (WGT_FAILED(wgt_der_expect(&d, WGT_DER_CTX_CONS(0), &full)))
            continue; /* nameRelativeToCRLIssuer */
        if (names_share(names, full.value))
            return true;
    }
    return false;
}

bool wgt_crl_covers(const wgt_crl *crl, const wgt_x509 *cert)
{
    const uint32_t never = WGT_CRL_F_DELTA | WGT_CRL_F_IDP_RELATIVE | WGT_CRL_F_SOME_REASONS |
                           WGT_CRL_F_INDIRECT | WGT_CRL_F_ONLY_ATTR | WGT_CRL_F_UNKNOWN_CRIT;

    if (crl == NULL || cert == NULL || (crl->flags & never) != 0)
        return false;
    if (!span_eq(crl->issuer, cert->issuer))
        return false;
    if ((crl->flags & WGT_CRL_F_ONLY_USER) && (cert->flags & WGT_X509_F_CA))
        return false;
    if ((crl->flags & WGT_CRL_F_ONLY_CA) && !(cert->flags & WGT_X509_F_CA))
        return false;
    if (crl->flags & WGT_CRL_F_IDP_NAMES)
        return dp_matches(crl->idp_names, cert->cdp);
    return true;
}

static void rev_init(wgt_rev_info *out)
{
    out->state = WGT_REV_UNKNOWN;
    out->reason = WGT_CRL_REASON_NONE;
    out->time = 0;
    out->as_of = 0;
}

/* Folds what the CRL der says about cert into *out. */
static void judge(wgt_span der, const wgt_x509 *cert, const wgt_x509 *issuer,
                  const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                  const wgt_alloc *a, wgt_rev_info *out)
{
    wgt_crl crl;
    wgt_crl_entry e;

    if (WGT_FAILED(wgt_crl_parse(&der, &crl)) || der.len != 0 || !wgt_crl_covers(&crl, cert))
        return;
    if (wgt_crl_check_signed(&crl, issuer, hp, kp, a) != WGT_OK)
        return;
    if (wgt_crl_find(&crl, cert->serial, &e) == WGT_OK) {
        if (out->state != WGT_REV_REVOKED || e.time < out->time) {
            out->state = WGT_REV_REVOKED;
            out->time = e.time;
            out->reason = e.reason;
            out->as_of = crl.this_update;
        }
    } else if (out->state == WGT_REV_UNKNOWN ||
               (out->state == WGT_REV_GOOD && crl.this_update > out->as_of)) {
        out->state = WGT_REV_GOOD;
        out->as_of = crl.this_update;
    }
}

void wgt_crl_status(const wgt_span *crls, size_t n, const wgt_x509 *cert,
                    const wgt_x509 *issuer, const wgt_hash_provider *hp,
                    const wgt_pubkey_provider *kp, const wgt_alloc *a, wgt_rev_info *out)
{
    size_t i;

    if (out == NULL)
        return;
    rev_init(out);
    if (crls == NULL || cert == NULL || issuer == NULL || hp == NULL || kp == NULL || a == NULL)
        return;
    for (i = 0; i < n; i++)
        judge(crls[i], cert, issuer, hp, kp, a, out);
}

static void list_check(void *ctx, wgt_span cert, wgt_span issuer, wgt_rev_info *out)
{
    const wgt_crl_list *l = (const wgt_crl_list *)ctx;
    wgt_x509 c, i;
    size_t k;

    if (out == NULL)
        return;
    rev_init(out);
    if (l == NULL || l->hash == NULL || l->pubkey == NULL || l->alloc == NULL ||
        WGT_FAILED(wgt_x509_parse(&cert, &c)) || WGT_FAILED(wgt_x509_parse(&issuer, &i)))
        return;
    for (k = 0; k < l->count; k++)
        if (l->issuers[k].len != 0 && span_eq(l->issuers[k], c.issuer))
            judge(l->crls[k], &c, &i, l->hash, l->pubkey, l->alloc, out);
}

void wgt_crl_list_init(wgt_crl_list *l, const wgt_span *crls, wgt_span *issuers, size_t count,
                       const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                       const wgt_alloc *a, size_t *bad)
{
    size_t i, n = 0;

    if (l == NULL)
        return;
    l->source.ctx = l;
    l->source.check_fn = list_check;
    l->crls = crls;
    l->issuers = issuers;
    l->count = (crls == NULL || issuers == NULL) ? 0 : count;
    l->hash = hp;
    l->pubkey = kp;
    l->alloc = a;
    for (i = 0; i < l->count; i++) {
        wgt_span in = crls[i];
        wgt_crl c;

        if (WGT_SUCCEEDED(wgt_crl_parse(&in, &c)) && in.len == 0) {
            issuers[i] = c.issuer;
        } else {
            issuers[i] = wgt_span_make(NULL, 0);
            n++;
        }
    }
    if (bad != NULL)
        *bad = n;
}

const char *wgt_crl_reason_name(int32_t reason)
{
    static const char *const names[] = {
        "unspecified",   "key_compromise",       "ca_compromise",    "affiliation_changed",
        "superseded",    "cessation_of_operation", "certificate_hold", "unknown",
        "remove_from_crl", "privilege_withdrawn",  "aa_compromise",
    };

    if (reason < 0)
        return NULL;
    if ((size_t)reason >= sizeof names / sizeof names[0])
        return "unknown";
    return names[reason];
}
