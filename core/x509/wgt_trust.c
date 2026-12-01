/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_trust.c - a trust store over DER certificates in memory, and
 * anchor policies from Windows certificate properties.
 */
#include "wgt/wgt_der.h"
#include "wgt/wgt_trust.h"
#include "wgt/wgt_x509.h"

static const uint8_t oid_eku_any[] = { 0x55, 0x1D, 0x25, 0x00 }; /* 2.5.29.37.0 */

/* Seconds from 1601-01-01 to 1970-01-01. */
#define FILETIME_EPOCH 11644473600LL

/* A DER SEQUENCE OF OBJECT IDENTIFIER, nothing after it. */
static bool is_purpose_list(wgt_span v)
{
    wgt_der_elem seq, e;
    wgt_span body;

    if (WGT_FAILED(wgt_der_expect(&v, WGT_DER_SEQUENCE, &seq)) || v.len != 0)
        return false;
    body = seq.value;
    while (body.len != 0)
        if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_OID, &e)))
            return false;
    return true;
}

bool wgt_trust_purposes_have(wgt_span list, const uint8_t *purpose, size_t len)
{
    wgt_der_elem seq, e;
    wgt_span body;

    if (WGT_FAILED(wgt_der_expect(&list, WGT_DER_SEQUENCE, &seq)))
        return false;
    body = seq.value;
    while (body.len != 0) {
        if (WGT_FAILED(wgt_der_expect(&body, WGT_DER_OID, &e)))
            return false;
        if (wgt_der_oid_is(&e, oid_eku_any, sizeof oid_eku_any) ||
            (purpose != NULL && wgt_der_oid_is(&e, purpose, len)))
            return true;
    }
    return false;
}

/* A FILETIME as seconds since 1970; false when v is not 8 bytes or is zero. */
static bool filetime(wgt_span v, int64_t *t, wgt_status *st)
{
    uint64_t ft = 0;
    size_t i;

    *st = WGT_OK;
    if (v.len == 0)
        return false;
    if (v.len != 8) {
        *st = WGT_E_MALFORMED;
        return false;
    }
    for (i = 8; i-- != 0;)
        ft = ft << 8 | v.p[i];
    if (ft == 0)
        return false;
    /* At most 1.8e12 seconds, so the subtraction cannot overflow. */
    *t = (int64_t)(ft / 10000000u) - FILETIME_EPOCH;
    return true;
}

wgt_status wgt_trust_policy_set(wgt_trust_policy *p, uint32_t id, wgt_span v)
{
    wgt_status st;
    int64_t t;

    if (p == NULL || (v.p == NULL && v.len != 0))
        return WGT_E_INVALID_ARG;
    switch (id) {
    case WGT_PROP_ENHKEY_USAGE:
    case WGT_PROP_DISALLOWED_ENHKEY_USAGE:
    case WGT_PROP_NOT_BEFORE_ENHKEY_USAGE:
        if (!is_purpose_list(v))
            return WGT_E_MALFORMED;
        if (id == WGT_PROP_ENHKEY_USAGE) {
            p->purposes = v;
            p->flags |= WGT_TP_PURPOSES;
        } else if (id == WGT_PROP_DISALLOWED_ENHKEY_USAGE) {
            p->disabled_purposes = v;
        } else {
            p->not_before_purposes = v;
        }
        return WGT_OK;
    case WGT_PROP_DISALLOWED_FILETIME:
    case WGT_PROP_NOT_BEFORE_FILETIME:
        if (!filetime(v, &t, &st))
            return st;
        if (id == WGT_PROP_DISALLOWED_FILETIME) {
            p->disabled = t;
            p->flags |= WGT_TP_DISABLED;
        } else {
            p->not_before = t;
            p->flags |= WGT_TP_NOT_BEFORE;
        }
        return WGT_OK;
    default:
        return WGT_OK;
    }
}

static wgt_status list_find(void *ctx, wgt_span subject, size_t index, wgt_span *cert)
{
    const wgt_trust_list *l = (const wgt_trust_list *)ctx;
    size_t i;

    if (l == NULL || cert == NULL)
        return WGT_E_INVALID_ARG;
    for (i = 0; i < l->count; i++) {
        wgt_span s = l->subjects[i];
        if (s.len == 0 || s.len != subject.len || wgt_memcmp(s.p, subject.p, s.len) != 0)
            continue;
        if (index-- == 0) {
            *cert = l->certs[i];
            return WGT_OK;
        }
    }
    return WGT_E_NOT_FOUND;
}

/* The anchor is one of l->certs, as list_find returned it. */
static wgt_status list_policy(void *ctx, wgt_span cert, wgt_trust_policy *out)
{
    const wgt_trust_list *l = (const wgt_trust_list *)ctx;
    size_t i;

    if (l == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    if (l->policies == NULL)
        return WGT_E_NOT_FOUND;
    for (i = 0; i < l->count; i++) {
        if (l->certs[i].p == cert.p && l->certs[i].len == cert.len) {
            if (l->policies[i].flags == 0)
                return WGT_E_NOT_FOUND;
            *out = l->policies[i];
            return WGT_OK;
        }
    }
    return WGT_E_NOT_FOUND;
}

void wgt_trust_list_init(wgt_trust_list *l, const wgt_span *certs, wgt_span *subjects,
                         size_t count, size_t *bad)
{
    size_t i, n = 0;

    if (l == NULL)
        return;
    l->store.ctx = l;
    l->store.find_fn = list_find;
    l->store.policy_fn = NULL;
    l->store.distrust_fn = NULL;
    l->policies = NULL;
    l->certs = certs;
    l->subjects = subjects;
    l->count = (certs == NULL || subjects == NULL) ? 0 : count;
    for (i = 0; i < l->count; i++) {
        wgt_span in = certs[i];
        wgt_x509 c;

        /* The whole span must be one certificate. */
        if (WGT_SUCCEEDED(wgt_x509_parse(&in, &c)) && in.len == 0) {
            subjects[i] = c.subject;
        } else {
            subjects[i] = wgt_span_make(NULL, 0);
            n++;
        }
    }
    if (bad != NULL)
        *bad = n;
}

void wgt_trust_list_set_policies(wgt_trust_list *l, const wgt_trust_policy *policies)
{
    if (l == NULL)
        return;
    l->policies = policies;
    l->store.policy_fn = policies != NULL ? list_policy : NULL;
}
