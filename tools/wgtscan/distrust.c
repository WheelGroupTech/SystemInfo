/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * distrust.c - distrusted certificates, and the trust store that joins
 * them with the trusted roots.
 *
 * Every certificate of every chain is checked, so verdicts are cached. The
 * cache is keyed by a fast hash but compares whole certificates, so a
 * crafted collision cannot make a distrusted certificate look clean.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_soft_hash.h"
#include "distrust.h"

static int cmp_digest(const void *a, const void *b)
{
    return memcmp(a, b, 32);
}

static int cmp_span(const void *a, const void *b)
{
    const wgt_span *x = (const wgt_span *)a, *y = (const wgt_span *)b;
    size_t n = x->len < y->len ? x->len : y->len;
    int c = memcmp(x->p, y->p, n);

    if (c != 0)
        return c;
    return x->len < y->len ? -1 : x->len > y->len ? 1 : 0;
}

/* Forgets the verdicts: they may change when something more is distrusted. */
static void forget(distrust *d)
{
    size_t i;

    for (i = 0; i < d->seen_cap; i++)
        free(d->seen[i].der);
    free(d->seen);
    d->seen = NULL;
    d->seen_cap = d->seen_used = 0;
}

static const wgt_hash_provider *hasher(const distrust *d)
{
    return d->hash != NULL ? d->hash : wgt_soft_hash_provider();
}

wgt_status distrust_add_cert(distrust *d, const uint8_t *der, size_t len)
{
    wgt_status st;

    forget(d);
    if (d->ncerts == d->certs_cap) {
        size_t cap = d->certs_cap ? d->certs_cap * 2 : 16;
        uint8_t (*c)[32] = (uint8_t (*)[32])realloc(d->certs, cap * 32);
        if (c == NULL)
            return WGT_E_NO_MEMORY;
        d->certs = c;
        d->certs_cap = cap;
    }
    st = wgt_hash_span(hasher(d), wgt_pal_heap(), WGT_HASH_SHA256,
                       wgt_span_make(der, len), d->certs[d->ncerts], 32);
    if (WGT_FAILED(st))
        return st;
    d->ncerts++;
    qsort(d->certs, d->ncerts, 32, cmp_digest);
    return WGT_OK;
}

wgt_status distrust_add_ctl(distrust *d, uint8_t *der, size_t len)
{
    distrust_list *l;
    wgt_ctl_entry e;
    wgt_span t;
    wgt_status st;
    size_t n = 0;

    forget(d);
    l = (distrust_list *)realloc(d->lists, (d->nlists + 1) * sizeof *l);
    if (l == NULL) {
        free(der);
        return WGT_E_NO_MEMORY;
    }
    d->lists = l;
    l = &d->lists[d->nlists];
    memset(l, 0, sizeof *l);
    l->der = der;
    st = wgt_ctl_parse(wgt_span_make(der, len), &l->ctl);
    if (WGT_SUCCEEDED(st) && l->ctl.kind != WGT_CTL_DISALLOWED)
        st = WGT_E_UNSUPPORTED;
    if (WGT_SUCCEEDED(st)) {
        l->ids = (wgt_span *)malloc((l->ctl.entries ? l->ctl.entries : 1) * sizeof *l->ids);
        if (l->ids == NULL)
            st = WGT_E_NO_MEMORY;
    }
    if (WGT_FAILED(st)) {
        free(der);
        return st;
    }
    t = l->ctl.list;
    while (n < l->ctl.entries && wgt_ctl_next(&t, &e) == WGT_OK)
        l->ids[n++] = e.id;
    l->count = n;
    qsort(l->ids, n, sizeof *l->ids, cmp_span);
    d->listed += n;
    d->nlists++;
    return WGT_OK;
}

/* Whether cert is distrusted, worked out afresh. */
static bool judge(const distrust *d, wgt_span cert)
{
    const wgt_hash_provider *hp = hasher(d);
    uint8_t id[WGT_HASH_MAX_SIZE];
    wgt_span key;
    size_t i, n;

    if (d->ncerts != 0 &&
        WGT_SUCCEEDED(wgt_hash_span(hp, wgt_pal_heap(), WGT_HASH_SHA256, cert, id, 32)) &&
        bsearch(id, d->certs, d->ncerts, 32, cmp_digest) != NULL)
        return true;
    for (i = 0; i < d->nlists; i++) {
        if (WGT_FAILED(wgt_ctl_cert_id(d->lists[i].ctl.subject_alg, cert, hp, wgt_pal_heap(), id,
                                       sizeof id, &n)))
            continue; /* a hash this list cannot be matched by */
        key = wgt_span_make(id, n);
        if (bsearch(&key, d->lists[i].ids, d->lists[i].count, sizeof key, cmp_span) != NULL)
            return true;
    }
    return false;
}

static uint64_t fnv1a(wgt_span s)
{
    uint64_t h = 0xCBF29CE484222325u;
    size_t i;

    for (i = 0; i < s.len; i++)
        h = (h ^ s.p[i]) * 0x100000001B3u;
    return h ? h : 1; /* 0 marks an empty slot */
}

/* The slot holding cert, or the empty one where it would go. */
static size_t find_slot(const distrust *d, uint64_t h, wgt_span cert)
{
    size_t i = (size_t)h & (d->seen_cap - 1);

    while (d->seen[i].h != 0 &&
           (d->seen[i].h != h || d->seen[i].len != cert.len ||
            memcmp(d->seen[i].der, cert.p, cert.len) != 0))
        i = (i + 1) & (d->seen_cap - 1);
    return i;
}

static bool grow(distrust *d)
{
    distrust_seen *old = d->seen;
    size_t old_cap = d->seen_cap, cap = old_cap ? old_cap * 2 : 1024, i;

    d->seen = (distrust_seen *)calloc(cap, sizeof *d->seen);
    if (d->seen == NULL) {
        d->seen = old;
        return false;
    }
    d->seen_cap = cap;
    for (i = 0; i < old_cap; i++)
        if (old[i].h != 0)
            d->seen[find_slot(d, old[i].h, wgt_span_make(old[i].der, old[i].len))] = old[i];
    free(old);
    return true;
}

static bool check(void *ctx, wgt_span cert)
{
    distrust *d = (distrust *)ctx;
    uint64_t h = fnv1a(cert);
    size_t i;
    bool bad;
    uint8_t *copy;

    if (d->seen_cap != 0) {
        i = find_slot(d, h, cert);
        if (d->seen[i].h != 0) {
            if (d->seen[i].bad)
                d->hits++;
            return d->seen[i].bad;
        }
    }
    bad = judge(d, cert);
    if (bad)
        d->hits++;
    /* Remember the verdict; without memory it is simply worked out again. */
    if ((d->seen_used + 1) * 2 > d->seen_cap && !grow(d))
        return bad;
    copy = (uint8_t *)malloc(cert.len ? cert.len : 1);
    if (copy == NULL)
        return bad;
    memcpy(copy, cert.p, cert.len);
    i = find_slot(d, h, cert);
    d->seen[i].h = h;
    d->seen[i].der = copy;
    d->seen[i].len = cert.len;
    d->seen[i].bad = bad;
    d->seen_used++;
    return bad;
}

static wgt_status wrap_find(void *ctx, wgt_span subject, size_t index, wgt_span *cert)
{
    const wgt_trust_store *in = ((const distrust *)ctx)->inner;
    return in->find_fn(in->ctx, subject, index, cert);
}

static wgt_status wrap_policy(void *ctx, wgt_span cert, wgt_trust_policy *out)
{
    const wgt_trust_store *in = ((const distrust *)ctx)->inner;
    return in->policy_fn != NULL ? in->policy_fn(in->ctx, cert, out) : WGT_E_NOT_FOUND;
}

const wgt_trust_store *distrust_store(distrust *d, const wgt_trust_store *inner)
{
    if (inner == NULL)
        return NULL;
    d->inner = inner;
    d->store.ctx = d;
    d->store.find_fn = wrap_find;
    d->store.policy_fn = wrap_policy;
    d->store.distrust_fn = d->ncerts != 0 || d->nlists != 0 ? check : NULL;
    return &d->store;
}

void distrust_free(distrust *d)
{
    size_t i;

    for (i = 0; i < d->nlists; i++) {
        free(d->lists[i].der);
        free(d->lists[i].ids);
    }
    forget(d);
    free(d->lists);
    free(d->certs);
    memset(d, 0, sizeof *d);
}
