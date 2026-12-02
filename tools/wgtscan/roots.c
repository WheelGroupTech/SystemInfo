/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots.c - trusted certificates from PEM and DER files.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_ctl.h"
#include "wgt/wgt_pal.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_soft_hash.h"
#include "pem.h"
#include "roots.h"

static wgt_status own(roots *r, uint8_t *buf);

wgt_status roots_add(roots *r, const uint8_t *der, size_t len)
{
    uint8_t *copy;

    if (len == 0)
        return WGT_E_MALFORMED;
    if (r->count == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 64;
        wgt_span *c = (wgt_span *)realloc(r->certs, cap * sizeof *c);
        wgt_trust_policy *pol;
        if (c == NULL)
            return WGT_E_NO_MEMORY;
        r->certs = c;
        pol = (wgt_trust_policy *)realloc(r->policies, cap * sizeof *pol);
        if (pol == NULL)
            return WGT_E_NO_MEMORY;
        r->policies = pol;
        r->cap = cap;
    }
    copy = (uint8_t *)malloc(len);
    if (copy == NULL)
        return WGT_E_NO_MEMORY;
    memcpy(copy, der, len);
    memset(&r->policies[r->count], 0, sizeof r->policies[r->count]);
    r->certs[r->count++] = wgt_span_make(copy, len);
    return WGT_OK;
}

wgt_status roots_add_policy(roots *r, size_t i, uint32_t id, const uint8_t *v, size_t len)
{
    uint8_t *copy;
    wgt_trust_policy p;

    if (i >= r->count)
        return WGT_E_INVALID_ARG;
    copy = (uint8_t *)malloc(len ? len : 1);
    if (copy == NULL)
        return WGT_E_NO_MEMORY;
    memcpy(copy, v, len);
    if (WGT_FAILED(own(r, copy))) {
        free(copy);
        return WGT_E_NO_MEMORY;
    }
    p = r->policies[i];
    if (WGT_SUCCEEDED(wgt_trust_policy_set(&p, id, wgt_span_make(copy, len))))
        r->policies[i] = p;
    return WGT_OK;
}

/* Keeps buf until roots_free. */
static wgt_status own(roots *r, uint8_t *buf)
{
    if (r->nowned == r->owned_cap) {
        size_t cap = r->owned_cap ? r->owned_cap * 2 : 64;
        uint8_t **o = (uint8_t **)realloc(r->owned, cap * sizeof *o);
        if (o == NULL)
            return WGT_E_NO_MEMORY;
        r->owned = o;
        r->owned_cap = cap;
    }
    r->owned[r->nowned++] = buf;
    return WGT_OK;
}

wgt_status roots_apply_ctl(roots *r, uint8_t *der, size_t len, size_t *named)
{
    uint8_t id[WGT_HASH_MAX_SIZE];
    wgt_ctl ctl;
    wgt_ctl_entry e;
    wgt_trust_policy p;
    wgt_span t;
    wgt_status st;
    size_t i, n;

    *named = 0;
    st = wgt_ctl_parse(wgt_span_make(der, len), &ctl);
    if (WGT_SUCCEEDED(st) && ctl.kind != WGT_CTL_ROOTS)
        st = WGT_E_UNSUPPORTED;
    if (WGT_SUCCEEDED(st))
        st = own(r, der);
    if (WGT_FAILED(st)) {
        free(der);
        return st;
    }
    /* A few hundred roots against a few hundred entries: no index needed. */
    for (i = 0; i < r->count; i++) {
        if (WGT_FAILED(wgt_ctl_cert_id(ctl.subject_alg, r->certs[i], wgt_soft_hash_provider(),
                                       wgt_pal_heap(), id, sizeof id, &n)))
            continue;
        t = ctl.list;
        while (wgt_ctl_next(&t, &e) == WGT_OK) {
            if (e.id.len != n || memcmp(e.id.p, id, n) != 0)
                continue;
            if (WGT_SUCCEEDED(wgt_ctl_root_policy(e.attrs, &p))) {
                r->policies[i] = p;
                (*named)++;
            }
            break;
        }
    }
    return WGT_OK;
}

size_t roots_restricted(const roots *r)
{
    size_t i, n = 0;

    for (i = 0; i < r->count; i++)
        if (r->policies[i].flags != 0)
            n++;
    return n;
}

static wgt_status add_one(void *ctx, const uint8_t *der, size_t len)
{
    return roots_add((roots *)ctx, der, len);
}

wgt_status roots_load_file(roots *r, const char *path, size_t *added)
{
    uint8_t *buf;
    size_t n;
    wgt_status st;

    *added = 0;
    st = read_small_file(path, &buf, &n);
    if (WGT_FAILED(st))
        return st;
    st = der_each(buf, n, "CERTIFICATE", add_one, r, added);
    free(buf);
    return st;
}

const wgt_trust_store *roots_store(roots *r)
{
    if (r->count == 0)
        return NULL;
    free(r->subjects);
    r->subjects = (wgt_span *)calloc(r->count, sizeof *r->subjects);
    if (r->subjects == NULL)
        return NULL;
    wgt_trust_list_init(&r->list, r->certs, r->subjects, r->count, &r->bad);
    wgt_trust_list_set_policies(&r->list, r->policies);
    return &r->list.store;
}

void roots_free(roots *r)
{
    size_t i;

    for (i = 0; i < r->count; i++)
        free((void *)r->certs[i].p);
    for (i = 0; i < r->nowned; i++)
        free(r->owned[i]);
    free(r->certs);
    free(r->subjects);
    free(r->policies);
    free(r->owned);
    memset(r, 0, sizeof *r);
}
