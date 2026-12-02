/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * revocation.c - CRLs from files and directories, and a cached revocation
 * source over them.
 *
 * Every link of every chain is looked up, and judging one means checking
 * the signatures of the CRLs from its issuer, so answers are cached. The
 * cache is keyed by a fast hash but compares both certificates in full, so
 * a crafted collision cannot borrow another certificate's answer.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "pem.h"
#include "revocation.h"
#include "walk.h"

wgt_status revocation_add(revocation *r, const uint8_t *der, size_t len, bool *added)
{
    wgt_span in = wgt_span_make(der, len);
    wgt_crl c;
    uint8_t *copy;
    size_t i;

    *added = false;
    if (WGT_FAILED(wgt_crl_parse(&in, &c)) || in.len != 0)
        return WGT_E_MALFORMED;
    for (i = 0; i < r->count; i++)
        if (r->crls[i].len == len && memcmp(r->crls[i].p, der, len) == 0)
            return WGT_OK;
    if (r->count == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 64;
        wgt_span *n = (wgt_span *)realloc(r->crls, cap * sizeof *n);
        if (n == NULL)
            return WGT_E_NO_MEMORY;
        r->crls = n;
        r->cap = cap;
    }
    copy = (uint8_t *)malloc(len);
    if (copy == NULL)
        return WGT_E_NO_MEMORY;
    memcpy(copy, der, len);
    r->crls[r->count++] = wgt_span_make(copy, len);
    r->entries += c.count;
    *added = true;
    return WGT_OK;
}

typedef struct add_ctx {
    revocation *r;
    size_t added;
} add_ctx;

static wgt_status add_one(void *ctx, const uint8_t *der, size_t len)
{
    add_ctx *x = (add_ctx *)ctx;
    bool added;
    wgt_status st = revocation_add(x->r, der, len, &added);

    if (added)
        x->added++;
    return st;
}

/* Adds the CRLs in one file; WGT_E_MALFORMED when it holds none. */
static wgt_status load_file(revocation *r, const char *path, size_t *added)
{
    add_ctx x;
    uint8_t *buf;
    size_t n, found;
    wgt_status st;

    *added = 0;
    st = read_small_file(path, &buf, &n);
    if (WGT_FAILED(st))
        return st;
    x.r = r;
    x.added = 0;
    st = der_each(buf, n, "X509 CRL", add_one, &x, &found);
    free(buf);
    *added = x.added;
    return st;
}

typedef struct dir_ctx {
    revocation *r;
    size_t added;
    wgt_status st; /* a failure that stops the load (no memory) */
} dir_ctx;

static void on_file(void *ctx, const char *path, const walk_entry *e)
{
    dir_ctx *x = (dir_ctx *)ctx;
    size_t added;
    wgt_status st;

    if (WGT_FAILED(x->st))
        return;
    if (WGT_FAILED(e->status)) {
        x->r->skipped++;
        return;
    }
    st = load_file(x->r, path, &added);
    x->added += added;
    if (st == WGT_E_NO_MEMORY)
        x->st = st;
    else if (WGT_FAILED(st))
        x->r->skipped++; /* not a CRL: a certificate, an OCSP response, ... */
}

wgt_status revocation_load(revocation *r, const char *path, size_t *added)
{
    dir_ctx x;
    walk_opts opts;
    wgt_file *f;
    wgt_status st;

    *added = 0;
    st = wgt_file_open(path, &f);
    if (WGT_SUCCEEDED(st)) {
        /* One file, named on purpose: it must hold CRLs. */
        wgt_file_close(f);
        return load_file(r, path, added);
    }
    if (st != WGT_E_NOT_REGULAR)
        return st;
    memset(&x, 0, sizeof x);
    x.r = r;
    memset(&opts, 0, sizeof opts);
    st = walk_path(path, &opts, on_file, &x);
    *added = x.added;
    return WGT_FAILED(x.st) ? x.st : st;
}

static uint64_t fnv1a(uint64_t h, wgt_span s)
{
    size_t i;

    for (i = 0; i < s.len; i++) {
        h ^= s.p[i];
        h *= 0x100000001B3ull;
    }
    return h;
}

static size_t find_slot(const revocation *r, uint64_t h, wgt_span cert, wgt_span issuer)
{
    size_t i = (size_t)h & (r->seen_cap - 1);
    const rev_seen *e;

    for (;; i = (i + 1) & (r->seen_cap - 1)) {
        e = &r->seen[i];
        if (e->h == 0)
            return i;
        if (e->h == h && e->cert_len == cert.len && e->issuer_len == issuer.len &&
            memcmp(e->der, cert.p, cert.len) == 0 &&
            memcmp(e->der + cert.len, issuer.p, issuer.len) == 0)
            return i;
    }
}

static bool grow(revocation *r)
{
    rev_seen *old = r->seen;
    size_t old_cap = r->seen_cap, cap = old_cap ? old_cap * 2 : 1024, i, j;

    r->seen = (rev_seen *)calloc(cap, sizeof *r->seen);
    if (r->seen == NULL) {
        r->seen = old;
        return false;
    }
    r->seen_cap = cap;
    for (i = 0; i < old_cap; i++) {
        if (old[i].h == 0)
            continue;
        for (j = (size_t)old[i].h & (cap - 1); r->seen[j].h != 0; j = (j + 1) & (cap - 1))
            ;
        r->seen[j] = old[i];
    }
    free(old);
    return true;
}

static void cached_check(void *ctx, wgt_span cert, wgt_span issuer, wgt_rev_info *out)
{
    revocation *r = (revocation *)ctx;
    uint64_t h = fnv1a(fnv1a(0xCBF29CE484222325ull, cert), issuer);
    rev_seen *e;
    size_t i;

    if (h == 0)
        h = 1;
    if (r->seen_cap != 0) {
        i = find_slot(r, h, cert, issuer);
        if (r->seen[i].h != 0) {
            *out = r->seen[i].info;
            return;
        }
    }
    r->list.source.check_fn(r->list.source.ctx, cert, issuer, out);
    if ((r->seen_used + 1) * 2 > r->seen_cap && !grow(r))
        return; /* not cached, which is only slower */
    i = find_slot(r, h, cert, issuer);
    e = &r->seen[i];
    e->der = (uint8_t *)malloc(cert.len + issuer.len);
    if (e->der == NULL)
        return;
    memcpy(e->der, cert.p, cert.len);
    memcpy(e->der + cert.len, issuer.p, issuer.len);
    e->h = h;
    e->cert_len = cert.len;
    e->issuer_len = issuer.len;
    e->info = *out;
    r->seen_used++;
}

const wgt_revocation_source *revocation_source(revocation *r, const wgt_hash_provider *hp,
                                               const wgt_pubkey_provider *kp, const wgt_alloc *a)
{
    if (r->count == 0)
        return NULL;
    free(r->issuers);
    r->issuers = (wgt_span *)calloc(r->count, sizeof *r->issuers);
    if (r->issuers == NULL)
        return NULL;
    wgt_crl_list_init(&r->list, r->crls, r->issuers, r->count, hp, kp, a, NULL);
    r->source.ctx = r;
    r->source.check_fn = cached_check;
    return &r->source;
}

void revocation_free(revocation *r)
{
    size_t i;

    for (i = 0; i < r->count; i++)
        free((void *)r->crls[i].p);
    for (i = 0; i < r->seen_cap; i++)
        free(r->seen[i].der);
    free(r->crls);
    free(r->issuers);
    free(r->seen);
    memset(r, 0, sizeof *r);
}
