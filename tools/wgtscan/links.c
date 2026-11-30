/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * links.c - an open-addressing set of verified certificate links.
 *
 * A link is stored as the SHA-256 of the certificate and of its issuer, so
 * a lookup matches only certificates identical to those verified.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_soft_hash.h"
#include "links.h"

static bool make_key(wgt_span cert, wgt_span issuer, uint8_t key[64])
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();

    return WGT_SUCCEEDED(wgt_hash_span(hp, wgt_pal_heap(), WGT_HASH_SHA256, cert, key, 32)) &&
           WGT_SUCCEEDED(wgt_hash_span(hp, wgt_pal_heap(), WGT_HASH_SHA256, issuer, key + 32, 32));
}

static bool is_empty(const uint8_t *k)
{
    static const uint8_t zero[64] = { 0 };
    return memcmp(k, zero, 64) == 0;
}

/* The slot holding key, or the empty slot where it would go. */
static size_t slot(const links *l, const uint8_t *key)
{
    size_t i;

    memcpy(&i, key, sizeof i); /* a SHA-256 output is already well mixed */
    for (i &= l->cap - 1; !is_empty(l->keys[i]) && memcmp(l->keys[i], key, 64) != 0;
         i = (i + 1) & (l->cap - 1))
        ;
    return i;
}

static bool grow(links *l)
{
    size_t cap = l->cap ? l->cap * 2 : 256, i, old_cap = l->cap;
    uint8_t (*old)[64] = l->keys;

    l->keys = (uint8_t (*)[64])calloc(cap, 64);
    if (l->keys == NULL) {
        l->keys = old;
        return false;
    }
    l->cap = cap;
    for (i = 0; i < old_cap; i++)
        if (!is_empty(old[i]))
            memcpy(l->keys[slot(l, old[i])], old[i], 64);
    free(old);
    return true;
}

static bool lookup(void *ctx, wgt_span cert, wgt_span issuer)
{
    links *l = (links *)ctx;
    uint8_t key[64];

    if (l->cap == 0 || !make_key(cert, issuer, key))
        return false;
    if (is_empty(l->keys[slot(l, key)]))
        return false;
    l->hits++;
    return true;
}

static void store(void *ctx, wgt_span cert, wgt_span issuer)
{
    links *l = (links *)ctx;
    uint8_t key[64];
    size_t i;

    if (!make_key(cert, issuer, key) || is_empty(key))
        return;
    if ((l->used + 1) * 2 > l->cap && !grow(l))
        return; /* not cached; it is verified again next time */
    i = slot(l, key);
    if (is_empty(l->keys[i])) {
        memcpy(l->keys[i], key, 64);
        l->used++;
    }
}

void links_init(links *l)
{
    memset(l, 0, sizeof *l);
    l->cache.ctx = l;
    l->cache.lookup_fn = lookup;
    l->cache.store_fn = store;
}

void links_free(links *l)
{
    free(l->keys);
    memset(l, 0, sizeof *l);
}
