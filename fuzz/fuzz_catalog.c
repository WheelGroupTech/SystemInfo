/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_catalog.c - libFuzzer target for Windows catalogs: the trust list
 * parser, the member walk, and the catalog's signature.
 *
 * Seeds: fuzz/corpus/catalog (makecat catalogs signed by signtool, from
 * tests/data/make-fixtures.ps1). The signature is checked without a trust
 * store, then with every certificate-shaped piece of the input as an
 * anchor and a link cache that remembers what it is given.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_catalog.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"

#define MAX_ANCHORS 16u
#define MAX_LINKS 16u

static size_t g_live;

static void *fz_alloc(void *ctx, size_t size)
{
    void *p;
    (void)ctx;
    p = malloc(size);
    if (p != NULL)
        g_live++;
    return p;
}

static void fz_free(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    (void)size;
    if (ptr != NULL) {
        g_live--;
        free(ptr);
    }
}

static const wgt_alloc g_heap = { NULL, fz_alloc, fz_free };

/* An exact link cache: spans into the input, compared byte for byte. */
typedef struct link_set {
    wgt_span cert[MAX_LINKS], issuer[MAX_LINKS];
    size_t n;
} link_set;

static bool same(wgt_span a, wgt_span b)
{
    return a.len == b.len && memcmp(a.p, b.p, a.len) == 0;
}

static bool links_lookup(void *ctx, wgt_span cert, wgt_span issuer)
{
    link_set *l = (link_set *)ctx;
    size_t i;

    for (i = 0; i < l->n; i++)
        if (same(l->cert[i], cert) && same(l->issuer[i], issuer))
            return true;
    return false;
}

static void links_store(void *ctx, wgt_span cert, wgt_span issuer)
{
    link_set *l = (link_set *)ctx;

    if (l->n < MAX_LINKS) {
        l->cert[l->n] = cert;
        l->issuer[l->n++] = issuer;
    }
}

static void check_signer(const wgt_ac_signer *r, bool trust)
{
    if (((r->flags & WGT_AC_S_SIG_OK) != 0) != (r->status == WGT_OK))
        WGT_FUZZ_TRAP();
    if (((r->flags & WGT_AC_S_CHAIN_OK) != 0) != (r->chain_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if (((r->flags & WGT_AC_S_VALID) != 0) != (r->time_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if (((r->flags & WGT_AC_S_TRUSTED) != 0) != (r->trust_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if (!trust && r->trust_status != WGT_E_UNSUPPORTED && r->trust_status != WGT_E_NOT_FOUND)
        WGT_FUZZ_TRAP();
    if ((r->flags & WGT_AC_S_TRUSTED) && !(r->flags & WGT_AC_S_CHAIN_OK))
        WGT_FUZZ_TRAP();
    if (r->name_len > WGT_AC_NAME_MAX || r->root_name_len > WGT_AC_NAME_MAX ||
        r->expired_name_len > WGT_AC_NAME_MAX)
        WGT_FUZZ_TRAP();
}

static void check_sig(const wgt_ac_sig *g, wgt_status st, bool trust)
{
    if (g_live != 0)
        WGT_FUZZ_TRAP(); /* every allocation released, on every path */
    if (st != g->status)
        WGT_FUZZ_TRAP();
    /* A catalog has no image hash. */
    if (g->digest_len != 0 || g->digest_alg != WGT_HASH_NONE || (g->flags & WGT_AC_DIGEST_OK))
        WGT_FUZZ_TRAP();
    if (g->signers == 0)
        return;
    check_signer(&g->signer, trust);
    check_signer(&g->ts.tsa, trust);
    if ((g->signer.flags & WGT_AC_S_BARE_DIGEST) ||
        ((g->ts.tsa.flags & WGT_AC_S_BARE_DIGEST) && g->ts.kind != WGT_AC_TS_PKCS9))
        WGT_FUZZ_TRAP();
    if ((g->flags & WGT_AC_TIME_FROM_TS) && !(g->ts.flags & WGT_AC_TS_VERIFIED))
        WGT_FUZZ_TRAP();
}

/* Every 30 82 xx xx in data that fits, up to MAX_ANCHORS of them. */
static size_t find_sequences(const uint8_t *data, size_t size, wgt_span *out)
{
    size_t i, k = 0;

    for (i = 0; i + 4 <= size && k < MAX_ANCHORS; i++) {
        size_t len;
        if (data[i] != 0x30 || data[i + 1] != 0x82)
            continue;
        len = 4u + ((size_t)data[i + 2] << 8 | data[i + 3]);
        if (len <= size - i)
            out[k++] = wgt_span_make(data + i, len);
    }
    return k;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static wgt_ac_sig sig;
    wgt_span der = wgt_span_make(data, size), list, certs[MAX_ANCHORS], subjects[MAX_ANCHORS];
    wgt_trust_list trust;
    wgt_ac_link_cache cache;
    link_set links;
    wgt_catalog cat;
    wgt_cat_member m;
    wgt_ac_params p;
    wgt_status st;
    uint32_t n = 0;
    size_t k, bad;

    st = wgt_catalog_parse(der, &cat);
    if (st == WGT_OK) {
        if (cat.version != WGT_CAT_V1 && cat.version != WGT_CAT_V2)
            WGT_FUZZ_TRAP();
        list = cat.list;
        while ((st = wgt_catalog_next(&list, &m)) == WGT_OK) {
            n++;
            if (m.kind > WGT_CAT_M_OTHER)
                WGT_FUZZ_TRAP();
            if (m.kind == WGT_CAT_M_NONE && (m.digest.len != 0 || m.alg != WGT_HASH_NONE))
                WGT_FUZZ_TRAP();
            if (m.alg != WGT_HASH_NONE && m.digest.len != wgt_hash_size(m.alg))
                WGT_FUZZ_TRAP();
        }
        /* The parse walked the list, so the walk cannot fail. */
        if (st != WGT_E_NOT_FOUND || n != cat.members || list.len != 0)
            WGT_FUZZ_TRAP();
    }

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = 1767225600; /* 2026-01-01 */
    st = wgt_catalog_verify(der, &g_heap, &p, &sig);
    check_sig(&sig, st, false);
    if (sig.signers == 0)
        return 0;

    k = find_sequences(data, size, certs);
    wgt_trust_list_init(&trust, certs, subjects, k, &bad);
    memset(&links, 0, sizeof links);
    cache.ctx = &links;
    cache.lookup_fn = links_lookup;
    cache.store_fn = links_store;
    p.trust = &trust.store;
    p.links = &cache;
    st = wgt_catalog_verify(der, &g_heap, &p, &sig);
    check_sig(&sig, st, true);
    /* With every link now cached, the outcome is the same. */
    {
        static wgt_ac_sig again;
        st = wgt_catalog_verify(der, &g_heap, &p, &again);
        check_sig(&again, st, true);
        if (again.flags != sig.flags || again.signer.flags != sig.signer.flags ||
            again.ts.flags != sig.ts.flags || again.ts.tsa.flags != sig.ts.tsa.flags)
            WGT_FUZZ_TRAP();
    }
    return 0;
}
