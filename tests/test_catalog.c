/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for Windows catalogs and the image hashes they list, against
 * catalogs made by makecat and signed by signtool
 * (tests/data/make-fixtures.ps1), and for the certificate link cache.
 */
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_catalog.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"

#define T_AFTER_TS (FX_TS_TIME + 86400LL)

static const char k_signer[] = "SystemInfo T\xC3\xABst Signer";

/* The catalogList and catalogListMember2 OIDs, as they appear in a catalog. */
static const uint8_t k_oid_catalog_list[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37,
                                              0x0C, 0x01, 0x01 };
static const uint8_t k_oid_member_v2[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37,
                                           0x0C, 0x01, 0x03 };

static uint8_t g_buf[sizeof k_cat_v1 > sizeof k_cat_v2 ? sizeof k_cat_v1 : sizeof k_cat_v2];

static size_t find(const uint8_t *p, size_t n, const void *pat, size_t len)
{
    size_t i;

    for (i = 0; i + len <= n; i++)
        if (memcmp(p + i, pat, len) == 0)
            return i;
    return n;
}

/* The image hash a catalog lists for img; false when it cannot be computed. */
static bool image_hash(const uint8_t *img, size_t n, wgt_hash_alg alg, uint8_t out[WGT_HASH_MAX_SIZE])
{
    static wgt_authenticode ac;
    wgt_mem_reader m;
    wgt_ac_params p;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.image_algs[1] = alg; /* either slot works */
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    if (wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) != WGT_OK ||
        ac.image_status != WGT_OK)
        return false;
    memcpy(out, ac.image_digest[1], WGT_HASH_MAX_SIZE);
    return true;
}

/* How many members of kind have digest d of alg; *out gets the last. */
static unsigned count_member(const wgt_catalog *c, uint32_t kind, wgt_hash_alg alg,
                             const uint8_t *d, wgt_cat_member *out)
{
    wgt_span list = c->list;
    wgt_cat_member m;
    unsigned n = 0;

    while (wgt_catalog_next(&list, &m) == WGT_OK) {
        if (m.kind == kind && m.alg == alg && m.digest.len == wgt_hash_size(alg) &&
            memcmp(m.digest.p, d, m.digest.len) == 0) {
            n++;
            *out = m;
        }
    }
    return n;
}

static void test_image_hashes(void)
{
    static wgt_authenticode ac;
    static const uint8_t not_pe[64] = { 0 };
    wgt_mem_reader m;
    wgt_ac_params p;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();

    /* Not asked for. */
    wgt_mem_reader_init(&m, wgt_span_make(k_pe_plain, sizeof k_pe_plain));
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.image_status, WGT_E_UNSUPPORTED);

    /* A signed image: the same hash its signature records. */
    p.image_algs[0] = WGT_HASH_SHA256;
    p.image_algs[1] = WGT_HASH_SHA1;
    wgt_mem_reader_init(&m, wgt_span_make(k_pe_rsa_chain, sizeof k_pe_rsa_chain));
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.image_status, WGT_OK);
    WGT_CHECK_EQ(ac.sig[0].digest_alg, WGT_HASH_SHA256);
    WGT_CHECK(ac.sig[0].flags & WGT_AC_DIGEST_OK);
    WGT_CHECK(memcmp(ac.image_digest[0], ac.sig[0].file_digest, 32) == 0);

    /* An algorithm the provider does not know. */
    p.image_algs[1] = (wgt_hash_alg)77;
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.image_status, WGT_E_UNSUPPORTED);
    WGT_CHECK(ac.sig[0].flags & WGT_AC_DIGEST_OK);

    /* Not a PE image. */
    p.image_algs[1] = WGT_HASH_NONE;
    wgt_mem_reader_init(&m, wgt_span_make(not_pe, sizeof not_pe));
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(ac.image_status, WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_parse(void)
{
    uint8_t d[WGT_HASH_MAX_SIZE];
    wgt_catalog c;
    wgt_cat_member m;
    wgt_span list;
    size_t i, plain_len = sizeof k_pe_plain;
    unsigned kinds[4] = { 0, 0, 0, 0 };

    WGT_CHECK(plain_len % 8 != 0); /* so that the padding matters */

    WGT_CHECK(wgt_catalog_parse(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &c) == WGT_OK);
    WGT_CHECK_EQ(c.version, WGT_CAT_V2);
    WGT_CHECK(c.this_update > FX_TS_TIME - 86400LL * 2 && c.this_update < FX_TS_TIME + 86400LL * 2);
    list = c.list;
    for (i = 0; wgt_catalog_next(&list, &m) == WGT_OK; i++)
        if (m.kind < 4)
            kinds[m.kind]++;
    WGT_CHECK_EQ(i, c.members);
    WGT_CHECK_EQ(kinds[WGT_CAT_M_PE], 2);
    WGT_CHECK_EQ(kinds[WGT_CAT_M_FLAT], 1);
    WGT_CHECK_EQ(kinds[WGT_CAT_M_OTHER], 0);

    /* The unsigned image, with Windows' padding to 8 bytes; version 2
     * tags a member with its hash. */
    WGT_CHECK(image_hash(k_pe_plain, sizeof k_pe_plain, WGT_HASH_SHA256, d));
    WGT_CHECK_EQ(count_member(&c, WGT_CAT_M_PE, WGT_HASH_SHA256, d, &m), 1);
    WGT_CHECK(m.tag.len == 32 && memcmp(m.tag.p, d, 32) == 0);
    /* The signed image, without its certificate table. */
    WGT_CHECK(image_hash(k_pe_rsa_chain, sizeof k_pe_rsa_chain, WGT_HASH_SHA256, d));
    WGT_CHECK_EQ(count_member(&c, WGT_CAT_M_PE, WGT_HASH_SHA256, d, &m), 1);
    /* The text file, by its plain hash. */
    WGT_CHECK(wgt_hash_span(wgt_soft_hash_provider(), &wgt_test_heap, WGT_HASH_SHA256,
                            wgt_span_make(k_cat_text, sizeof k_cat_text), d, sizeof d) == WGT_OK);
    WGT_CHECK_EQ(count_member(&c, WGT_CAT_M_FLAT, WGT_HASH_SHA256, d, &m), 1);

    /* Version 1: SHA-1, tagged by the hash in UTF-16 hex with a NUL. */
    WGT_CHECK(wgt_catalog_parse(wgt_span_make(k_cat_v1, sizeof k_cat_v1), &c) == WGT_OK);
    WGT_CHECK_EQ(c.version, WGT_CAT_V1);
    WGT_CHECK(image_hash(k_pe_plain, sizeof k_pe_plain, WGT_HASH_SHA1, d));
    WGT_CHECK_EQ(count_member(&c, WGT_CAT_M_PE, WGT_HASH_SHA1, d, &m), 1);
    WGT_CHECK_EQ(m.tag.len, 82);
    for (i = 0; i < 20 && m.tag.len == 82; i++) {
        static const char hex[] = "0123456789ABCDEF";
        WGT_CHECK(m.tag.p[i * 4] == (uint8_t)hex[d[i] >> 4] && m.tag.p[i * 4 + 1] == 0);
        WGT_CHECK(m.tag.p[i * 4 + 2] == (uint8_t)hex[d[i] & 15] && m.tag.p[i * 4 + 3] == 0);
    }

    list = wgt_span_make(NULL, 0);
    WGT_CHECK(wgt_catalog_next(&list, &m) == WGT_E_NOT_FOUND);
    WGT_CHECK(wgt_catalog_next(NULL, &m) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_catalog_parse(wgt_span_make(k_cat_v2, sizeof k_cat_v2), NULL) ==
              WGT_E_INVALID_ARG);
}

static void test_malformed(void)
{
    static wgt_ac_sig sig;
    wgt_catalog c;
    wgt_ac_params p;
    size_t n = sizeof k_cat_v2, at, i;
    uint32_t off;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();

    /* Every truncation fails cleanly. */
    for (i = 0; i < n; i += 61) {
        WGT_CHECK(wgt_catalog_parse(wgt_span_make(k_cat_v2, i), &c) != WGT_OK);
        WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, i), &wgt_test_heap, &p, &sig) !=
                  WGT_OK);
    }

    /* An Authenticode signature is a SignedData of another content type. */
    memcpy(&off, k_pe_rsa_chain + 0x80 + 24 + 112 + 32, 4); /* the certificate table */
    WGT_CHECK(off + 8 < sizeof k_pe_rsa_chain);
    if (off + 8 < sizeof k_pe_rsa_chain) {
        wgt_span blob = wgt_span_make(k_pe_rsa_chain + off + 8, sizeof k_pe_rsa_chain - off - 8);
        WGT_CHECK(wgt_catalog_parse(blob, &c) == WGT_E_MALFORMED);
        WGT_CHECK(wgt_catalog_verify(blob, &wgt_test_heap, &p, &sig) == WGT_E_MALFORMED);
    }

    /* A trust list of something else, and an unknown subject algorithm. */
    memcpy(g_buf, k_cat_v2, n);
    at = find(g_buf, n, k_oid_catalog_list, sizeof k_oid_catalog_list);
    WGT_CHECK(at < n);
    if (at < n) {
        g_buf[at + sizeof k_oid_catalog_list - 1] = 0x7F;
        WGT_CHECK(wgt_catalog_parse(wgt_span_make(g_buf, n), &c) == WGT_E_UNSUPPORTED);
    }
    memcpy(g_buf, k_cat_v2, n);
    at = find(g_buf, n, k_oid_member_v2, sizeof k_oid_member_v2);
    WGT_CHECK(at < n);
    if (at < n) {
        g_buf[at + sizeof k_oid_member_v2 - 1] = 0x7F;
        WGT_CHECK(wgt_catalog_parse(wgt_span_make(g_buf, n), &c) == WGT_E_UNSUPPORTED);
    }

    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, n), &wgt_test_heap, NULL, &sig) ==
              WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, n), NULL, &p, &sig) ==
              WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, n), &wgt_test_heap, &p, NULL) ==
              WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* A link cache that remembers up to 8 pairs, comparing them byte for byte. */
typedef struct pairs {
    wgt_span cert[8], issuer[8];
    unsigned n, stores, hits;
} pairs;

static bool span_same(wgt_span a, wgt_span b)
{
    return a.len == b.len && memcmp(a.p, b.p, a.len) == 0;
}

static bool pairs_lookup(void *ctx, wgt_span cert, wgt_span issuer)
{
    pairs *t = (pairs *)ctx;
    unsigned i;

    for (i = 0; i < t->n; i++)
        if (span_same(t->cert[i], cert) && span_same(t->issuer[i], issuer)) {
            t->hits++;
            return true;
        }
    return false;
}

static void pairs_store(void *ctx, wgt_span cert, wgt_span issuer)
{
    pairs *t = (pairs *)ctx;

    t->stores++;
    if (t->n < 8) {
        t->cert[t->n] = cert;
        t->issuer[t->n++] = issuer;
    }
}

static void test_verify(void)
{
    static wgt_ac_sig sig;
    const uint32_t ok = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID | WGT_AC_S_EKU |
                        WGT_AC_S_TRUSTED;
    wgt_span certs[1], subjects[1];
    wgt_trust_list trust;
    wgt_ac_link_cache cache;
    wgt_ac_params p;
    wgt_cat_member m;
    wgt_catalog c;
    pairs t;
    uint8_t d[WGT_HASH_MAX_SIZE];
    size_t bad, n, at;
    unsigned first;

    certs[0] = wgt_span_make(k_cert_root, sizeof k_cert_root);
    wgt_trust_list_init(&trust, certs, subjects, 1, &bad);
    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = T_AFTER_TS;
    p.trust = &trust.store;

    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &wgt_test_heap, &p,
                                 &sig) == WGT_OK);
    WGT_CHECK_EQ(sig.flags, WGT_AC_CONTENT_OK | WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(sig.signer.flags & ok, ok);
    WGT_CHECK_EQ(sig.signer_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(sig.digest_len, 0);
    WGT_CHECK_EQ(sig.digest_alg, WGT_HASH_NONE);
    WGT_CHECK(sig.signer.name_len == sizeof k_signer - 1 &&
              memcmp(sig.signer.name, k_signer, sizeof k_signer - 1) == 0);
    WGT_CHECK_EQ(sig.ts.kind, WGT_AC_TS_RFC3161);
    WGT_CHECK(sig.ts.flags & WGT_AC_TS_VERIFIED);
    WGT_CHECK_EQ(sig.ts.time, FX_TS_TIME);

    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v1, sizeof k_cat_v1), &wgt_test_heap, &p,
                                 &sig) == WGT_OK);
    WGT_CHECK_EQ(sig.flags, WGT_AC_CONTENT_OK | WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(sig.signer.flags & ok, ok);

    /* Without a trust store, trust is not judged. */
    p.trust = NULL;
    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &wgt_test_heap, &p,
                                 &sig) == WGT_OK);
    WGT_CHECK_EQ(sig.signer.trust_status, WGT_E_UNSUPPORTED);
    p.trust = &trust.store;

    /* A changed member still parses, but the signature no longer covers it. */
    n = sizeof k_cat_v2;
    memcpy(g_buf, k_cat_v2, n);
    WGT_CHECK(image_hash(k_pe_plain, sizeof k_pe_plain, WGT_HASH_SHA256, d));
    /* Version 2 has it twice: as the tag, and in SpcIndirectDataContent. */
    at = find(g_buf, n, d, 32);
    WGT_CHECK(at < n);
    for (; at < n; at = find(g_buf, n, d, 32))
        g_buf[at + 31] ^= 1;
    WGT_CHECK(wgt_catalog_parse(wgt_span_make(g_buf, n), &c) == WGT_OK);
    WGT_CHECK_EQ(count_member(&c, WGT_CAT_M_PE, WGT_HASH_SHA256, d, &m), 0);
    WGT_CHECK(wgt_catalog_verify(wgt_span_make(g_buf, n), &wgt_test_heap, &p, &sig) == WGT_OK);
    WGT_CHECK_EQ(sig.flags & WGT_AC_CONTENT_OK, 0);
    WGT_CHECK(sig.signer.flags & WGT_AC_S_SIG_OK); /* the signed attributes are intact */

    /* The link cache: each verified link is stored, then found. */
    memset(&t, 0, sizeof t);
    cache.ctx = &t;
    cache.lookup_fn = pairs_lookup;
    cache.store_fn = pairs_store;
    p.links = &cache;
    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &wgt_test_heap, &p,
                                 &sig) == WGT_OK);
    WGT_CHECK(t.stores >= 3); /* signer to intermediate to root, and the authority to root */
    WGT_CHECK_EQ(t.hits, 0);
    first = t.stores;
    WGT_CHECK(wgt_catalog_verify(wgt_span_make(k_cat_v2, sizeof k_cat_v2), &wgt_test_heap, &p,
                                 &sig) == WGT_OK);
    WGT_CHECK_EQ(t.stores, first);
    WGT_CHECK_EQ(t.hits, first);
    WGT_CHECK_EQ(sig.signer.flags & ok, ok);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

void test_catalog(void)
{
    test_image_hashes();
    test_parse();
    test_malformed();
    test_verify();
}
