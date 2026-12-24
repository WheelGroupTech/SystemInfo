/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Tests for the comparing providers and the provider self-test, with fake
 * secondary providers that fail or lie in each way one can. */
#include <string.h>

#include "wgt_test.h"

#include "wgt/wgt_compare.h"
#include "wgt/wgt_selftest.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

/* ---- A fake provider: the portable one, with a fault --------------------- */

typedef struct fake {
    wgt_status init_st, update_st, final_st; /* what to fail with; WGT_OK: do not */
    bool flip;             /* change the digest */
    bool force_verify;     /* answer verify_st without checking */
    wgt_status verify_st;
    int live;              /* hashes begun and not yet ended */
} fake;

static wgt_status fake_init(void *ctx, void *state, wgt_hash_alg alg)
{
    fake *f = (fake *)ctx;
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    wgt_status st = WGT_FAILED(f->init_st) ? f->init_st : hp->init_fn(hp->ctx, state, alg);

    if (WGT_SUCCEEDED(st))
        f->live++;
    return st;
}

static wgt_status fake_update(void *ctx, void *state, const void *data, size_t len)
{
    fake *f = (fake *)ctx;
    const wgt_hash_provider *hp = wgt_soft_hash_provider();

    WGT_CHECK(f->live == 1);
    return WGT_FAILED(f->update_st) ? f->update_st : hp->update_fn(hp->ctx, state, data, len);
}

static wgt_status fake_final(void *ctx, void *state, uint8_t *digest, size_t len)
{
    fake *f = (fake *)ctx;
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    wgt_status st;

    WGT_CHECK(f->live == 1);
    f->live--;
    if (WGT_FAILED(f->final_st)) {
        hp->abort_fn(hp->ctx, state);
        return f->final_st;
    }
    st = hp->final_fn(hp->ctx, state, digest, len);
    if (f->flip)
        digest[0] ^= 1u;
    return st;
}

static void fake_abort(void *ctx, void *state)
{
    fake *f = (fake *)ctx;
    const wgt_hash_provider *hp = wgt_soft_hash_provider();

    WGT_CHECK(f->live == 1);
    f->live--;
    hp->abort_fn(hp->ctx, state);
}

static wgt_status fake_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                              const wgt_sig_alg *alg, const uint8_t *digest, size_t digest_len,
                              wgt_span sig)
{
    const fake *f = (const fake *)ctx;
    const wgt_pubkey_provider *kp = wgt_soft_pubkey_provider();

    if (f->force_verify)
        return f->verify_st;
    return kp->verify_fn(kp->ctx, scratch, key, alg, digest, digest_len, sig);
}

static wgt_hash_provider fake_hash(fake *f)
{
    wgt_hash_provider hp = { NULL, 0, fake_init, fake_update, fake_final, fake_abort };
    hp.ctx = f;
    hp.state_size = wgt_soft_hash_provider()->state_size;
    return hp;
}

static wgt_pubkey_provider fake_pubkey(fake *f)
{
    wgt_pubkey_provider kp = { NULL, 0, fake_verify };
    kp.ctx = f;
    kp.scratch_size = wgt_soft_pubkey_provider()->scratch_size;
    return kp;
}

/* ---- The observer -------------------------------------------------------- */

typedef struct seen {
    unsigned events;
    unsigned results[4]; /* by wgt_cmp_result */
    wgt_cmp_event last;
} seen;

static void observe(void *ctx, const wgt_cmp_event *e)
{
    seen *s = (seen *)ctx;
    s->events++;
    s->results[e->result]++;
    s->last = *e;
}

/* ---- Hashes -------------------------------------------------------------- */

/* Hashes "abc" with fakes a and b compared, and returns the one event. */
static wgt_cmp_result hash_with(fake *a, fake *b, wgt_status want, bool intact)
{
    wgt_hash_provider h1 = fake_hash(a), h2 = fake_hash(b);
    wgt_compare c;
    seen s;
    uint8_t d[WGT_HASH_MAX_SIZE], ref[WGT_HASH_MAX_SIZE];
    wgt_span abc = wgt_span_make("abc", 3);

    memset(&s, 0, sizeof s);
    memset(d, 0, sizeof d);
    WGT_CHECK(wgt_compare_init(&c, &h1, wgt_soft_pubkey_provider(), &h2,
                               wgt_soft_pubkey_provider(), observe, &s) == WGT_OK);
    WGT_CHECK(wgt_hash_span(&c.hash, &wgt_test_heap, WGT_HASH_SHA256, abc, d, sizeof d) == want);
    WGT_CHECK_EQ(s.events, 1);
    WGT_CHECK(s.last.op == WGT_CMP_HASH && s.last.hash == WGT_HASH_SHA256);
    WGT_CHECK_EQ(a->live, 0); /* every hash begun was ended exactly once */
    WGT_CHECK_EQ(b->live, 0);
    if (intact) {
        WGT_CHECK(wgt_hash_span(wgt_soft_hash_provider(), &wgt_test_heap, WGT_HASH_SHA256, abc,
                                ref, sizeof ref) == WGT_OK);
        WGT_CHECK(memcmp(d, ref, 32) == 0);
    }
    return s.last.result;
}

static void test_hashes(void)
{
    static const wgt_status k_fail[] = { WGT_E_IO, WGT_E_NO_MEMORY, WGT_E_INVALID_ARG };
    size_t i;
    fake a, b;

    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    WGT_CHECK(hash_with(&a, &b, WGT_OK, true) == WGT_CMP_AGREE);
    b.flip = true;
    WGT_CHECK(hash_with(&a, &b, WGT_OK, true) == WGT_CMP_CONFLICT);
    b.flip = false;

    /* A secondary failure at any step leaves the primary's result alone. */
    for (i = 0; i < WGT_ARRAY_COUNT(k_fail); i++) {
        memset(&b, 0, sizeof b);
        b.init_st = k_fail[i];
        WGT_CHECK(hash_with(&a, &b, WGT_OK, true) == WGT_CMP_ERROR);
        b.init_st = WGT_OK;
        b.update_st = k_fail[i];
        WGT_CHECK(hash_with(&a, &b, WGT_OK, true) == WGT_CMP_ERROR);
        b.update_st = WGT_OK;
        b.final_st = k_fail[i];
        WGT_CHECK(hash_with(&a, &b, WGT_OK, true) == WGT_CMP_ERROR);
    }
    memset(&b, 0, sizeof b);
    b.init_st = WGT_E_UNSUPPORTED;
    WGT_CHECK(hash_with(&a, &b, WGT_OK, true) == WGT_CMP_NOT_COMPARED);

    /* A primary failure is passed on. */
    memset(&b, 0, sizeof b);
    a.init_st = WGT_E_UNSUPPORTED;
    WGT_CHECK(hash_with(&a, &b, WGT_E_UNSUPPORTED, false) == WGT_CMP_NOT_COMPARED);
    a.init_st = WGT_E_IO;
    WGT_CHECK(hash_with(&a, &b, WGT_E_IO, false) == WGT_CMP_ERROR);
    a.init_st = WGT_OK;
    a.final_st = WGT_E_IO;
    WGT_CHECK(hash_with(&a, &b, WGT_E_IO, false) == WGT_CMP_ERROR);
}

/* A hash the caller gives up on is reported only if the secondary had failed. */
static void test_abort(void)
{
    fake a, b;
    wgt_hash_provider h1, h2;
    wgt_compare c;
    seen s;
    void *state;

    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    memset(&s, 0, sizeof s);
    h1 = fake_hash(&a);
    h2 = fake_hash(&b);
    WGT_CHECK(wgt_compare_init(&c, &h1, wgt_soft_pubkey_provider(), &h2,
                               wgt_soft_pubkey_provider(), observe, &s) == WGT_OK);
    state = wgt_alloc_bytes(&wgt_test_heap, c.hash.state_size);
    WGT_CHECK(state != NULL);
    if (state == NULL)
        return;
    WGT_CHECK(c.hash.init_fn(c.hash.ctx, state, WGT_HASH_SHA1) == WGT_OK);
    WGT_CHECK(c.hash.update_fn(c.hash.ctx, state, "x", 1) == WGT_OK);
    c.hash.abort_fn(c.hash.ctx, state);
    WGT_CHECK_EQ(s.events, 0);
    b.update_st = WGT_E_IO;
    WGT_CHECK(c.hash.init_fn(c.hash.ctx, state, WGT_HASH_SHA1) == WGT_OK);
    WGT_CHECK(c.hash.update_fn(c.hash.ctx, state, "x", 1) == WGT_OK);
    WGT_CHECK(c.hash.update_fn(c.hash.ctx, state, "x", 1) == WGT_OK); /* b is not asked again */
    c.hash.abort_fn(c.hash.ctx, state);
    WGT_CHECK_EQ(s.events, 1);
    WGT_CHECK(s.last.result == WGT_CMP_ERROR && s.last.secondary == WGT_E_IO);
    WGT_CHECK_EQ(a.live, 0);
    WGT_CHECK_EQ(b.live, 0);
    wgt_free_bytes(&wgt_test_heap, state, c.hash.state_size);
}

/* ---- Signatures ---------------------------------------------------------- */

static void test_verify(void)
{
    /* What each side says, and what comes of it. */
    static const struct {
        wgt_status a, b;
        wgt_cmp_result want;
    } k[] = {
        { WGT_OK, WGT_OK, WGT_CMP_AGREE },
        { WGT_E_BAD_SIGNATURE, WGT_E_BAD_SIGNATURE, WGT_CMP_AGREE },
        { WGT_E_BAD_SIGNATURE, WGT_E_MALFORMED, WGT_CMP_AGREE },
        { WGT_OK, WGT_E_BAD_SIGNATURE, WGT_CMP_CONFLICT },
        { WGT_OK, WGT_E_MALFORMED, WGT_CMP_CONFLICT },
        { WGT_E_BAD_SIGNATURE, WGT_OK, WGT_CMP_CONFLICT },
        { WGT_E_MALFORMED, WGT_OK, WGT_CMP_CONFLICT },
        { WGT_OK, WGT_E_UNSUPPORTED, WGT_CMP_NOT_COMPARED },
        { WGT_E_UNSUPPORTED, WGT_OK, WGT_CMP_NOT_COMPARED },
        { WGT_E_IO, WGT_E_UNSUPPORTED, WGT_CMP_NOT_COMPARED },
        { WGT_OK, WGT_E_IO, WGT_CMP_ERROR },
        { WGT_E_BAD_SIGNATURE, WGT_E_INVALID_ARG, WGT_CMP_ERROR },
        { WGT_E_NO_MEMORY, WGT_OK, WGT_CMP_ERROR },
    };
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k); i++) {
        fake a, b;
        wgt_pubkey_provider k1, k2;
        wgt_compare c;
        wgt_pubkey key;
        wgt_sig_alg alg;
        uint8_t d[32], sig[4] = { 1, 2, 3, 4 };
        seen s;

        memset(&a, 0, sizeof a);
        memset(&b, 0, sizeof b);
        memset(&s, 0, sizeof s);
        memset(&key, 0, sizeof key);
        memset(&alg, 0, sizeof alg);
        memset(d, 0, sizeof d);
        key.type = WGT_KEY_RSA;
        alg.scheme = WGT_SIG_RSA_PKCS1;
        alg.hash = WGT_HASH_SHA256;
        a.force_verify = b.force_verify = true;
        a.verify_st = k[i].a;
        b.verify_st = k[i].b;
        k1 = fake_pubkey(&a);
        k2 = fake_pubkey(&b);
        WGT_CHECK(wgt_compare_init(&c, wgt_soft_hash_provider(), &k1, wgt_soft_hash_provider(),
                                   &k2, observe, &s) == WGT_OK);
        WGT_CHECK(wgt_pubkey_verify(&c.pubkey, &wgt_test_heap, &key, &alg, d, sizeof d,
                                    wgt_span_make(sig, sizeof sig)) == k[i].a);
        WGT_CHECK_EQ(s.events, 1);
        WGT_CHECK(s.last.op == WGT_CMP_VERIFY && s.last.result == k[i].want);
        WGT_CHECK(s.last.primary == k[i].a && s.last.secondary == k[i].b);
        WGT_CHECK(s.last.sig.len == sizeof sig && s.last.digest_len == sizeof d);
    }
}

/* ---- Self-test ----------------------------------------------------------- */

static void test_selftest(void)
{
    wgt_selftest_result r;
    wgt_compare c;
    wgt_hash_provider hp;
    wgt_pubkey_provider kp;
    fake f;
    seen s;

    WGT_CHECK(wgt_selftest(wgt_soft_hash_provider(), wgt_soft_pubkey_provider(), &wgt_test_heap,
                           &r) == WGT_OK);
    WGT_CHECK_EQ(r.failed, 0);
    WGT_CHECK_EQ(r.unsupported, 0);
    WGT_CHECK_EQ(r.passed, 5 + 2 * 13);
    WGT_CHECK(r.first_failed == NULL);

    /* The comparing provider is a provider like any other. */
    memset(&s, 0, sizeof s);
    WGT_CHECK(wgt_compare_init(&c, wgt_soft_hash_provider(), wgt_soft_pubkey_provider(),
                               wgt_soft_hash_provider(), wgt_soft_pubkey_provider(), observe,
                               &s) == WGT_OK);
    WGT_CHECK(wgt_selftest(&c.hash, &c.pubkey, &wgt_test_heap, &r) == WGT_OK);
    WGT_CHECK(s.events == 5 + 2 * 13 && s.results[WGT_CMP_AGREE] == s.events);

    memset(&f, 0, sizeof f);
    hp = fake_hash(&f);
    kp = fake_pubkey(&f);
    f.flip = true;
    WGT_CHECK(wgt_selftest(&hp, &kp, &wgt_test_heap, &r) == WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(r.failed, 5);
    WGT_CHECK(r.first_failed != NULL && strcmp(r.first_failed, "md5") == 0);
    f.flip = false;

    /* One that accepts everything, or rejects everything, fails half. */
    f.force_verify = true;
    f.verify_st = WGT_OK;
    WGT_CHECK(wgt_selftest(&hp, &kp, &wgt_test_heap, &r) == WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(r.failed, 13);
    f.verify_st = WGT_E_BAD_SIGNATURE;
    WGT_CHECK(wgt_selftest(&hp, &kp, &wgt_test_heap, &r) == WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(r.failed, 13);
    f.verify_st = WGT_E_UNSUPPORTED;
    WGT_CHECK(wgt_selftest(&hp, &kp, &wgt_test_heap, &r) == WGT_OK);
    WGT_CHECK_EQ(r.unsupported, 26);
}

void test_compare(void)
{
    wgt_compare c;
    wgt_hash_provider huge = *wgt_soft_hash_provider();
    size_t live = wgt_test_live_allocs();

    test_hashes();
    test_abort();
    test_verify();
    test_selftest();
    WGT_CHECK(wgt_compare_init(&c, NULL, NULL, NULL, NULL, observe, NULL) == WGT_E_INVALID_ARG);
    huge.state_size = WGT_SIZE_MAX - 3u;
    WGT_CHECK(wgt_compare_init(&c, wgt_soft_hash_provider(), wgt_soft_pubkey_provider(), &huge,
                               wgt_soft_pubkey_provider(), observe, NULL) == WGT_E_OVERFLOW);
    WGT_CHECK(strcmp(wgt_cmp_result_name(WGT_CMP_CONFLICT), "conflict") == 0);
    WGT_CHECK(strcmp(wgt_cmp_op_name(WGT_CMP_VERIFY), "verify") == 0);
    WGT_CHECK_EQ(wgt_test_live_allocs(), live);
}
