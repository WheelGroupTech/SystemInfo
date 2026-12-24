/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* wgt_compare.c - providers that check one provider against another. */
#include "wgt/wgt_checked.h"
#include "wgt/wgt_compare.h"

/* A hash in progress: this, the primary's state, then the secondary's. */
typedef struct cmp_state {
    uint64_t alg;     /* wgt_hash_alg; 64-bit so that what follows is aligned */
    int64_t status2;  /* the secondary's first failure, or WGT_OK while it runs */
} cmp_state;

WGT_STATIC_ASSERT(sizeof(cmp_state) % sizeof(uint64_t) == 0, "states must stay aligned");

const char *wgt_cmp_op_name(wgt_cmp_op op)
{
    switch (op) {
    case WGT_CMP_HASH:   return "hash";
    case WGT_CMP_VERIFY: return "verify";
    }
    return "unknown";
}

const char *wgt_cmp_result_name(wgt_cmp_result r)
{
    switch (r) {
    case WGT_CMP_AGREE:        return "agree";
    case WGT_CMP_CONFLICT:     return "conflict";
    case WGT_CMP_NOT_COMPARED: return "not_compared";
    case WGT_CMP_ERROR:        return "error";
    }
    return "unknown";
}

/* n rounded up to a multiple of 8. */
static bool round8(size_t n, size_t *out)
{
    if (n > WGT_SIZE_MAX - 7u)
        return false;
    *out = (n + 7u) & ~(size_t)7u;
    return true;
}

/* round8 cannot fail here: wgt_compare_init checked these sizes. */
static size_t rounded(size_t n)
{
    size_t r = 0;
    (void)round8(n, &r);
    return r;
}

static void *state1(void *state)
{
    return (uint8_t *)state + sizeof(cmp_state);
}

static void *state2(const wgt_compare *c, void *state)
{
    return (uint8_t *)state + sizeof(cmp_state) + rounded(c->h1->state_size);
}

/* The result when at least one side gave no answer; WGT_CMP_AGREE if both did. */
static wgt_cmp_result no_answer(wgt_status a, wgt_status b, bool a_answered, bool b_answered)
{
    if (a == WGT_E_UNSUPPORTED || b == WGT_E_UNSUPPORTED)
        return WGT_CMP_NOT_COMPARED;
    return a_answered && b_answered ? WGT_CMP_AGREE : WGT_CMP_ERROR;
}

/* ---- Hashes -------------------------------------------------------------- */

static void report_hash(const wgt_compare *c, wgt_hash_alg alg, wgt_status s1, wgt_status s2,
                        const uint8_t *d1, const uint8_t *d2)
{
    wgt_cmp_event e;

    wgt_memset(&e, 0, sizeof e);
    e.op = WGT_CMP_HASH;
    e.hash = alg;
    e.primary = s1;
    e.secondary = s2;
    e.primary_digest = WGT_SUCCEEDED(s1) ? d1 : NULL;
    e.secondary_digest = WGT_SUCCEEDED(s2) ? d2 : NULL;
    e.result = no_answer(s1, s2, WGT_SUCCEEDED(s1), WGT_SUCCEEDED(s2));
    if (e.result == WGT_CMP_AGREE && wgt_memcmp(d1, d2, wgt_hash_size(alg)) != 0)
        e.result = WGT_CMP_CONFLICT;
    c->observe_fn(c->observe_ctx, &e);
}

static wgt_status cmp_init(void *ctx, void *state, wgt_hash_alg alg)
{
    const wgt_compare *c = (const wgt_compare *)ctx;
    cmp_state *s = (cmp_state *)state;
    wgt_status st;

    if (state == NULL)
        return WGT_E_INVALID_ARG;
    s->alg = (uint64_t)alg;
    st = c->h1->init_fn(c->h1->ctx, state1(state), alg);
    if (WGT_FAILED(st)) {
        /* The caller gets no hash, so there is nothing to compare. */
        report_hash(c, alg, st, WGT_OK, NULL, NULL);
        return st;
    }
    s->status2 = c->h2->init_fn(c->h2->ctx, state2(c, state), alg);
    return WGT_OK;
}

static wgt_status cmp_update(void *ctx, void *state, const void *data, size_t len)
{
    const wgt_compare *c = (const wgt_compare *)ctx;
    cmp_state *s = (cmp_state *)state;

    if (WGT_SUCCEEDED((wgt_status)s->status2)) {
        s->status2 = c->h2->update_fn(c->h2->ctx, state2(c, state), data, len);
        if (WGT_FAILED((wgt_status)s->status2))
            c->h2->abort_fn(c->h2->ctx, state2(c, state));
    }
    return c->h1->update_fn(c->h1->ctx, state1(state), data, len);
}

static wgt_status cmp_final(void *ctx, void *state, uint8_t *digest, size_t len)
{
    const wgt_compare *c = (const wgt_compare *)ctx;
    cmp_state *s = (cmp_state *)state;
    wgt_hash_alg alg = (wgt_hash_alg)s->alg;
    wgt_status st, st2 = (wgt_status)s->status2;
    uint8_t d2[WGT_HASH_MAX_SIZE];

    wgt_memset(d2, 0, sizeof d2);
    st = c->h1->final_fn(c->h1->ctx, state1(state), digest, len);
    if (WGT_SUCCEEDED(st2))
        st2 = c->h2->final_fn(c->h2->ctx, state2(c, state), d2, sizeof d2);
    report_hash(c, alg, st, st2, digest, d2);
    return st;
}

static void cmp_abort(void *ctx, void *state)
{
    const wgt_compare *c = (const wgt_compare *)ctx;
    cmp_state *s = (cmp_state *)state;

    if (state == NULL)
        return;
    c->h1->abort_fn(c->h1->ctx, state1(state));
    if (WGT_SUCCEEDED((wgt_status)s->status2))
        c->h2->abort_fn(c->h2->ctx, state2(c, state));
    else
        report_hash(c, (wgt_hash_alg)s->alg, WGT_OK, (wgt_status)s->status2, NULL, NULL);
}

/* ---- Signatures ---------------------------------------------------------- */

static bool rejected(wgt_status st)
{
    return st == WGT_E_BAD_SIGNATURE || st == WGT_E_MALFORMED;
}

static wgt_status cmp_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                             const wgt_sig_alg *alg, const uint8_t *digest, size_t digest_len,
                             wgt_span sig)
{
    const wgt_compare *c = (const wgt_compare *)ctx;
    wgt_cmp_event e;
    uint8_t *s2;

    if (key == NULL || alg == NULL || digest == NULL)
        return WGT_E_INVALID_ARG;
    s2 = scratch == NULL ? NULL : (uint8_t *)scratch + rounded(c->k1->scratch_size);
    wgt_memset(&e, 0, sizeof e);
    e.op = WGT_CMP_VERIFY;
    e.hash = alg->hash;
    e.key = key;
    e.alg = alg;
    e.digest = digest;
    e.digest_len = digest_len;
    e.sig = sig;
    e.primary = c->k1->verify_fn(c->k1->ctx, scratch, key, alg, digest, digest_len, sig);
    e.secondary = c->k2->verify_fn(c->k2->ctx, s2, key, alg, digest, digest_len, sig);
    e.result = no_answer(e.primary, e.secondary,
                         WGT_SUCCEEDED(e.primary) || rejected(e.primary),
                         WGT_SUCCEEDED(e.secondary) || rejected(e.secondary));
    if (e.result == WGT_CMP_AGREE && WGT_SUCCEEDED(e.primary) != WGT_SUCCEEDED(e.secondary))
        e.result = WGT_CMP_CONFLICT;
    c->observe_fn(c->observe_ctx, &e);
    return e.primary;
}

/* ---- Setup --------------------------------------------------------------- */

wgt_status wgt_compare_init(wgt_compare *c, const wgt_hash_provider *h1,
                            const wgt_pubkey_provider *k1, const wgt_hash_provider *h2,
                            const wgt_pubkey_provider *k2, wgt_cmp_observe_fn observe_fn,
                            void *observe_ctx)
{
    size_t a, b, state, scratch;

    if (c == NULL || h1 == NULL || k1 == NULL || h2 == NULL || k2 == NULL || observe_fn == NULL)
        return WGT_E_INVALID_ARG;
    if (!round8(h1->state_size, &a) || !round8(h2->state_size, &b) ||
        !wgt_add_size(a, b, &state) || !wgt_add_size(state, sizeof(cmp_state), &state))
        return WGT_E_OVERFLOW;
    if (!round8(k1->scratch_size, &a) || !round8(k2->scratch_size, &b) ||
        !wgt_add_size(a, b, &scratch))
        return WGT_E_OVERFLOW;
    wgt_memset(c, 0, sizeof *c);
    c->h1 = h1;
    c->h2 = h2;
    c->k1 = k1;
    c->k2 = k2;
    c->observe_fn = observe_fn;
    c->observe_ctx = observe_ctx;
    c->hash.ctx = c;
    c->hash.state_size = state;
    c->hash.init_fn = cmp_init;
    c->hash.update_fn = cmp_update;
    c->hash.final_fn = cmp_final;
    c->hash.abort_fn = cmp_abort;
    c->pubkey.ctx = c;
    c->pubkey.scratch_size = scratch;
    c->pubkey.verify_fn = cmp_verify;
    return WGT_OK;
}
