/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_compare.h - hash and signature providers that ask two others the same
 * question and report when the answers differ.
 *
 * The primary provider's answer is always the one returned, whatever the
 * secondary does; the secondary can only cause a report. Use the portable
 * provider as the primary and the platform's as the secondary to check the
 * platform's crypto against an independent implementation.
 *
 * Follows the core rules: no OS headers, no allocation, no mutable globals.
 */
#ifndef WGT_COMPARE_H
#define WGT_COMPARE_H

#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"

WGT_BEGIN_DECLS

typedef enum wgt_cmp_op {
    WGT_CMP_HASH = 0,
    WGT_CMP_VERIFY
} wgt_cmp_op;

typedef enum wgt_cmp_result {
    WGT_CMP_AGREE = 0,
    /*
     * Different digests, or one accepts a signature that the other rejects
     * (as WGT_E_BAD_SIGNATURE or WGT_E_MALFORMED).
     */
    WGT_CMP_CONFLICT,
    WGT_CMP_NOT_COMPARED, /* one of them does not support this */
    WGT_CMP_ERROR         /* one of them failed for another reason */
} wgt_cmp_result;

/* Stable lowercase names ("conflict", ...), never NULL. */
const char *wgt_cmp_op_name(wgt_cmp_op op);
const char *wgt_cmp_result_name(wgt_cmp_result r);

/* One question asked of both. Everything pointed to lasts only for the call. */
typedef struct wgt_cmp_event {
    wgt_cmp_op op;
    wgt_cmp_result result;
    wgt_hash_alg hash;            /* of the digest(s) below */
    wgt_status primary, secondary;
    /* WGT_CMP_HASH: the two digests; NULL for one that failed. */
    const uint8_t *primary_digest, *secondary_digest;
    /* WGT_CMP_VERIFY: the question; NULL and empty for WGT_CMP_HASH. */
    const wgt_pubkey *key;
    const wgt_sig_alg *alg;
    const uint8_t *digest;
    size_t digest_len;
    wgt_span sig;
} wgt_cmp_event;

typedef void (*wgt_cmp_observe_fn)(void *ctx, const wgt_cmp_event *e);

/* Caller-owned; it and the providers in it must outlive every use. */
typedef struct wgt_compare {
    const wgt_hash_provider *h1, *h2;
    const wgt_pubkey_provider *k1, *k2;
    wgt_cmp_observe_fn observe_fn;
    void *observe_ctx;
    wgt_hash_provider hash;     /* use these */
    wgt_pubkey_provider pubkey;
} wgt_compare;

/*
 * Sets up c->hash and c->pubkey over the primary (h1, k1) and secondary
 * (h2, k2) providers. observe_fn is called once for each finished hash and
 * each verification, on the caller's thread. A hash aborted by the caller is
 * not reported, unless the secondary had already failed.
 */
wgt_status wgt_compare_init(wgt_compare *c, const wgt_hash_provider *h1,
                            const wgt_pubkey_provider *k1, const wgt_hash_provider *h2,
                            const wgt_pubkey_provider *k2, wgt_cmp_observe_fn observe_fn,
                            void *observe_ctx);

WGT_END_DECLS

#endif /* WGT_COMPARE_H */
