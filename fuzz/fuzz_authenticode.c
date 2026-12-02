/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_authenticode.c - libFuzzer target for PE layout, DER, the
 * Authenticode signature parser, and chains to trust anchors.
 *
 * Each input is checked five times: without a trust store; trusting every
 * piece of the input that is shaped like a DER SEQUENCE, so that the
 * certificates it carries also serve as anchors; with those pieces
 * offered as intermediates as well; and then with a revocation source,
 * with and without the trust store. The source answers from each
 * certificate's last byte (good, unknown, or revoked long before or long
 * after the signatures' times), so that every revocation outcome is
 * reached without CRLs in the input. The image hashes a catalog would list
 * are asked for too.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"

#define MAX_ANCHORS 16u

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

/* Certificates offered as intermediates, which chains may also use. */
static uint32_t g_offered;
static bool g_rev; /* a revocation source is given */

static void fz_revocation(void *ctx, wgt_span cert, wgt_span issuer, wgt_rev_info *out)
{
    uint8_t b = cert.len != 0 ? cert.p[cert.len - 1] : 0;

    (void)ctx;
    (void)issuer;
    out->state = b % 4u == 0 ? WGT_REV_UNKNOWN : b % 4u == 1 ? WGT_REV_GOOD : WGT_REV_REVOKED;
    out->time = b % 4u == 2 ? 0 : 4102444800LL; /* 1970, or 2100 */
    out->reason = (int32_t)(b % 11u) - 1;
    out->as_of = 0;
}

static const wgt_revocation_source g_revocation = { NULL, fz_revocation };

/* Flags and statuses of one signer must agree. */
static void check_signer(const wgt_ac_signer *r, uint32_t certs, bool trust)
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
    if ((r->flags & WGT_AC_S_ROOT_INCLUDED) && !(r->flags & WGT_AC_S_CHAIN_OK))
        WGT_FUZZ_TRAP();
    /* An anchor that is not carried adds one. */
    if ((r->flags & WGT_AC_S_CHAIN_OK) &&
        (r->chain_len == 0 ||
         (uint64_t)r->chain_len >
             (uint64_t)certs + g_offered + ((r->flags & WGT_AC_S_TRUSTED) ? 1u : 0u)))
        WGT_FUZZ_TRAP();
    if (r->name_len > WGT_AC_NAME_MAX || r->root_name_len > WGT_AC_NAME_MAX ||
        r->expired_name_len > WGT_AC_NAME_MAX)
        WGT_FUZZ_TRAP();
    if (r->expired_name_len != 0 && r->time_status != WGT_E_EXPIRED)
        WGT_FUZZ_TRAP();
    if ((r->flags & WGT_AC_S_BARE_DIGEST) && !(r->flags & WGT_AC_S_SIG_OK))
        WGT_FUZZ_TRAP();
    /* Revocation: reported only with a source; distrusts only with a trust store. */
    if (r->rev > WGT_AC_REV_REVOKED || (!g_rev && r->rev != WGT_AC_REV_NOT_CHECKED))
        WGT_FUZZ_TRAP();
    if (((r->distrust & WGT_AC_D_REVOKED) != 0) != (trust && r->rev == WGT_AC_REV_REVOKED))
        WGT_FUZZ_TRAP();
    if (r->revoked_name_len > WGT_AC_NAME_MAX ||
        (r->revoked_name_len != 0 && r->rev != WGT_AC_REV_LATER && r->rev != WGT_AC_REV_REVOKED))
        WGT_FUZZ_TRAP();
    if (r->rev_reason < WGT_CRL_REASON_NONE || r->rev_reason > WGT_CRL_REASON_AA_COMPROMISE ||
        (r->rev_reason != WGT_CRL_REASON_NONE && r->rev != WGT_AC_REV_LATER &&
         r->rev != WGT_AC_REV_REVOKED))
        WGT_FUZZ_TRAP();
}

static void check_result(const wgt_authenticode *ac, wgt_status st, bool trust)
{
    const uint32_t ts_all = WGT_AC_TS_IMPRINT_OK | WGT_AC_TS_CONTENT_OK;
    uint32_t i;

    if (g_live != 0)
        WGT_FUZZ_TRAP(); /* every allocation released, on every path */
    if (ac->count > WGT_AC_MAX_SIGS || ac->count > ac->nested + 1)
        WGT_FUZZ_TRAP();
    if ((ac->flags & WGT_AC_SIGNED) ? ac->count == 0 || st != ac->sig[0].status : ac->count > 1)
        WGT_FUZZ_TRAP();
    for (i = 0; i < ac->count; i++) {
        const wgt_ac_sig *g = &ac->sig[i];
        /* An image hash asked for is the one the signature's check computed. */
        if (ac->image_status == WGT_OK && g->digest_len != 0 && WGT_SUCCEEDED(g->status) &&
            g->digest_alg == WGT_HASH_SHA256 &&
            memcmp(g->file_digest, ac->image_digest[0], g->digest_len) != 0)
            WGT_FUZZ_TRAP();
        if (g->flags & WGT_AC_DIGEST_OK) {
            if (g->status != WGT_OK && g->status != WGT_E_UNSUPPORTED)
                WGT_FUZZ_TRAP();
            if (g->digest_len == 0 || g->digest_len != wgt_hash_size(g->digest_alg) ||
                memcmp(g->file_digest, g->signed_digest, g->digest_len) != 0)
                WGT_FUZZ_TRAP();
        }
        if (g->signers == 0)
            continue; /* did not parse */
        check_signer(&g->signer, g->certs, trust);
        check_signer(&g->ts.tsa, 0xFFFFFFFFu, trust);
        /* Only PKCS#9 countersignatures may use the bare-digest form. */
        if (((g->signer.flags & WGT_AC_S_BARE_DIGEST) != 0) ||
            ((g->ts.tsa.flags & WGT_AC_S_BARE_DIGEST) && g->ts.kind != WGT_AC_TS_PKCS9))
            WGT_FUZZ_TRAP();
        if ((g->ts.kind == WGT_AC_TS_NONE) != (g->ts.status == WGT_E_NOT_FOUND))
            WGT_FUZZ_TRAP();
        if ((g->ts.flags & WGT_AC_TS_VERIFIED) &&
            ((g->ts.flags & ts_all) != ts_all || !(g->ts.tsa.flags & WGT_AC_S_VALID) ||
             (trust && !(g->ts.tsa.flags & WGT_AC_S_TRUSTED))))
            WGT_FUZZ_TRAP();
        if ((g->flags & WGT_AC_TIME_FROM_TS) && !(g->ts.flags & WGT_AC_TS_VERIFIED))
            WGT_FUZZ_TRAP();
    }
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
    static wgt_authenticode ac;
    wgt_span certs[MAX_ANCHORS], subjects[MAX_ANCHORS];
    wgt_trust_list list;
    wgt_mem_reader m;
    wgt_pe_image pe;
    wgt_ac_params p;
    wgt_status st;
    size_t n, bad;

    g_offered = 0;
    g_rev = false;
    wgt_mem_reader_init(&m, wgt_span_make(data, size));
    st = wgt_pe_parse(&m.reader, &pe);
    if (st == WGT_OK && pe.cert_size != 0 && pe.cert_off == 0)
        WGT_FUZZ_TRAP();

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = 1767225600; /* 2026-01-01 */
    p.image_algs[0] = WGT_HASH_SHA256;
    p.image_algs[1] = WGT_HASH_SHA1;
    st = wgt_authenticode_check(&m.reader, &g_heap, &p, &ac);
    check_result(&ac, st, false);
    if (!(ac.flags & WGT_AC_SIGNED))
        return 0;

    n = find_sequences(data, size, certs);
    wgt_trust_list_init(&list, certs, subjects, n, &bad);
    if (bad > n)
        WGT_FUZZ_TRAP();
    p.trust = &list.store;
    wgt_mem_reader_init(&m, wgt_span_make(data, size));
    st = wgt_authenticode_check(&m.reader, &g_heap, &p, &ac);
    check_result(&ac, st, true);
    /* The same certificates offered as intermediates too. */
    p.intermediates = &list.store;
    g_offered = (uint32_t)n;
    wgt_mem_reader_init(&m, wgt_span_make(data, size));
    st = wgt_authenticode_check(&m.reader, &g_heap, &p, &ac);
    check_result(&ac, st, true);
    /* Revocation, with the trust store and without. */
    p.revocation = &g_revocation;
    g_rev = true;
    wgt_mem_reader_init(&m, wgt_span_make(data, size));
    st = wgt_authenticode_check(&m.reader, &g_heap, &p, &ac);
    check_result(&ac, st, true);
    p.trust = NULL;
    wgt_mem_reader_init(&m, wgt_span_make(data, size));
    st = wgt_authenticode_check(&m.reader, &g_heap, &p, &ac);
    check_result(&ac, st, false);
    return 0;
}
