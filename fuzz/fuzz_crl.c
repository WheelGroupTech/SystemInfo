/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_crl.c - libFuzzer target for certificate revocation lists: the
 * parse and entry walk, lookups, scope against certificates, the issuer's
 * signature, and judging certificates through wgt_crl_status and a
 * wgt_crl_list.
 *
 * Seeds: fuzz/corpus/crl (CRLs from tests/data/make-fixtures.ps1, with
 * every extension the parser decodes). The whole input is tried as a CRL;
 * each DER piece of it that looks like a SEQUENCE with a two-byte length
 * (the next one starting after it) is tried as both a certificate and a
 * CRL, so a seed can carry CRLs next to their issuers and the
 * certificates they list.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_crl.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_x509.h"

#define MAX_PIECES 8u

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

static bool inside(wgt_span s, wgt_span in)
{
    return s.len == 0 ||
           (s.p >= in.p && s.len <= in.len && (size_t)(s.p - in.p) <= in.len - s.len);
}

static void check_crl(const wgt_crl *c, wgt_span in)
{
    const uint32_t known = 0x07FFu;
    wgt_crl_entry e, f;
    wgt_span it;
    size_t n = 0;
    wgt_status st;

    if (!inside(c->whole, in) || !inside(c->tbs, c->whole) || !inside(c->issuer, c->tbs) ||
        !inside(c->entries, c->tbs) || !inside(c->aki, c->tbs) ||
        !inside(c->idp_names, c->tbs) || !inside(c->sig, c->whole) ||
        !inside(c->sig_alg, c->whole) || c->version < 1 || c->version > 2 ||
        (c->flags & ~known) != 0)
        WGT_FUZZ_TRAP();
    if (((c->flags & WGT_CRL_F_IDP_NAMES) != 0) != (c->idp_names.len != 0))
        WGT_FUZZ_TRAP();
    it = c->entries;
    while ((st = wgt_crl_next(&it, &e)) == WGT_OK) {
        n++;
        if (e.serial.len == 0 || !inside(e.serial, c->entries) ||
            e.reason < WGT_CRL_REASON_NONE || e.reason > WGT_CRL_REASON_AA_COMPROMISE || e.reason == 7)
            WGT_FUZZ_TRAP();
        /* The first entry with this serial is found, and has it. */
        if (wgt_crl_find(c, e.serial, &f) != WGT_OK || f.serial.len != e.serial.len ||
            memcmp(f.serial.p, e.serial.p, e.serial.len) != 0)
            WGT_FUZZ_TRAP();
    }
    if (st != WGT_E_NOT_FOUND || n != c->count || it.len != 0)
        WGT_FUZZ_TRAP(); /* the parse checked every entry */
}

static size_t find_sequences(const uint8_t *data, size_t size, wgt_span *out)
{
    size_t i, k = 0;

    for (i = 0; i + 4 <= size && k < MAX_PIECES; i++) {
        size_t len;
        if (data[i] != 0x30 || data[i + 1] != 0x82)
            continue;
        len = 4u + ((size_t)data[i + 2] << 8 | data[i + 3]);
        if (len <= size - i) {
            out[k++] = wgt_span_make(data + i, len);
            i += len - 1; /* the next piece starts after this one */
        }
    }
    return k;
}

static void check_rev(const wgt_rev_info *r)
{
    if (r->state > WGT_REV_REVOKED)
        WGT_FUZZ_TRAP();
    if (r->state != WGT_REV_REVOKED && r->reason != WGT_CRL_REASON_NONE)
        WGT_FUZZ_TRAP();
    if (g_live != 0)
        WGT_FUZZ_TRAP(); /* every allocation released */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static wgt_x509 certs[MAX_PIECES];
    static wgt_crl_list list;
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    const wgt_pubkey_provider *kp = wgt_soft_pubkey_provider();
    wgt_span whole = wgt_span_make(data, size), in = whole;
    wgt_span pieces[MAX_PIECES], issuers[MAX_PIECES], s;
    bool is_cert[MAX_PIECES];
    wgt_rev_info r;
    wgt_crl c;
    wgt_status st;
    size_t k, i, j, bad;

    if (wgt_crl_parse(&in, &c) == WGT_OK)
        check_crl(&c, whole);

    k = find_sequences(data, size, pieces);
    for (i = 0; i < k; i++) {
        s = pieces[i];
        is_cert[i] = wgt_x509_parse(&s, &certs[i]) == WGT_OK;
        if (is_cert[i] && (certs[i].cdp.len != 0) != ((certs[i].flags & WGT_X509_F_CDP) != 0))
            WGT_FUZZ_TRAP();
    }
    for (i = 0; i < k; i++) {
        s = pieces[i];
        if (wgt_crl_parse(&s, &c) != WGT_OK)
            continue;
        check_crl(&c, pieces[i]);
        for (j = 0; j < k; j++) {
            if (!is_cert[j])
                continue;
            /* Covering needs the same issuer. */
            if (wgt_crl_covers(&c, &certs[j]) &&
                (c.issuer.len != certs[j].issuer.len ||
                 memcmp(c.issuer.p, certs[j].issuer.p, c.issuer.len) != 0))
                WGT_FUZZ_TRAP();
            st = wgt_crl_check_signed(&c, &certs[j], hp, kp, &g_heap);
            if (st != WGT_OK && st != WGT_E_NOT_FOUND && st != WGT_E_DISTRUSTED &&
                st != WGT_E_BAD_SIGNATURE && st != WGT_E_UNSUPPORTED && st != WGT_E_MALFORMED &&
                st != WGT_E_TRUNCATED)
                WGT_FUZZ_TRAP();
            if (g_live != 0)
                WGT_FUZZ_TRAP();
        }
    }

    /* Every certificate against every other as its issuer, both ways of judging. */
    wgt_crl_list_init(&list, pieces, issuers, k, hp, kp, &g_heap, &bad);
    if (bad > k)
        WGT_FUZZ_TRAP();
    for (i = 0; i < k; i++) {
        for (j = 0; j < k; j++) {
            if (!is_cert[i] || !is_cert[j])
                continue;
            wgt_crl_status(pieces, k, &certs[i], &certs[j], hp, kp, &g_heap, &r);
            check_rev(&r);
            list.source.check_fn(list.source.ctx, certs[i].whole, certs[j].whole, &r);
            check_rev(&r);
        }
    }
    return 0;
}
