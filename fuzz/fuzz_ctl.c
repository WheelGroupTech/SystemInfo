/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_ctl.c - libFuzzer target for certificate trust lists: the list and
 * attribute walks, the root program's restrictions, certificate
 * identifiers, and the list's signature checked with those restrictions,
 * with distrust, and with intermediates from outside the signature.
 *
 * Seeds: fuzz/corpus/ctl (lists in the formats of authroot.stl and
 * disallowedcert.stl, from tests/data/make-fixtures.ps1). Every
 * certificate-shaped piece of the input becomes an anchor, restricted by
 * the list's entries in turn, and an intermediate; the ones the list
 * names are distrusted.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_ctl.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"

#define MAX_CERTS 16u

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

typedef struct fz_store {
    wgt_trust_list list;
    wgt_ctl ctl;
    bool have_ctl;
} fz_store;

/* Distrusts what the list names, by the list's own identifiers. */
static bool fz_distrust(void *ctx, wgt_span cert)
{
    const fz_store *s = (const fz_store *)ctx;
    uint8_t id[WGT_HASH_MAX_SIZE];
    wgt_ctl_entry e;
    wgt_span t;
    size_t n;

    if (!s->have_ctl || WGT_FAILED(wgt_ctl_cert_id(s->ctl.subject_alg, cert,
                                                   wgt_soft_hash_provider(), &g_heap, id,
                                                   sizeof id, &n)))
        return false;
    t = s->ctl.list;
    while (wgt_ctl_next(&t, &e) == WGT_OK)
        if (e.id.len == n && memcmp(e.id.p, id, n) == 0)
            return true;
    return false;
}

static wgt_status fz_find(void *ctx, wgt_span subject, size_t index, wgt_span *cert)
{
    const fz_store *s = (const fz_store *)ctx;
    return s->list.store.find_fn(s->list.store.ctx, subject, index, cert);
}

static wgt_status fz_policy(void *ctx, wgt_span cert, wgt_trust_policy *out)
{
    const fz_store *s = (const fz_store *)ctx;
    return s->list.store.policy_fn(s->list.store.ctx, cert, out);
}

static void check_signer(const wgt_ac_signer *r)
{
    if (((r->flags & WGT_AC_S_TRUSTED) != 0) != (r->trust_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if ((r->distrust != 0) != (r->trust_status == WGT_E_DISTRUSTED))
        WGT_FUZZ_TRAP();
    if (r->distrust & ~(uint32_t)(WGT_AC_D_DISALLOWED | WGT_AC_D_PURPOSE | WGT_AC_D_DISABLED |
                                  WGT_AC_D_NOT_BEFORE | WGT_AC_D_USAGE))
        WGT_FUZZ_TRAP();
    if ((r->flags & WGT_AC_S_TRUSTED) && !(r->flags & WGT_AC_S_CHAIN_OK))
        WGT_FUZZ_TRAP();
    if (r->name_len > WGT_AC_NAME_MAX || r->root_name_len > WGT_AC_NAME_MAX ||
        r->expired_name_len > WGT_AC_NAME_MAX)
        WGT_FUZZ_TRAP();
}

static void check_sig(const wgt_ac_sig *g, wgt_status st)
{
    if (g_live != 0)
        WGT_FUZZ_TRAP(); /* every allocation released, on every path */
    if (st != g->status)
        WGT_FUZZ_TRAP();
    if (g->signers == 0)
        return;
    check_signer(&g->signer);
    check_signer(&g->ts.tsa);
    if ((g->flags & WGT_AC_TIME_FROM_TS) && !(g->ts.flags & WGT_AC_TS_VERIFIED))
        WGT_FUZZ_TRAP();
}

static size_t find_sequences(const uint8_t *data, size_t size, wgt_span *out)
{
    size_t i, k = 0;

    for (i = 0; i + 4 <= size && k < MAX_CERTS; i++) {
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
    static fz_store s;
    static wgt_trust_policy pol[MAX_CERTS];
    const uint32_t tp_all = WGT_TP_PURPOSES | WGT_TP_DISABLED | WGT_TP_NOT_BEFORE;
    wgt_span der = wgt_span_make(data, size), t, attrs, type, values;
    wgt_span certs[MAX_CERTS], subjects[MAX_CERTS];
    uint8_t id[WGT_HASH_MAX_SIZE];
    wgt_trust_store store;
    wgt_ctl_entry e;
    wgt_ac_params p;
    wgt_status st;
    uint32_t n = 0;
    size_t k, i, idlen;

    memset(&s, 0, sizeof s);
    memset(pol, 0, sizeof pol);
    k = find_sequences(data, size, certs);
    st = wgt_ctl_parse(der, &s.ctl);
    if (st == WGT_OK) {
        s.have_ctl = true;
        if (s.ctl.kind > WGT_CTL_DISALLOWED)
            WGT_FUZZ_TRAP();
        t = s.ctl.list;
        while ((st = wgt_ctl_next(&t, &e)) == WGT_OK) {
            attrs = e.attrs;
            while ((st = wgt_ctl_next_attr(&attrs, &type, &values)) == WGT_OK)
                ;
            if (st != WGT_E_NOT_FOUND)
                WGT_FUZZ_TRAP(); /* the parse walked every attribute */
            /* Entry n restricts anchor n. */
            if (wgt_ctl_root_policy(e.attrs, &pol[n % MAX_CERTS]) == WGT_OK &&
                (pol[n % MAX_CERTS].flags & ~tp_all) != 0)
                WGT_FUZZ_TRAP();
            n++;
        }
        if (st != WGT_E_NOT_FOUND || n != s.ctl.entries || t.len != 0)
            WGT_FUZZ_TRAP();
        for (i = 0; i < k; i++) {
            st = wgt_ctl_cert_id(s.ctl.subject_alg, certs[i], wgt_soft_hash_provider(), &g_heap,
                                 id, sizeof id, &idlen);
            if (st == WGT_OK && (idlen == 0 || idlen > sizeof id))
                WGT_FUZZ_TRAP();
        }
    }

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = 1767225600; /* 2026-01-01 */
    st = wgt_ctl_verify(der, &g_heap, &p, &sig);
    check_sig(&sig, st);
    if (sig.signers == 0)
        return 0;

    wgt_trust_list_init(&s.list, certs, subjects, k, NULL);
    wgt_trust_list_set_policies(&s.list, pol);
    memset(&store, 0, sizeof store);
    store.ctx = &s;
    store.find_fn = fz_find;
    store.policy_fn = fz_policy;
    store.distrust_fn = fz_distrust;
    p.trust = &store;
    p.intermediates = &s.list.store;
    st = wgt_ctl_verify(der, &g_heap, &p, &sig);
    check_sig(&sig, st);
    return 0;
}
