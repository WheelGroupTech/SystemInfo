/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_trust.c - a trust store over DER certificates in memory.
 */
#include "wgt/wgt_trust.h"
#include "wgt/wgt_x509.h"

static wgt_status list_find(void *ctx, wgt_span subject, size_t index, wgt_span *cert)
{
    const wgt_trust_list *l = (const wgt_trust_list *)ctx;
    size_t i;

    if (l == NULL || cert == NULL)
        return WGT_E_INVALID_ARG;
    for (i = 0; i < l->count; i++) {
        wgt_span s = l->subjects[i];
        if (s.len == 0 || s.len != subject.len || wgt_memcmp(s.p, subject.p, s.len) != 0)
            continue;
        if (index-- == 0) {
            *cert = l->certs[i];
            return WGT_OK;
        }
    }
    return WGT_E_NOT_FOUND;
}

void wgt_trust_list_init(wgt_trust_list *l, const wgt_span *certs, wgt_span *subjects,
                         size_t count, size_t *bad)
{
    size_t i, n = 0;

    if (l == NULL)
        return;
    l->store.ctx = l;
    l->store.find_fn = list_find;
    l->certs = certs;
    l->subjects = subjects;
    l->count = (certs == NULL || subjects == NULL) ? 0 : count;
    for (i = 0; i < l->count; i++) {
        wgt_span in = certs[i];
        wgt_x509 c;

        /* The whole span must be one certificate. */
        if (WGT_SUCCEEDED(wgt_x509_parse(&in, &c)) && in.len == 0) {
            subjects[i] = c.subject;
        } else {
            subjects[i] = wgt_span_make(NULL, 0);
            n++;
        }
    }
    if (bad != NULL)
        *bad = n;
}
