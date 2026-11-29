/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_trust.h - trust anchors: the certificates a caller trusts.
 *
 * Core code cannot read an operating system's certificate stores, so the
 * caller supplies a wgt_trust_store that looks certificates up by subject.
 * wgt_trust_list is one over DER certificates already in memory: a
 * kernel's built-in roots, a PEM bundle, or a copy of a Windows store.
 *
 * Any certificate may be an anchor, not only a self-signed root. Only the
 * name and key of an anchor are relied on; its extensions are not checked.
 */
#ifndef WGT_TRUST_H
#define WGT_TRUST_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

typedef struct wgt_trust_store {
    void *ctx;
    /*
     * Sets *cert to the index-th (0, 1, ...) trusted certificate whose
     * subject Name has exactly the DER encoding subject, and returns
     * WGT_OK, or WGT_E_NOT_FOUND when there are no more. The bytes must
     * stay valid and unchanged until the check that asked returns.
     */
    wgt_status (*find_fn)(void *ctx, wgt_span subject, size_t index, wgt_span *cert);
} wgt_trust_store;

typedef struct wgt_trust_list {
    wgt_trust_store store; /* pass &list.store */
    const wgt_span *certs;
    wgt_span *subjects;
    size_t count;
} wgt_trust_list;

/*
 * Sets up l over certs[0..count), which must outlive it. subjects is
 * caller storage for count entries, filled here so that lookups need not
 * parse again. A certificate that does not parse is never found; *bad
 * (may be NULL) gets how many there are.
 */
void wgt_trust_list_init(wgt_trust_list *l, const wgt_span *certs, wgt_span *subjects,
                         size_t count, size_t *bad);

WGT_END_DECLS

#endif /* WGT_TRUST_H */
