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
 *
 * A store may also restrict its anchors (wgt_trust_policy) the way
 * Microsoft's root program restricts the roots Windows trusts, and name
 * certificates that must never be trusted wherever they appear in a chain
 * (Windows' Disallowed store and disallowed-certificate list).
 */
#ifndef WGT_TRUST_H
#define WGT_TRUST_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* wgt_trust_policy.flags */
#define WGT_TP_PURPOSES   0x01u /* purposes is set */
#define WGT_TP_DISABLED   0x02u /* disabled is set */
#define WGT_TP_NOT_BEFORE 0x04u /* not_before is set */

/*
 * Restrictions on one anchor. Purpose lists are DER SEQUENCE OF OBJECT
 * IDENTIFIER (whole encodings, as Windows stores them) naming extended key
 * usages; anyExtendedKeyUsage in a list stands for every purpose.
 *
 * A chain is judged for one purpose: code signing for a signer, none for a
 * time-stamping authority (Windows asks no purpose of a timestamp's chain,
 * so only rules that apply to every purpose affect it). With TP_PURPOSES,
 * the anchor is trusted only for the purposes listed. TP_DISABLED and
 * TP_NOT_BEFORE apply to the purposes in their own lists, or to every
 * purpose when the list is empty:
 *   - disabled: signatures made at or after this time (the timestamp's
 *     time, or the current time without one) are not trusted;
 *   - not_before: certificates issued (notBefore) at or after this time are
 *     not trusted; the end certificate of the chain is the one judged.
 * Times are seconds since 1970-01-01T00:00:00Z.
 */
typedef struct wgt_trust_policy {
    uint32_t flags;               /* WGT_TP_* */
    wgt_span purposes;            /* TP_PURPOSES: the only purposes it is trusted for */
    int64_t disabled;             /* TP_DISABLED */
    wgt_span disabled_purposes;   /* purposes disabled; empty: all */
    int64_t not_before;           /* TP_NOT_BEFORE */
    wgt_span not_before_purposes; /* purposes not_before applies to; empty: all */
} wgt_trust_policy;

/*
 * Windows certificate property IDs (wincrypt.h) that carry a policy, as
 * CertGetCertificateContextProperty returns them and Microsoft's
 * authroot.stl lists them for each root.
 */
#define WGT_PROP_ENHKEY_USAGE            9u   /* purposes */
#define WGT_PROP_DISALLOWED_FILETIME     104u /* disabled */
#define WGT_PROP_DISALLOWED_ENHKEY_USAGE 122u /* disabled_purposes */
#define WGT_PROP_NOT_BEFORE_FILETIME     126u /* not_before */
#define WGT_PROP_NOT_BEFORE_ENHKEY_USAGE 127u /* not_before_purposes */

/*
 * Sets the part of *p that property id gives from v, the property's raw
 * bytes. Purpose lists must be one DER SEQUENCE OF OBJECT IDENTIFIER;
 * spans into v are kept, so v must outlive p. A FILETIME is 8 bytes,
 * little-endian, in 100 ns units since 1601; an empty or zero one sets
 * nothing (Windows leaves some that way). Other ids are ignored. Fails
 * with WGT_E_MALFORMED, leaving p unchanged, for a value that does not
 * decode.
 */
wgt_status wgt_trust_policy_set(wgt_trust_policy *p, uint32_t id, wgt_span v);

/* True when the DER purpose list (see wgt_trust_policy) names purpose
 * (OBJECT IDENTIFIER contents octets) or anyExtendedKeyUsage. */
bool wgt_trust_purposes_have(wgt_span list, const uint8_t *purpose, size_t len);

typedef struct wgt_trust_store {
    void *ctx;
    /*
     * Sets *cert to the index-th (0, 1, ...) trusted certificate whose
     * subject Name has exactly the DER encoding subject, and returns
     * WGT_OK, or WGT_E_NOT_FOUND when there are no more. The bytes must
     * stay valid and unchanged until the check that asked returns.
     */
    wgt_status (*find_fn)(void *ctx, wgt_span subject, size_t index, wgt_span *cert);
    /*
     * Optional; NULL when no anchor is restricted. For cert, an anchor as
     * find_fn returned it, sets *out and returns WGT_OK, or returns
     * WGT_E_NOT_FOUND when it is not restricted. Spans in *out follow the
     * same lifetime rule as find_fn's bytes.
     */
    wgt_status (*policy_fn)(void *ctx, wgt_span cert, wgt_trust_policy *out);
    /*
     * Optional; NULL when nothing is distrusted. True when cert (a whole
     * DER certificate, carried in a signature or an anchor) must not be
     * trusted: a chain through it is never trusted.
     */
    bool (*distrust_fn)(void *ctx, wgt_span cert);
} wgt_trust_store;

typedef struct wgt_trust_list {
    wgt_trust_store store; /* pass &list.store */
    const wgt_span *certs;
    wgt_span *subjects;
    const wgt_trust_policy *policies; /* NULL, or one per certificate */
    size_t count;
} wgt_trust_list;

/*
 * Sets up l over certs[0..count), which must outlive it. subjects is
 * caller storage for count entries, filled here so that lookups need not
 * parse again. A certificate that does not parse is never found; *bad
 * (may be NULL) gets how many there are. The store has no policies and
 * distrusts nothing; see wgt_trust_list_set_policies.
 */
void wgt_trust_list_init(wgt_trust_list *l, const wgt_span *certs, wgt_span *subjects,
                         size_t count, size_t *bad);

/*
 * Gives l's anchors policies: policies[i] for certs[i] (a policy with
 * flags 0 restricts nothing). policies must outlive l; NULL removes them.
 */
void wgt_trust_list_set_policies(wgt_trust_list *l, const wgt_trust_policy *policies);

WGT_END_DECLS

#endif /* WGT_TRUST_H */
