/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_crl.h - certificate revocation lists (RFC 5280, section 5).
 *
 * wgt_crl_parse records where each field is (views into the caller's
 * buffer, which must outlive the wgt_crl) and checks every entry once, so
 * that walking the entries later cannot fail. A CRL says something about
 * a certificate only when it covers it (wgt_crl_covers) and the
 * certificate's issuer signed it (wgt_crl_check_signed); wgt_crl_status
 * does all of that for a set of CRLs.
 *
 * Only complete CRLs are used. Delta CRLs, indirect CRLs, CRLs limited to
 * some revocation reasons, and CRLs with a critical extension not decoded
 * here cover nothing. A CRL past its nextUpdate is still used: an entry
 * in it is still a revocation, and wgt_rev_info.as_of says how old a
 * clean result is.
 *
 * wgt_revocation_source is how a caller hands CRLs (or anything else that
 * knows revocations) to wgt_authenticode_check; wgt_crl_list is one over
 * DER CRLs already in memory.
 */
#ifndef WGT_CRL_H
#define WGT_CRL_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"
#include "wgt/wgt_x509.h"

WGT_BEGIN_DECLS

/* wgt_crl.flags */
#define WGT_CRL_F_NEXT_UPDATE  0x0001u /* nextUpdate is present */
#define WGT_CRL_F_DELTA        0x0002u /* deltaCRLIndicator: a delta CRL */
#define WGT_CRL_F_IDP          0x0004u /* issuingDistributionPoint is present */
#define WGT_CRL_F_IDP_NAMES    0x0008u /* it names distribution points (idp_names) */
#define WGT_CRL_F_IDP_RELATIVE 0x0010u /* it names one relative to the issuer */
#define WGT_CRL_F_ONLY_USER    0x0020u /* onlyContainsUserCerts */
#define WGT_CRL_F_ONLY_CA      0x0040u /* onlyContainsCACerts */
#define WGT_CRL_F_SOME_REASONS 0x0080u /* onlySomeReasons */
#define WGT_CRL_F_INDIRECT     0x0100u /* indirectCRL, or an entry names another issuer */
#define WGT_CRL_F_ONLY_ATTR    0x0200u /* onlyContainsAttributeCerts */
#define WGT_CRL_F_UNKNOWN_CRIT 0x0400u /* a critical extension not decoded here, in the
                                          CRL or in an entry */

typedef struct wgt_crl {
    wgt_span whole;       /* the CertificateList */
    wgt_span tbs;         /* TBSCertList, what the issuer signed */
    uint32_t version;     /* 1 or 2 */
    uint32_t flags;       /* WGT_CRL_F_* */
    wgt_span sig_alg;     /* signatureAlgorithm, whole encoding */
    wgt_span sig;         /* signatureValue without its unused-bits octet */
    wgt_span issuer;      /* issuer Name, whole encoding */
    int64_t this_update;  /* seconds since 1970-01-01T00:00:00Z */
    int64_t next_update;  /* when WGT_CRL_F_NEXT_UPDATE */
    wgt_span entries;     /* revokedCertificates contents; empty when none */
    size_t count;         /* entries */
    wgt_span aki;         /* authorityKeyIdentifier keyIdentifier; empty if absent */
    wgt_span idp_names;   /* WGT_CRL_F_IDP_NAMES: the fullName GeneralNames contents */
} wgt_crl;

/* CRLReason (RFC 5280 5.3.1); WGT_CRL_REASON_NONE when an entry gives none. */
#define WGT_CRL_REASON_NONE (-1)
#define WGT_CRL_REASON_UNSPECIFIED     0
#define WGT_CRL_REASON_KEY_COMPROMISE  1
#define WGT_CRL_REASON_CA_COMPROMISE   2
#define WGT_CRL_REASON_AFFILIATION     3
#define WGT_CRL_REASON_SUPERSEDED      4
#define WGT_CRL_REASON_CESSATION       5
#define WGT_CRL_REASON_HOLD            6
#define WGT_CRL_REASON_REMOVE          8
#define WGT_CRL_REASON_PRIVILEGE       9
#define WGT_CRL_REASON_AA_COMPROMISE   10

typedef struct wgt_crl_entry {
    wgt_span serial; /* userCertificate: INTEGER contents octets, as encoded */
    int64_t time;    /* revocationDate */
    int32_t reason;  /* WGT_CRL_REASON_* */
} wgt_crl_entry;

/*
 * Reads one CertificateList from the front of *in and advances past it.
 * Fails with WGT_E_MALFORMED for a bad encoding (including an entry or a
 * decoded extension that is damaged or repeated) and WGT_E_UNSUPPORTED
 * for a version above 2.
 */
wgt_status wgt_crl_parse(wgt_span *in, wgt_crl *out);

/*
 * Reads the next entry from *iter, which starts as crl.entries, and
 * advances it. Returns WGT_E_NOT_FOUND at the end; it cannot otherwise
 * fail on entries wgt_crl_parse accepted.
 */
wgt_status wgt_crl_next(wgt_span *iter, wgt_crl_entry *out);

/*
 * Looks crl's entries up for serial (INTEGER contents octets, as a
 * wgt_x509 has them; compared exactly). Returns WGT_OK with *out set, or
 * WGT_E_NOT_FOUND.
 */
wgt_status wgt_crl_find(const wgt_crl *crl, wgt_span serial, wgt_crl_entry *out);

/*
 * Checks that issuer signed crl: crl's issuer Name has the same encoding
 * as issuer's subject, issuer's keyUsage (if any) allows CRL signing, and
 * issuer's key verifies crl's signature. Returns WGT_OK,
 * WGT_E_NOT_FOUND (another issuer), WGT_E_DISTRUSTED (the key may not sign
 * CRLs), WGT_E_BAD_SIGNATURE, or WGT_E_UNSUPPORTED for an algorithm hp or
 * kp do not offer. Hash state and verify scratch come from a.
 */
wgt_status wgt_crl_check_signed(const wgt_crl *crl, const wgt_x509 *issuer,
                                const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                                const wgt_alloc *a);

/*
 * True when crl is a complete CRL from cert's issuer (the same Name
 * encoding) whose scope includes cert: no issuingDistributionPoint, or one
 * whose user/CA limits admit cert and whose distribution point names, if
 * any, share a name with a distribution point in cert's
 * cRLDistributionPoints.
 */
bool wgt_crl_covers(const wgt_crl *crl, const wgt_x509 *cert);

/* wgt_rev_info.state */
#define WGT_REV_UNKNOWN 0u /* no usable CRL covers the certificate */
#define WGT_REV_GOOD    1u /* a usable CRL covers it and does not list it */
#define WGT_REV_REVOKED 2u /* a usable CRL lists it */

/* What is known about one certificate's revocation. */
typedef struct wgt_rev_info {
    uint32_t state;  /* WGT_REV_* */
    int32_t reason;  /* REVOKED: WGT_CRL_REASON_* */
    int64_t time;    /* REVOKED: revocationDate (the earliest, if several CRLs list it) */
    int64_t as_of;   /* GOOD: the latest thisUpdate of the CRLs used; REVOKED: the
                        thisUpdate of the CRL that gave time */
} wgt_rev_info;

/*
 * Judges cert, which issuer issued, against each of crls[0..n) that parses
 * as one whole CRL, covers cert, and that issuer signed (as above): REVOKED
 * when any of them lists cert's serial, else GOOD when there is any, else
 * UNKNOWN. A CRL's age is not judged (see the top of this file).
 */
void wgt_crl_status(const wgt_span *crls, size_t n, const wgt_x509 *cert,
                    const wgt_x509 *issuer, const wgt_hash_provider *hp,
                    const wgt_pubkey_provider *kp, const wgt_alloc *a, wgt_rev_info *out);

/*
 * Revocation information from the caller. check_fn sets *out for cert, a
 * whole DER certificate that issuer (another) is known to have signed. It
 * must set out->state; WGT_REV_UNKNOWN when it knows nothing. Bytes it is
 * given are valid only during the call.
 */
typedef struct wgt_revocation_source {
    void *ctx;
    void (*check_fn)(void *ctx, wgt_span cert, wgt_span issuer, wgt_rev_info *out);
} wgt_revocation_source;

typedef struct wgt_crl_list {
    wgt_revocation_source source; /* pass &list.source */
    const wgt_span *crls;
    wgt_span *issuers;
    size_t count;
    const wgt_hash_provider *hash;
    const wgt_pubkey_provider *pubkey;
    const wgt_alloc *alloc;
} wgt_crl_list;

/*
 * Sets up l as a revocation source over crls[0..count), which must outlive
 * it, judging with wgt_crl_status and hp, kp, and a. issuers is caller
 * storage for count entries, filled here so that lookups need not parse
 * again. A span that is not one whole CRL is never used; *bad (may be
 * NULL) gets how many there are.
 */
void wgt_crl_list_init(wgt_crl_list *l, const wgt_span *crls, wgt_span *issuers, size_t count,
                       const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                       const wgt_alloc *a, size_t *bad);

/* Short stable name for a CRLReason ("key_compromise", ...), or NULL for NONE. */
const char *wgt_crl_reason_name(int32_t reason);

WGT_END_DECLS

#endif /* WGT_CRL_H */
