/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_ctl.h - Microsoft certificate trust lists (CTLs).
 *
 * A CTL is a PKCS#7 SignedData (eContentType szOID_CTL) over a list of
 * subjects, each named by an identifier and carrying attributes. There is
 * no published specification; the structure is the CTL_INFO that wincrypt.h
 * declares:
 *
 *   CertificateTrustList ::= SEQUENCE {
 *     version INTEGER DEFAULT 0, subjectUsage SEQUENCE OF OID,
 *     listIdentifier OCTET STRING OPTIONAL, sequenceNumber INTEGER OPTIONAL,
 *     thisUpdate Time, nextUpdate Time OPTIONAL,
 *     subjectAlgorithm AlgorithmIdentifier,
 *     trustedSubjects SEQUENCE OF TrustedSubject OPTIONAL,
 *     extensions [0] EXPLICIT Extensions OPTIONAL }
 *   TrustedSubject ::= SEQUENCE { subjectIdentifier OCTET STRING,
 *     subjectAttributes SET OF Attribute OPTIONAL }
 *
 * Catalogs (wgt_catalog.h) are CTLs of files. Windows Update delivers CTLs
 * of certificates too: authroot.stl lists the roots of Microsoft's root
 * program, each with the restrictions Microsoft has placed on it, and
 * disallowedcert.stl the certificates Windows refuses to trust. Windows
 * keeps the current ones in the registry under
 * HKLM\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate
 * (EncodedCtl and DisallowedCertEncodedCtl).
 */
#ifndef WGT_CTL_H
#define WGT_CTL_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"
#include "wgt/wgt_trust.h"

WGT_BEGIN_DECLS

/* wgt_ctl.kind, from the subject usage */
#define WGT_CTL_OTHER      0u
#define WGT_CTL_CATALOG    1u /* szOID_CATALOG_LIST: files (a .cat) */
#define WGT_CTL_ROOTS      2u /* szOID_ROOT_LIST_SIGNER: authroot.stl */
#define WGT_CTL_DISALLOWED 3u /* szOID_DISALLOWED_LIST: disallowedcert.stl */

typedef struct wgt_ctl {
    uint32_t kind;          /* WGT_CTL_* */
    uint32_t entries;       /* subjects in the list */
    wgt_span usage;         /* subjectUsage: the contents of the SEQUENCE OF OID */
    wgt_span list_id;       /* listIdentifier contents; empty if absent */
    int64_t this_update;    /* seconds since 1970 UTC */
    bool has_next_update;
    int64_t next_update;
    wgt_span subject_alg;   /* subjectAlgorithm: its OID's contents octets */
    wgt_span list;          /* the subjects, for wgt_ctl_next */
} wgt_ctl;

typedef struct wgt_ctl_entry {
    wgt_span id;    /* subjectIdentifier contents */
    wgt_span attrs; /* subjectAttributes: the contents of the SET; empty if absent */
} wgt_ctl_entry;

/*
 * Parses the CTL der (a whole .stl or .cat file) and walks every subject
 * and attribute, so that wgt_ctl_next and wgt_ctl_next_attr cannot fail on
 * what it accepted. The spans point into der. Fails with WGT_E_MALFORMED
 * when der is not a SignedData holding a certificate trust list or the
 * list is damaged.
 */
wgt_status wgt_ctl_parse(wgt_span der, wgt_ctl *out);

/*
 * Reads the subject at the front of *list and advances past it. Returns
 * WGT_E_NOT_FOUND when *list is empty and WGT_E_MALFORMED for a damaged
 * entry.
 */
wgt_status wgt_ctl_next(wgt_span *list, wgt_ctl_entry *e);

/*
 * Reads the Attribute ::= SEQUENCE { type OID, values SET OF ANY } at the
 * front of *attrs: *type gets the OID's contents octets, *values the SET's
 * contents. WGT_E_NOT_FOUND when *attrs is empty.
 */
wgt_status wgt_ctl_next_attr(wgt_span *attrs, wgt_span *type, wgt_span *values);

/*
 * The identifier of the certificate cert (whole DER) as the CTL's
 * subject_alg names it: SHA-1, MD5, or SHA-256 of the certificate, or one
 * of Windows' certificate properties named by
 * 1.3.6.1.4.1.311.10.11.<id>: the certificate's SHA-1 (3), MD5 (4) or
 * SHA-256 (107) hash, its signature hash (15: the TBSCertificate hashed
 * with the hash its signature uses), or the MD5 of its public key bits
 * (25). Fails with WGT_E_UNSUPPORTED for another algorithm (or a signature
 * hash the provider lacks), WGT_E_MALFORMED when cert does not parse, and
 * WGT_E_BUFFER_TOO_SMALL when cap is under the hash size.
 */
wgt_status wgt_ctl_cert_id(wgt_span subject_alg, wgt_span cert, const wgt_hash_provider *hp,
                           const wgt_alloc *a, uint8_t *out, size_t cap, size_t *len);

/*
 * The restrictions an authroot.stl entry's attributes place on its root:
 * each attribute 1.3.6.1.4.1.311.10.11.<id> holds the property <id> as an
 * OCTET STRING, decoded with wgt_trust_policy_set. *out is cleared first,
 * and its spans point into attrs. WGT_E_MALFORMED when a property that
 * carries a policy does not decode.
 */
wgt_status wgt_ctl_root_policy(wgt_span attrs, wgt_trust_policy *out);

/*
 * Checks the CTL's signature as wgt_catalog_verify does, for the purpose
 * its kind is signed for: code signing for a catalog, Microsoft's root
 * list signer (1.3.6.1.4.1.311.10.3.9) for its root and disallowed lists,
 * which is all their signer's certificate allows, and CTL signing
 * (1.3.6.1.4.1.311.10.3.1) for any other list. WGT_AC_S_EKU reports code
 * signing only, so it is not set for lists.
 */
wgt_status wgt_ctl_verify(wgt_span der, const wgt_alloc *a, const wgt_ac_params *p,
                          wgt_ac_sig *out);

WGT_END_DECLS

#endif /* WGT_CTL_H */
