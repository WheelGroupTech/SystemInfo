/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_catalog.h - Windows catalog files (.cat).
 *
 * A catalog is a PKCS#7 SignedData whose content is a certificate trust
 * list (szOID_CTL) of members, each naming a file by its hash: for a PE
 * image the Authenticode image hash (see wgt_ac_params.image_algs),
 * otherwise the hash of the whole file. The one signature covers every
 * member, so a file listed in a catalog whose signature checks out is
 * signed as surely as by an embedded signature. Windows keeps the catalogs
 * it uses in System32\CatRoot.
 *
 * wgt_catalog_parse finds the list of members and checks its shape;
 * wgt_catalog_next walks it. wgt_catalog_verify checks the signature the
 * way wgt_authenticode_check checks an embedded one.
 */
#ifndef WGT_CATALOG_H
#define WGT_CATALOG_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* wgt_catalog.version, from the list's subject algorithm */
#define WGT_CAT_V1 1u /* catalogListMember: members tagged by a UTF-16 hex string, SHA-1 */
#define WGT_CAT_V2 2u /* catalogListMember2: members tagged by the hash itself, SHA-256 */

/* wgt_cat_member.kind, from its SpcIndirectDataContent */
#define WGT_CAT_M_NONE  0u /* no SpcIndirectDataContent: alg and digest are not set */
#define WGT_CAT_M_PE    1u /* the Authenticode image hash of a PE file */
#define WGT_CAT_M_FLAT  2u /* the hash of the whole file */
#define WGT_CAT_M_OTHER 3u /* another kind of subject (a script or installer format) */

typedef struct wgt_catalog {
    uint32_t version;    /* WGT_CAT_V1 or WGT_CAT_V2 */
    uint32_t members;    /* entries in the list */
    int64_t this_update; /* when the list was made, seconds since 1970 UTC */
    wgt_span list;       /* the entries, for wgt_catalog_next; points into the catalog */
} wgt_catalog;

typedef struct wgt_cat_member {
    wgt_span tag;      /* subjectIdentifier: the hash (V2) or its hex in UTF-16LE (V1) */
    uint32_t kind;     /* WGT_CAT_M_* */
    wgt_hash_alg alg;  /* the digest's algorithm; WGT_HASH_NONE when unknown */
    wgt_span digest;   /* the file's hash; wgt_hash_size(alg) bytes when alg is known */
} wgt_cat_member;

/*
 * Parses the catalog der (the whole .cat file) and walks every member, so
 * that wgt_catalog_next cannot fail on out->list afterwards. The spans
 * point into der. Fails with WGT_E_MALFORMED when der is not a SignedData
 * holding a certificate trust list, or the list is damaged, and
 * WGT_E_UNSUPPORTED for a trust list of something other than files (such
 * as Windows' authroot.stl) or an unknown subject algorithm.
 */
wgt_status wgt_catalog_parse(wgt_span der, wgt_catalog *out);

/*
 * Reads the member at the front of *list and advances past it. Returns
 * WGT_E_NOT_FOUND when *list is empty and WGT_E_MALFORMED for a damaged
 * entry.
 */
wgt_status wgt_catalog_next(wgt_span *list, wgt_cat_member *m);

/*
 * Checks the catalog's signature as wgt_authenticode_check checks an
 * embedded one: the signer's messageDigest against the list
 * (WGT_AC_CONTENT_OK), the signer's signature, its chain, its timestamp,
 * validity, and trust. digest_alg, digest_len, and WGT_AC_DIGEST_OK are
 * not used; p->image_algs is ignored. Returns out->status: WGT_OK when the
 * SignedData parsed, else why not (WGT_E_MALFORMED, WGT_E_NO_MEMORY, ...).
 *
 * Hash states and verification scratch come from a.
 */
wgt_status wgt_catalog_verify(wgt_span der, const wgt_alloc *a, const wgt_ac_params *p,
                              wgt_ac_sig *out);

WGT_END_DECLS

#endif /* WGT_CATALOG_H */
