/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * revocation.h - certificate revocation lists for the scanner, from files
 * and from where Windows keeps the ones it has fetched, as one
 * wgt_revocation_source whose answers are cached per certificate link.
 */
#ifndef WGTSCAN_REVOCATION_H
#define WGTSCAN_REVOCATION_H

#include "wgt/wgt_crl.h"
#include "wgt/wgt_status.h"

/* One certificate link looked up before, with the answer. */
typedef struct rev_seen {
    uint64_t h;       /* FNV-1a of both certificates; 0 for an empty slot */
    uint8_t *der;     /* copies of the certificate then its issuer, compared in full */
    size_t cert_len, issuer_len;
    wgt_rev_info info;
} rev_seen;

typedef struct revocation {
    wgt_span *crls;   /* each owns a malloc copy */
    wgt_span *issuers;
    size_t count, cap;
    size_t entries;   /* revoked certificates listed, over all CRLs */
    size_t skipped;   /* files under a directory that are not CRLs */
    wgt_crl_list list;
    rev_seen *seen;   /* open addressing, a power of two */
    size_t seen_cap, seen_used;
    wgt_revocation_source source;
} revocation;

/* Adds a copy of one DER CRL; WGT_E_MALFORMED when it is not one. An exact
 * duplicate of one already added is dropped, and *added left false. */
wgt_status revocation_add(revocation *r, const uint8_t *der, size_t len, bool *added);

/*
 * Adds the CRLs in the file path (PEM "X509 CRL" blocks, or DER), which
 * must hold at least one, or in every file under the directory path that
 * holds one (others are counted in r->skipped). *added gets how many.
 */
wgt_status revocation_load(revocation *r, const char *path, size_t *added);

/*
 * Adds the CRLs the operating system keeps (Windows: those in the CA and
 * Root stores, and those in the URL caches of the current user and, when
 * readable, of the system's own accounts). WGT_E_UNSUPPORTED where there
 * are none.
 */
wgt_status revocation_load_system(revocation *r, size_t *added);

/*
 * The revocation source over what was added, judging with hp, kp, and a;
 * NULL when nothing was.
 */
const wgt_revocation_source *revocation_source(revocation *r, const wgt_hash_provider *hp,
                                               const wgt_pubkey_provider *kp, const wgt_alloc *a);

void revocation_free(revocation *r);

#endif /* WGTSCAN_REVOCATION_H */
