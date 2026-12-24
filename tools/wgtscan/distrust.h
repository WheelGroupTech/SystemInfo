/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * distrust.h - certificates the scanner must never trust: Windows'
 * Disallowed store (whole certificates) and disallowed-certificate lists
 * (CTLs naming certificates by a hash). Also joins them with the trusted
 * roots into the one wgt_trust_store the checks use.
 */
#ifndef WGTSCAN_DISTRUST_H
#define WGTSCAN_DISTRUST_H

#include "wgt/wgt_ctl.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_status.h"
#include "wgt/wgt_trust.h"

/* One disallowed-certificate list: its identifiers, sorted. */
typedef struct distrust_list {
    uint8_t *der;     /* the CTL, owned */
    wgt_ctl ctl;
    wgt_span *ids;
    size_t count;
} distrust_list;

/* A certificate seen before, with the verdict on it. */
typedef struct distrust_seen {
    uint64_t h;       /* FNV-1a of the bytes; 0 for an empty slot */
    uint8_t *der;     /* a copy, compared in full on a match */
    size_t len;
    bool bad;
} distrust_seen;

typedef struct distrust {
    const wgt_hash_provider *hash; /* set before anything is added; NULL: the portable one */
    uint8_t (*certs)[32]; /* SHA-256 of each distrusted certificate, sorted */
    size_t ncerts, certs_cap;
    distrust_list *lists;
    size_t nlists;
    size_t listed;        /* identifiers over all lists */
    distrust_seen *seen;  /* open addressing, a power of two */
    size_t seen_cap, seen_used;
    uint64_t hits;        /* chain certificates found distrusted */
    const wgt_trust_store *inner;
    wgt_trust_store store; /* inner plus this; see distrust_store */
} distrust;

/* Distrusts one certificate (DER), as the Disallowed store does. */
wgt_status distrust_add_cert(distrust *d, const uint8_t *der, size_t len);

/*
 * Takes ownership of der (malloc'd), a disallowed-certificate CTL, and
 * distrusts the certificates it names. WGT_E_UNSUPPORTED when it is
 * another kind of list; der is freed on failure.
 */
wgt_status distrust_add_ctl(distrust *d, uint8_t *der, size_t len);

/*
 * Adds the operating system's distrusted certificates (Windows: the
 * Disallowed store and DisallowedCertEncodedCtl). *certs and *listed get
 * how many certificates and list entries. WGT_E_UNSUPPORTED elsewhere.
 */
wgt_status distrust_load_system(distrust *d, size_t *certs, size_t *listed);

/*
 * The trust store to check with: inner's anchors and policies, and this
 * distrust. NULL when inner is NULL. d must not change afterwards.
 */
const wgt_trust_store *distrust_store(distrust *d, const wgt_trust_store *inner);

void distrust_free(distrust *d);

#endif /* WGTSCAN_DISTRUST_H */
