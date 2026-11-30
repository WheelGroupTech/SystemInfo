/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * links.h - the scanner's cache of verified certificate links, keyed by the
 * SHA-256 of each certificate.
 */
#ifndef WGTSCAN_LINKS_H
#define WGTSCAN_LINKS_H

#include "wgt/wgt_authenticode.h"

typedef struct links {
    wgt_ac_link_cache cache; /* pass &l.cache in wgt_ac_params.links */
    uint8_t (*keys)[64];     /* SHA-256(cert) || SHA-256(issuer); all zero when empty */
    size_t used, cap;        /* cap is 0 or a power of two */
    uint64_t hits;
} links;

void links_init(links *l);
void links_free(links *l);

#endif /* WGTSCAN_LINKS_H */
