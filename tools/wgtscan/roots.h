/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots.h - the certificates the scanner trusts, from files and from the
 * operating system's root store.
 */
#ifndef WGTSCAN_ROOTS_H
#define WGTSCAN_ROOTS_H

#include "wgt/wgt_status.h"
#include "wgt/wgt_trust.h"

typedef struct roots {
    wgt_span *certs;    /* each owns a malloc copy */
    wgt_span *subjects;
    size_t count, cap;
    size_t bad;         /* certificates that did not parse, set by roots_store */
    wgt_trust_list list;
} roots;

/* Adds a copy of one DER certificate. */
wgt_status roots_add(roots *r, const uint8_t *der, size_t len);

/*
 * Adds the certificates in a file: PEM ("-----BEGIN CERTIFICATE-----"
 * blocks, anything between them ignored) or DER (one certificate or
 * several back to back). *added gets how many. WGT_E_MALFORMED when the
 * file holds none.
 */
wgt_status roots_load_file(roots *r, const char *path, size_t *added);

/*
 * Adds the operating system's trusted roots (Windows: the Root and
 * AuthRoot stores). WGT_E_UNSUPPORTED where there is no such store.
 */
wgt_status roots_load_system(roots *r, size_t *added);

/* The trust store over what was added; NULL when nothing was. */
const wgt_trust_store *roots_store(roots *r);

void roots_free(roots *r);

#endif /* WGTSCAN_ROOTS_H */
