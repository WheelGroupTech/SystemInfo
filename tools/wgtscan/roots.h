/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots.h - the certificates the scanner trusts, from files and from the
 * operating system's root store, with the restrictions Windows places on
 * them. The same structure holds the intermediate certificates (Windows'
 * CA store) used to complete chains, which are not trusted.
 */
#ifndef WGTSCAN_ROOTS_H
#define WGTSCAN_ROOTS_H

#include "wgt/wgt_status.h"
#include "wgt/wgt_trust.h"

typedef struct roots {
    wgt_span *certs;    /* each owns a malloc copy */
    wgt_span *subjects;
    wgt_trust_policy *policies; /* one per certificate; flags 0 when unrestricted */
    size_t count, cap;
    size_t bad;         /* certificates that did not parse, set by roots_store */
    uint8_t **owned;    /* copies of property values the policies point into */
    size_t nowned, owned_cap;
    wgt_trust_list list;
} roots;

/* Adds a copy of one DER certificate. */
wgt_status roots_add(roots *r, const uint8_t *der, size_t len);

/*
 * Restricts certificate i with a copy of the Windows property id's value
 * (see wgt_trust_policy_set). Values that do not decode are ignored.
 */
wgt_status roots_add_policy(roots *r, size_t i, uint32_t id, const uint8_t *v, size_t len);

/* Certificates with a restriction. */
size_t roots_restricted(const roots *r);

/*
 * Takes ownership of der (malloc'd), a root program list (authroot.stl),
 * and gives each certificate it names the restrictions it lists, in place
 * of any it had; the policies follow at once in a store from roots_store.
 * *named gets how many of r's certificates it names. WGT_E_UNSUPPORTED
 * when it is another kind of list; der is freed on failure.
 */
wgt_status roots_apply_ctl(roots *r, uint8_t *der, size_t len, size_t *named);

/*
 * Adds the certificates in a file: PEM ("-----BEGIN CERTIFICATE-----"
 * blocks, anything between them ignored) or DER (one certificate or
 * several back to back). *added gets how many. WGT_E_MALFORMED when the
 * file holds none.
 */
wgt_status roots_load_file(roots *r, const char *path, size_t *added);

/*
 * Adds the operating system's trusted roots (Windows: the Root and
 * AuthRoot stores, with the restrictions their properties hold).
 * WGT_E_UNSUPPORTED where there is no such store.
 */
wgt_status roots_load_system(roots *r, size_t *added);

/*
 * Adds the operating system's intermediate certificates (Windows: the CA
 * store). WGT_E_UNSUPPORTED where there is no such store.
 */
wgt_status roots_load_system_ca(roots *r, size_t *added);

/* The trust store over what was added; NULL when nothing was. */
const wgt_trust_store *roots_store(roots *r);

void roots_free(roots *r);

#endif /* WGTSCAN_ROOTS_H */
