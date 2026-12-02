/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * pem.h - reading DER objects from files: PEM blocks, or DER back to back.
 */
#ifndef WGTSCAN_PEM_H
#define WGTSCAN_PEM_H

#include "wgt/wgt_status.h"

/* Length of the DER SEQUENCE at p, or 0 when it does not fit in n. */
size_t der_seq_len(const uint8_t *p, size_t n);

/* Called for each object found; a failure stops the walk and is returned. */
typedef wgt_status (*der_fn)(void *ctx, const uint8_t *der, size_t len);

/*
 * Calls fn for each object in buf[0..n): each PEM block labelled label
 * ("CERTIFICATE", "X509 CRL"; decoded in place, other blocks and text
 * around them ignored) when buf holds a PEM header, else each DER SEQUENCE
 * back to back. *count gets how many. WGT_E_MALFORMED for a damaged block
 * or bytes that are not DER, and when there is none.
 */
wgt_status der_each(uint8_t *buf, size_t n, const char *label, der_fn fn, void *ctx,
                    size_t *count);

/* Reads a whole file of at most 64 MiB into a malloc'd buffer. */
wgt_status read_small_file(const char *path, uint8_t **buf, size_t *len);

#endif /* WGTSCAN_PEM_H */
