/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots_posix.c - no system store for Authenticode roots or catalogs.
 *
 * The TLS bundles of Linux, the BSDs, and macOS do not carry the roots
 * Windows code signing chains to, so roots come only from -t files,
 * Windows' restrictions and distrusted certificates only from -A lists,
 * catalogs only from -c, and CRLs only from -R.
 */
#include <stddef.h>

#include "catalogs.h"
#include "distrust.h"
#include "revocation.h"
#include "roots.h"

wgt_status roots_load_system(roots *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}

wgt_status roots_load_system_ca(roots *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}

wgt_status distrust_load_system(distrust *d, size_t *certs, size_t *listed)
{
    (void)d;
    *certs = *listed = 0;
    return WGT_E_UNSUPPORTED;
}

char *catalogs_system_dir(void)
{
    return NULL;
}

wgt_status revocation_load_system(revocation *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}
