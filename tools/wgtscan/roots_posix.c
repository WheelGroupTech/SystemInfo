/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots_posix.c - no system store for Authenticode roots or catalogs.
 *
 * The TLS bundles of Linux, the BSDs, and macOS do not carry the roots
 * Windows code signing chains to, so roots come only from -t files, and
 * catalogs only from -c.
 */
#include <stddef.h>

#include "catalogs.h"
#include "roots.h"

wgt_status roots_load_system(roots *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}

char *catalogs_system_dir(void)
{
    return NULL;
}
