/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_status.h - status codes used by all common code.
 *
 * Zero is success; failures are negative. Core code never returns errno or
 * NTSTATUS values: each PAL converts native errors at its boundary.
 */
#ifndef WGT_STATUS_H
#define WGT_STATUS_H

#include "wgt/wgt_platform.h"

WGT_BEGIN_DECLS

typedef int32_t wgt_status;

#define WGT_OK                   0
#define WGT_E_INVALID_ARG        (-1)  /* caller passed a bad argument */
#define WGT_E_NO_MEMORY          (-2)  /* allocation failed */
#define WGT_E_IO                 (-3)  /* read or OS I/O failure */
#define WGT_E_NOT_FOUND          (-4)  /* file or object does not exist */
#define WGT_E_ACCESS             (-5)  /* permission denied or sharing violation */
#define WGT_E_TRUNCATED          (-6)  /* data ended before a structure did */
#define WGT_E_MALFORMED          (-7)  /* data violates its format */
#define WGT_E_UNSUPPORTED        (-8)  /* valid but not handled */
#define WGT_E_OVERFLOW           (-9)  /* arithmetic on untrusted values overflowed */
#define WGT_E_BUFFER_TOO_SMALL   (-10) /* output buffer cannot hold the result */
#define WGT_E_NOT_REGULAR        (-11) /* path is not a regular file */
#define WGT_E_BAD_SIGNATURE      (-12) /* a well-formed signature does not verify */
#define WGT_E_EXPIRED            (-13) /* outside a validity period (expired or not yet valid) */
#define WGT_E_DISTRUSTED         (-14) /* explicitly distrusted, or not trusted for this use */

#define WGT_SUCCEEDED(s) ((s) >= 0)
#define WGT_FAILED(s)    ((s) < 0)

/* Short stable name for a status ("ok", "io", ...), never NULL. */
const char *wgt_status_name(wgt_status s);

WGT_END_DECLS

#endif /* WGT_STATUS_H */
