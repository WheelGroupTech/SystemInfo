/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_checked.h - overflow-checked arithmetic for values read from files.
 *
 * Every offset or size that comes from untrusted input goes through one of
 * these before it is used. Each returns false (and leaves *r untouched) on
 * overflow.
 */
#ifndef WGT_CHECKED_H
#define WGT_CHECKED_H

#include "wgt/wgt_platform.h"

WGT_INLINE bool wgt_add_size(size_t a, size_t b, size_t *r)
{
    if (b > WGT_SIZE_MAX - a)
        return false;
    *r = a + b;
    return true;
}

WGT_INLINE bool wgt_mul_size(size_t a, size_t b, size_t *r)
{
    if (a != 0 && b > WGT_SIZE_MAX / a)
        return false;
    *r = a * b;
    return true;
}

WGT_INLINE bool wgt_add_u64(uint64_t a, uint64_t b, uint64_t *r)
{
    if (b > WGT_U64_MAX - a)
        return false;
    *r = a + b;
    return true;
}

WGT_INLINE bool wgt_mul_u64(uint64_t a, uint64_t b, uint64_t *r)
{
    if (a != 0 && b > WGT_U64_MAX / a)
        return false;
    *r = a * b;
    return true;
}

/* True when [off, off + len) lies inside a region of 'total' bytes. */
WGT_INLINE bool wgt_range_ok(uint64_t off, uint64_t len, uint64_t total)
{
    return off <= total && len <= total - off;
}

/* Narrow a 64-bit value to size_t, failing if it does not fit. */
WGT_INLINE bool wgt_u64_to_size(uint64_t v, size_t *r)
{
    if (v > (uint64_t)WGT_SIZE_MAX)
        return false;
    *r = (size_t)v;
    return true;
}

#endif /* WGT_CHECKED_H */
