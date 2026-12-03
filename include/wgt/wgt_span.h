/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_span.h - bounds-checked views over bytes and endian-explicit readers.
 *
 * Parsers never overlay C structs on file data: layout, packing, alignment,
 * and byte order differ across compilers and formats. Instead every field
 * is read through these accessors, which fail rather than read out of
 * bounds.
 */
#ifndef WGT_SPAN_H
#define WGT_SPAN_H

#include "wgt/wgt_platform.h"

typedef enum wgt_endian {
    WGT_ENDIAN_NONE = 0,
    WGT_ENDIAN_LITTLE = 1,
    WGT_ENDIAN_BIG = 2
} wgt_endian;

typedef struct wgt_span {
    const uint8_t *p;
    size_t len;
} wgt_span;

WGT_INLINE wgt_span wgt_span_make(const void *p, size_t len)
{
    wgt_span s;
    s.p = (const uint8_t *)p;
    s.len = p != NULL ? len : 0;
    return s;
}

/* True when n bytes starting at off are inside the span. */
WGT_INLINE bool wgt_span_has(wgt_span s, size_t off, size_t n)
{
    return off <= s.len && n <= s.len - off;
}

WGT_INLINE bool wgt_span_sub(wgt_span s, size_t off, size_t n, wgt_span *out)
{
    if (!wgt_span_has(s, off, n))
        return false;
    out->p = s.p + off;
    out->len = n;
    return true;
}

WGT_INLINE bool wgt_rd_u8(wgt_span s, size_t off, uint8_t *v)
{
    if (!wgt_span_has(s, off, 1))
        return false;
    *v = s.p[off];
    return true;
}

WGT_INLINE bool wgt_rd_le16(wgt_span s, size_t off, uint16_t *v)
{
    const uint8_t *b;
    if (!wgt_span_has(s, off, 2))
        return false;
    b = s.p + off;
    *v = (uint16_t)((unsigned)b[0] | ((unsigned)b[1] << 8));
    return true;
}

WGT_INLINE bool wgt_rd_be16(wgt_span s, size_t off, uint16_t *v)
{
    const uint8_t *b;
    if (!wgt_span_has(s, off, 2))
        return false;
    b = s.p + off;
    *v = (uint16_t)(((unsigned)b[0] << 8) | (unsigned)b[1]);
    return true;
}

WGT_INLINE bool wgt_rd_le32(wgt_span s, size_t off, uint32_t *v)
{
    const uint8_t *b;
    if (!wgt_span_has(s, off, 4))
        return false;
    b = s.p + off;
    *v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
         ((uint32_t)b[3] << 24);
    return true;
}

WGT_INLINE bool wgt_rd_be32(wgt_span s, size_t off, uint32_t *v)
{
    const uint8_t *b;
    if (!wgt_span_has(s, off, 4))
        return false;
    b = s.p + off;
    *v = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) |
         (uint32_t)b[3];
    return true;
}

WGT_INLINE bool wgt_rd_le64(wgt_span s, size_t off, uint64_t *v)
{
    uint32_t lo = 0, hi = 0; /* set below; GCC cannot always tell */
    if (!wgt_span_has(s, off, 8))
        return false;
    (void)wgt_rd_le32(s, off, &lo);
    (void)wgt_rd_le32(s, off + 4, &hi);
    *v = (uint64_t)lo | ((uint64_t)hi << 32);
    return true;
}

WGT_INLINE bool wgt_rd_be64(wgt_span s, size_t off, uint64_t *v)
{
    uint32_t hi = 0, lo = 0;
    if (!wgt_span_has(s, off, 8))
        return false;
    (void)wgt_rd_be32(s, off, &hi);
    (void)wgt_rd_be32(s, off + 4, &lo);
    *v = ((uint64_t)hi << 32) | (uint64_t)lo;
    return true;
}

/* Readers for formats whose byte order is only known at run time (ELF,
 * Mach-O). WGT_ENDIAN_NONE always fails. */
WGT_INLINE bool wgt_rd_u16e(wgt_span s, size_t off, wgt_endian e, uint16_t *v)
{
    if (e == WGT_ENDIAN_LITTLE)
        return wgt_rd_le16(s, off, v);
    if (e == WGT_ENDIAN_BIG)
        return wgt_rd_be16(s, off, v);
    return false;
}

WGT_INLINE bool wgt_rd_u32e(wgt_span s, size_t off, wgt_endian e, uint32_t *v)
{
    if (e == WGT_ENDIAN_LITTLE)
        return wgt_rd_le32(s, off, v);
    if (e == WGT_ENDIAN_BIG)
        return wgt_rd_be32(s, off, v);
    return false;
}

WGT_INLINE bool wgt_rd_u64e(wgt_span s, size_t off, wgt_endian e, uint64_t *v)
{
    if (e == WGT_ENDIAN_LITTLE)
        return wgt_rd_le64(s, off, v);
    if (e == WGT_ENDIAN_BIG)
        return wgt_rd_be64(s, off, v);
    return false;
}

#endif /* WGT_SPAN_H */
