/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#include "wgt/wgt_text.h"
#include "wgt/wgt_checked.h"

static bool is_surrogate(uint32_t c)
{
    return c >= 0xD800u && c <= 0xDFFFu;
}

/* Decodes one sequence; allow_surrogates selects WTF-8 instead of UTF-8. */
static size_t decode(const uint8_t *p, size_t n, uint32_t *cp, bool allow_surrogates)
{
    uint32_t c;
    size_t len, i;
    uint8_t b0;

    if (n == 0)
        return 0;
    b0 = p[0];
    if (b0 < 0x80u) {
        *cp = b0;
        return 1;
    } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
        len = 2;
        c = (uint32_t)(b0 & 0x1Fu);
    } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
        len = 3;
        c = (uint32_t)(b0 & 0x0Fu);
    } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
        len = 4;
        c = (uint32_t)(b0 & 0x07u);
    } else {
        return 0; /* continuation byte, overlong lead (C0/C1), or F5..FF */
    }
    if (n < len)
        return 0;
    for (i = 1; i < len; i++) {
        if ((p[i] & 0xC0u) != 0x80u)
            return 0;
        c = (c << 6) | (uint32_t)(p[i] & 0x3Fu);
    }
    if (len == 3 && c < 0x800u)
        return 0; /* overlong */
    if (len == 4 && (c < 0x10000u || c > 0x10FFFFu))
        return 0; /* overlong or out of range */
    if (!allow_surrogates && is_surrogate(c))
        return 0;
    *cp = c;
    return len;
}

size_t wgt_utf8_decode(const uint8_t *p, size_t n, uint32_t *cp)
{
    return decode(p, n, cp, false);
}

/* Encodes c (<= 0x10FFFF, surrogates allowed) and returns 1-4. */
static size_t encode(uint32_t c, uint8_t out[4])
{
    if (c < 0x80u) {
        out[0] = (uint8_t)c;
        return 1;
    }
    if (c < 0x800u) {
        out[0] = (uint8_t)(0xC0u | (c >> 6));
        out[1] = (uint8_t)(0x80u | (c & 0x3Fu));
        return 2;
    }
    if (c < 0x10000u) {
        out[0] = (uint8_t)(0xE0u | (c >> 12));
        out[1] = (uint8_t)(0x80u | ((c >> 6) & 0x3Fu));
        out[2] = (uint8_t)(0x80u | (c & 0x3Fu));
        return 3;
    }
    out[0] = (uint8_t)(0xF0u | (c >> 18));
    out[1] = (uint8_t)(0x80u | ((c >> 12) & 0x3Fu));
    out[2] = (uint8_t)(0x80u | ((c >> 6) & 0x3Fu));
    out[3] = (uint8_t)(0x80u | (c & 0x3Fu));
    return 4;
}

wgt_status wgt_wtf8_from_utf16(const uint16_t *src, size_t n, char *dst,
                             size_t dst_cap, size_t *dst_len)
{
    size_t i = 0, o = 0;

    if (dst_len == NULL || (src == NULL && n != 0))
        return WGT_E_INVALID_ARG;
    while (i < n) {
        uint8_t tmp[4];
        size_t k;
        uint32_t c = src[i++];

        if (c >= 0xD800u && c <= 0xDBFFu && i < n && src[i] >= 0xDC00u &&
            src[i] <= 0xDFFFu) {
            c = 0x10000u + ((c - 0xD800u) << 10) + ((uint32_t)src[i] - 0xDC00u);
            i++;
        }
        k = encode(c, tmp);
        if (dst != NULL) {
            if (dst_cap - o < k)
                return WGT_E_BUFFER_TOO_SMALL;
            wgt_memcpy(dst + o, tmp, k);
        }
        if (!wgt_add_size(o, k, &o))
            return WGT_E_OVERFLOW;
    }
    *dst_len = o;
    return WGT_OK;
}

wgt_status wgt_utf16_from_wtf8(const char *src, size_t n, uint16_t *dst,
                             size_t dst_cap, size_t *dst_len)
{
    const uint8_t *p = (const uint8_t *)src;
    size_t i = 0, o = 0;

    if (dst_len == NULL || (src == NULL && n != 0))
        return WGT_E_INVALID_ARG;
    while (i < n) {
        uint32_t c;
        size_t units;
        size_t k = decode(p + i, n - i, &c, true);

        if (k == 0)
            return WGT_E_MALFORMED;
        i += k;
        units = c >= 0x10000u ? 2 : 1;
        if (dst != NULL) {
            if (dst_cap - o < units)
                return WGT_E_BUFFER_TOO_SMALL;
            if (units == 2) {
                c -= 0x10000u;
                dst[o] = (uint16_t)(0xD800u + (c >> 10));
                dst[o + 1] = (uint16_t)(0xDC00u + (c & 0x3FFu));
            } else {
                dst[o] = (uint16_t)c;
            }
        }
        o += units; /* o <= i, so this cannot overflow */
    }
    *dst_len = o;
    return WGT_OK;
}
