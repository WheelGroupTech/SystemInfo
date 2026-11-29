/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* wgt_der.c - strict DER element reader. */
#include "wgt/wgt_der.h"

wgt_status wgt_der_read(wgt_span *in, wgt_der_elem *out)
{
    uint8_t tag, b;
    size_t hdr = 2, len, i, nlen;

    if (in == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    if (!wgt_rd_u8(*in, 0, &tag) || !wgt_rd_u8(*in, 1, &b))
        return WGT_E_TRUNCATED;
    if ((tag & 0x1Fu) == 0x1Fu)
        return WGT_E_UNSUPPORTED;

    if (b < 0x80u) {
        len = b;
    } else if (b == 0x80u) {
        return WGT_E_MALFORMED; /* indefinite length is BER, not DER */
    } else {
        nlen = (size_t)(b & 0x7Fu);
        if (nlen > 4 || nlen > sizeof(size_t))
            return WGT_E_UNSUPPORTED; /* over 4 GiB */
        len = 0;
        for (i = 0; i < nlen; i++) {
            if (!wgt_rd_u8(*in, 2 + i, &b))
                return WGT_E_TRUNCATED;
            if (i == 0 && b == 0)
                return WGT_E_MALFORMED; /* leading zero octet */
            len = (len << 8) | b;
        }
        if (len < 0x80u)
            return WGT_E_MALFORMED; /* should have used the short form */
        hdr += nlen;
    }
    if (!wgt_span_has(*in, hdr, len))
        return WGT_E_TRUNCATED;

    out->tag = tag;
    out->value.p = in->p + hdr;
    out->value.len = len;
    out->whole.p = in->p;
    out->whole.len = hdr + len;
    in->p += hdr + len;
    in->len -= hdr + len;
    return WGT_OK;
}

wgt_status wgt_der_expect(wgt_span *in, uint8_t tag, wgt_der_elem *out)
{
    wgt_span save;
    wgt_status st;

    if (in == NULL)
        return WGT_E_INVALID_ARG;
    save = *in;
    st = wgt_der_read(in, out);
    if (WGT_FAILED(st))
        return st;
    if (out->tag != tag) {
        *in = save;
        return WGT_E_MALFORMED;
    }
    return WGT_OK;
}

bool wgt_der_peek(wgt_span in, uint8_t tag)
{
    uint8_t t;
    return wgt_rd_u8(in, 0, &t) && t == tag;
}

bool wgt_der_oid_is(const wgt_der_elem *e, const uint8_t *oid, size_t len)
{
    return e != NULL && e->tag == WGT_DER_OID && e->value.len == len &&
           wgt_memcmp(e->value.p, oid, len) == 0;
}

/* n decimal digits at p, or -1 if any is not a digit. */
static int32_t digits(const uint8_t *p, size_t n)
{
    int32_t v = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9')
            return -1;
        v = v * 10 + (int32_t)(p[i] - '0');
    }
    return v;
}

/* Days from 1970-01-01 to y-m-d in the proleptic Gregorian calendar. */
static int32_t days_from_civil(int32_t y, int32_t m, int32_t d)
{
    int32_t era, yoe, doy, doe;

    y -= m <= 2 ? 1 : 0;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

wgt_status wgt_der_time(const wgt_der_elem *e, int64_t *secs)
{
    static const uint8_t mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    const uint8_t *p;
    size_t n, i, yl;
    int32_t y, mo, d, h, mi, s;
    bool leap;

    if (e == NULL || secs == NULL)
        return WGT_E_INVALID_ARG;
    p = e->value.p;
    n = e->value.len;
    if (e->tag == WGT_DER_UTC_TIME) {
        if (n != 13)
            return WGT_E_MALFORMED;
        yl = 2;
    } else if (e->tag == WGT_DER_GENERALIZED_TIME) {
        if (n < 15)
            return WGT_E_MALFORMED;
        yl = 4;
        if (n > 15) { /* a fraction: ".d+" between the seconds and the Z */
            if (p[14] != '.' || n < 17)
                return WGT_E_MALFORMED;
            for (i = 15; i + 1 < n; i++)
                if (p[i] < '0' || p[i] > '9')
                    return WGT_E_MALFORMED;
        }
    } else {
        return WGT_E_MALFORMED;
    }
    if (p[n - 1] != 'Z')
        return WGT_E_MALFORMED;
    y = digits(p, yl);
    mo = digits(p + yl, 2);
    d = digits(p + yl + 2, 2);
    h = digits(p + yl + 4, 2);
    mi = digits(p + yl + 6, 2);
    s = digits(p + yl + 8, 2);
    if (y < 0 || mo < 1 || mo > 12 || d < 1 || h < 0 || h > 23 || mi < 0 || mi > 59 ||
        s < 0 || s > 59)
        return WGT_E_MALFORMED;
    if (yl == 2)
        y += y < 50 ? 2000 : 1900;
    leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (d > mdays[mo - 1] || (mo == 2 && d == 29 && !leap))
        return WGT_E_MALFORMED;
    *secs = (int64_t)days_from_civil(y, mo, d) * 86400 + (int64_t)(h * 3600 + mi * 60 + s);
    return WGT_OK;
}
