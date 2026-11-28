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
