/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Tests for the strict DER reader. */
#include <string.h>

#include "wgt_test.h"

#include "wgt/wgt_der.h"

static wgt_status read1(const uint8_t *b, size_t n, wgt_der_elem *e, size_t *left)
{
    wgt_span in = wgt_span_make(b, n);
    wgt_status st = wgt_der_read(&in, e);
    *left = in.len;
    return st;
}

void test_der(void)
{
    static const uint8_t seq[] = { 0x30, 0x06, 0x02, 0x01, 0x05, 0x06, 0x01, 0x2A, 0xFF };
    static const uint8_t oid[] = { 0x2A };
    uint8_t big[300];
    wgt_der_elem e, inner;
    wgt_span in, body;
    size_t left;

    /* A SEQUENCE { INTEGER 5, OID 1.2 } followed by one more byte. */
    WGT_CHECK(read1(seq, sizeof seq, &e, &left) == WGT_OK);
    WGT_CHECK_EQ(e.tag, WGT_DER_SEQUENCE);
    WGT_CHECK_EQ(e.value.len, 6);
    WGT_CHECK(e.value.p == seq + 2);
    WGT_CHECK_EQ(e.whole.len, 8);
    WGT_CHECK_EQ(left, 1);
    body = e.value;
    WGT_CHECK(wgt_der_peek(body, WGT_DER_INTEGER));
    WGT_CHECK(!wgt_der_peek(body, WGT_DER_OID));
    WGT_CHECK(wgt_der_expect(&body, WGT_DER_OID, &inner) == WGT_E_MALFORMED);
    WGT_CHECK_EQ(body.len, 6); /* a failed expect does not consume */
    WGT_CHECK(wgt_der_expect(&body, WGT_DER_INTEGER, &inner) == WGT_OK);
    WGT_CHECK(inner.value.len == 1 && inner.value.p[0] == 5);
    WGT_CHECK(wgt_der_expect(&body, WGT_DER_OID, &inner) == WGT_OK);
    WGT_CHECK(wgt_der_oid_is(&inner, oid, sizeof oid));
    WGT_CHECK(!wgt_der_oid_is(&inner, oid, 0));
    WGT_CHECK_EQ(body.len, 0);
    WGT_CHECK(wgt_der_read(&body, &inner) == WGT_E_TRUNCATED);
    WGT_CHECK(!wgt_der_peek(body, WGT_DER_OID));

    /* Long-form lengths: one and two length octets. */
    memset(big, 0, sizeof big);
    big[0] = 0x04;
    big[1] = 0x81;
    big[2] = 0x80;
    WGT_CHECK(read1(big, 3 + 0x80, &e, &left) == WGT_OK);
    WGT_CHECK_EQ(e.value.len, 0x80);
    WGT_CHECK_EQ(left, 0);
    WGT_CHECK(read1(big, 3 + 0x7F, &e, &left) == WGT_E_TRUNCATED);
    big[1] = 0x82;
    big[2] = 0x01;
    big[3] = 0x10;
    WGT_CHECK(read1(big, 4 + 0x10F, &e, &left) == WGT_E_TRUNCATED); /* one byte short */
    WGT_CHECK(read1(big, sizeof big, &e, &left) == WGT_OK);
    WGT_CHECK_EQ(e.value.len, 0x110);
    WGT_CHECK_EQ(left, sizeof big - 4 - 0x110);

    /* Non-DER encodings are rejected. */
    big[1] = 0x81;
    big[2] = 0x7F; /* long form for a length below 128 */
    WGT_CHECK(read1(big, sizeof big, &e, &left) == WGT_E_MALFORMED);
    big[1] = 0x82;
    big[2] = 0x00; /* leading zero length octet */
    big[3] = 0x90;
    WGT_CHECK(read1(big, sizeof big, &e, &left) == WGT_E_MALFORMED);
    big[1] = 0x80; /* indefinite length */
    WGT_CHECK(read1(big, sizeof big, &e, &left) == WGT_E_MALFORMED);
    big[1] = 0x85; /* five length octets */
    WGT_CHECK(read1(big, sizeof big, &e, &left) == WGT_E_UNSUPPORTED);
    big[0] = 0x1F; /* high tag number form */
    big[1] = 0x00;
    WGT_CHECK(read1(big, sizeof big, &e, &left) == WGT_E_UNSUPPORTED);

    /* Truncation inside the header. */
    WGT_CHECK(read1(seq, 1, &e, &left) == WGT_E_TRUNCATED);
    big[0] = 0x04;
    big[1] = 0x82;
    big[2] = 0x01;
    WGT_CHECK(read1(big, 3, &e, &left) == WGT_E_TRUNCATED);
    in = wgt_span_make(NULL, 0);
    WGT_CHECK(wgt_der_read(&in, &e) == WGT_E_TRUNCATED);
    WGT_CHECK(wgt_der_read(NULL, &e) == WGT_E_INVALID_ARG);
}
