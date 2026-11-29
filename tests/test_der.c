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

/* wgt_der_time on a string with the given tag; fails the test if t mismatches. */
static wgt_status time1(uint8_t tag, const char *s, int64_t *t)
{
    wgt_der_elem e;

    memset(&e, 0, sizeof e);
    e.tag = tag;
    e.value = wgt_span_make(s, strlen(s));
    return wgt_der_time(&e, t);
}

static void test_time(void)
{
    static const struct {
        uint8_t tag;
        const char *s;
        int64_t t;
    } good[] = {
        { WGT_DER_UTC_TIME, "700101000000Z", 0 },
        { WGT_DER_UTC_TIME, "491231235959Z", 2524607999LL },   /* the last UTCTime year */
        { WGT_DER_UTC_TIME, "500101000000Z", -631152000LL },   /* YY 50 is 1950 */
        { WGT_DER_GENERALIZED_TIME, "20000229120000Z", 951825600LL }, /* leap by 400 */
        { WGT_DER_GENERALIZED_TIME, "20240101000000.5Z", 1704067200LL },
        { WGT_DER_GENERALIZED_TIME, "20240101000059.123Z", 1704067259LL },
        { WGT_DER_GENERALIZED_TIME, "21000101000000Z", 4102444800LL },
        { WGT_DER_GENERALIZED_TIME, "19691231235959Z", -1 },
        { WGT_DER_GENERALIZED_TIME, "99991231235959Z", 253402300799LL },
    };
    static const struct {
        uint8_t tag;
        const char *s;
    } bad[] = {
        { WGT_DER_UTC_TIME, "7001010000Z" },          /* no seconds */
        { WGT_DER_UTC_TIME, "700101000000" },         /* local time */
        { WGT_DER_UTC_TIME, "700101000000+0000" },
        { WGT_DER_UTC_TIME, "701301000000Z" },        /* month 13 */
        { WGT_DER_UTC_TIME, "700132000000Z" },
        { WGT_DER_UTC_TIME, "700431000000Z" },
        { WGT_DER_UTC_TIME, "700101240000Z" },
        { WGT_DER_UTC_TIME, "700101006000Z" },
        { WGT_DER_UTC_TIME, "700101000060Z" },
        { WGT_DER_UTC_TIME, "7a0101000000Z" },
        { WGT_DER_GENERALIZED_TIME, "21000229000000Z" }, /* 2100 is not a leap year */
        { WGT_DER_GENERALIZED_TIME, "20230229000000Z" },
        { WGT_DER_GENERALIZED_TIME, "20240101000000.Z" },
        { WGT_DER_GENERALIZED_TIME, "20240101000000,5Z" },
        { WGT_DER_GENERALIZED_TIME, "20240101000000.5" },
        { WGT_DER_GENERALIZED_TIME, "20240101000000.x5Z" },
        { WGT_DER_GENERALIZED_TIME, "202401010000Z" },
        { WGT_DER_OCTET_STRING, "20240101000000Z" },
    };
    wgt_der_elem e;
    int64_t t;
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(good); i++) {
        t = 12345;
        WGT_CHECK(time1(good[i].tag, good[i].s, &t) == WGT_OK);
        WGT_CHECK(t == good[i].t);
    }
    for (i = 0; i < WGT_ARRAY_COUNT(bad); i++)
        WGT_CHECK(time1(bad[i].tag, bad[i].s, &t) == WGT_E_MALFORMED);
    memset(&e, 0, sizeof e);
    WGT_CHECK(wgt_der_time(NULL, &t) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_der_time(&e, NULL) == WGT_E_INVALID_ARG);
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
    test_time();
}
