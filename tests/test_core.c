/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Tests for the span, checked-arithmetic, reader, and text modules. */
#include "wgt_test.h"

#include "wgt/wgt_checked.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_text.h"

void test_span(void)
{
    static const uint8_t b[] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    wgt_span s = wgt_span_make(b, sizeof b), sub;
    uint16_t v16;
    uint32_t v32;
    uint64_t v64;
    uint8_t v8;

    WGT_CHECK(wgt_rd_le16(s, 0, &v16) && v16 == 0x0201);
    WGT_CHECK(wgt_rd_be16(s, 0, &v16) && v16 == 0x0102);
    WGT_CHECK(wgt_rd_le32(s, 4, &v32) && v32 == 0x08070605u);
    WGT_CHECK(wgt_rd_be32(s, 4, &v32) && v32 == 0x05060708u);
    WGT_CHECK(wgt_rd_le64(s, 0, &v64) && v64 == 0x0807060504030201ull);
    WGT_CHECK(wgt_rd_be64(s, 0, &v64) && v64 == 0x0102030405060708ull);
    WGT_CHECK(wgt_rd_u32e(s, 0, WGT_ENDIAN_BIG, &v32) && v32 == 0x01020304u);
    WGT_CHECK(!wgt_rd_u32e(s, 0, WGT_ENDIAN_NONE, &v32));

    /* Reads that touch the last byte succeed; one byte further fails. */
    WGT_CHECK(wgt_rd_u8(s, 7, &v8) && v8 == 0x08);
    WGT_CHECK(!wgt_rd_u8(s, 8, &v8));
    WGT_CHECK(wgt_rd_le32(s, 4, &v32));
    WGT_CHECK(!wgt_rd_le32(s, 5, &v32));
    WGT_CHECK(!wgt_rd_le64(s, 1, &v64));

    /* Offsets near SIZE_MAX must not wrap around. */
    WGT_CHECK(!wgt_rd_le32(s, WGT_SIZE_MAX, &v32));
    WGT_CHECK(!wgt_rd_le32(s, WGT_SIZE_MAX - 2, &v32));
    WGT_CHECK(!wgt_span_sub(s, 2, WGT_SIZE_MAX, &sub));
    WGT_CHECK(wgt_span_sub(s, 2, 4, &sub) && sub.len == 4 && sub.p[0] == 0x03);

    s = wgt_span_make(NULL, 100);
    WGT_CHECK(s.len == 0);
}

void test_checked(void)
{
    size_t z;
    uint64_t u;

    WGT_CHECK(wgt_add_size(1, 2, &z) && z == 3);
    WGT_CHECK(!wgt_add_size(WGT_SIZE_MAX, 1, &z));
    WGT_CHECK(wgt_mul_size(0, WGT_SIZE_MAX, &z) && z == 0);
    WGT_CHECK(!wgt_mul_size(WGT_SIZE_MAX / 2 + 1, 2, &z));
    WGT_CHECK(!wgt_add_u64(WGT_U64_MAX, 1, &u));
    WGT_CHECK(!wgt_mul_u64(1ull << 32, 1ull << 32, &u));
    WGT_CHECK(wgt_range_ok(0, 10, 10));
    WGT_CHECK(wgt_range_ok(10, 0, 10));
    WGT_CHECK(!wgt_range_ok(11, 0, 10));
    WGT_CHECK(!wgt_range_ok(5, 6, 10));
    WGT_CHECK(!wgt_range_ok(1, WGT_U64_MAX, 10));
}

/* A reader that returns at most one byte per call, to exercise retries. */
static wgt_status one_byte_read_at(void *ctx, uint64_t off, void *buf, size_t len,
                                  size_t *got)
{
    const wgt_span *s = (const wgt_span *)ctx;
    *got = 0;
    if (off >= s->len || len == 0)
        return WGT_OK;
    *(uint8_t *)buf = s->p[(size_t)off];
    *got = 1;
    return WGT_OK;
}

void test_reader(void)
{
    static const uint8_t b[] = { 'a', 'b', 'c', 'd', 'e' };
    uint8_t out[8];
    size_t got;
    wgt_mem_reader m;
    wgt_span s = wgt_span_make(b, sizeof b);
    wgt_reader slow;

    wgt_mem_reader_init(&m, s);
    WGT_CHECK_EQ(m.reader.size, 5);
    WGT_CHECK(wgt_reader_read(&m.reader, 1, out, 3, &got) == WGT_OK && got == 3 && out[0] == 'b');
    WGT_CHECK(wgt_reader_read(&m.reader, 3, out, 8, &got) == WGT_OK && got == 2);
    WGT_CHECK(wgt_reader_read(&m.reader, 5, out, 8, &got) == WGT_OK && got == 0);
    WGT_CHECK(wgt_reader_read(&m.reader, WGT_U64_MAX, out, 8, &got) == WGT_OK && got == 0);
    WGT_CHECK(wgt_reader_read_exact(&m.reader, 0, out, 5) == WGT_OK);
    WGT_CHECK(wgt_reader_read_exact(&m.reader, 1, out, 5) == WGT_E_TRUNCATED);

    slow.ctx = &s;
    slow.size = sizeof b;
    slow.read_at = one_byte_read_at;
    WGT_CHECK(wgt_reader_read(&slow, 0, out, 8, &got) == WGT_OK && got == 5 && out[4] == 'e');
}

void test_text(void)
{
    /* "aé😀" followed by an unpaired high surrogate, as NTFS permits. */
    static const uint16_t w[] = { 'a', 0x00E9, 0xD83D, 0xDE00, 0xD800 };
    static const char expect[] = "a\xC3\xA9\xF0\x9F\x98\x80\xED\xA0\x80";
    char u8[32];
    uint16_t back[8];
    size_t n;
    uint32_t cp;

    WGT_CHECK(wgt_wtf8_from_utf16(w, 5, NULL, 0, &n) == WGT_OK && n == sizeof expect - 1);
    WGT_CHECK(wgt_wtf8_from_utf16(w, 5, u8, sizeof u8, &n) == WGT_OK);
    WGT_CHECK(n == sizeof expect - 1 && wgt_memcmp(u8, expect, n) == 0);
    WGT_CHECK(wgt_wtf8_from_utf16(w, 5, u8, 4, &n) == WGT_E_BUFFER_TOO_SMALL);

    WGT_CHECK(wgt_utf16_from_wtf8(expect, sizeof expect - 1, back, 8, &n) == WGT_OK);
    WGT_CHECK(n == 5 && wgt_memcmp(back, w, sizeof w) == 0);
    WGT_CHECK(wgt_utf16_from_wtf8("\xC0\x80", 2, back, 8, &n) == WGT_E_MALFORMED);
    WGT_CHECK(wgt_utf16_from_wtf8("\xE2\x82", 2, back, 8, &n) == WGT_E_MALFORMED);

    WGT_CHECK(wgt_utf8_decode((const uint8_t *)"\xF0\x9F\x98\x80", 4, &cp) == 4 && cp == 0x1F600u);
    WGT_CHECK(wgt_utf8_decode((const uint8_t *)"\xED\xA0\x80", 3, &cp) == 0); /* surrogate */
    WGT_CHECK(wgt_utf8_decode((const uint8_t *)"\xE0\x80\x80", 3, &cp) == 0); /* overlong */
    WGT_CHECK(wgt_utf8_decode((const uint8_t *)"\xF4\x90\x80\x80", 4, &cp) == 0); /* > U+10FFFF */
    WGT_CHECK(wgt_utf8_decode((const uint8_t *)"\x80", 1, &cp) == 0);
}
