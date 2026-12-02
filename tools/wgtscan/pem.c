/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * pem.c - reading DER objects from files: PEM blocks, or DER back to back.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "pem.h"

#define MAX_FILE (64u * 1024u * 1024u)

size_t der_seq_len(const uint8_t *p, size_t n)
{
    size_t len = 0, k, i;

    if (n < 2 || p[0] != 0x30)
        return 0;
    if (p[1] < 0x80) {
        len = p[1];
        k = 2;
    } else {
        size_t m = p[1] & 0x7Fu;
        if (m == 0 || m > 4 || n < 2 + m)
            return 0;
        for (i = 0; i < m; i++)
            len = len << 8 | p[2 + i];
        k = 2 + m;
    }
    return len <= n - k ? k + len : 0;
}

static int b64_value(uint8_t c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}

/* Decodes base64 in p[0..n) in place, skipping whitespace; returns the length or 0. */
static size_t b64_decode(uint8_t *p, size_t n)
{
    size_t i, out = 0;
    uint32_t acc = 0;
    int bits = 0;

    for (i = 0; i < n; i++) {
        int v;
        if (p[i] == '=')
            break;
        if (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n')
            continue;
        v = b64_value(p[i]);
        if (v < 0)
            return 0;
        acc = acc << 6 | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            p[out++] = (uint8_t)(acc >> bits);
        }
    }
    return out;
}

static uint8_t *find(uint8_t *p, const uint8_t *end, const char *s)
{
    size_t n = strlen(s);

    for (; (size_t)(end - p) >= n; p++)
        if (memcmp(p, s, n) == 0)
            return p;
    return NULL;
}

static wgt_status pem_each(uint8_t *buf, size_t n, const char *label, der_fn fn, void *ctx,
                           size_t *count)
{
    char begin[64], end_tag[64];
    const uint8_t *end = buf + n;
    uint8_t *b, *e;
    size_t lb, le, len;
    wgt_status st;

    lb = (size_t)snprintf(begin, sizeof begin, "-----BEGIN %s-----", label);
    le = (size_t)snprintf(end_tag, sizeof end_tag, "-----END %s-----", label);
    if (lb >= sizeof begin || le >= sizeof end_tag)
        return WGT_E_INVALID_ARG;
    for (b = find(buf, end, begin); b != NULL; b = find(e, end, begin)) {
        b += lb;
        e = find(b, end, end_tag);
        if (e == NULL)
            return WGT_E_MALFORMED;
        len = b64_decode(b, (size_t)(e - b));
        if (len == 0 || der_seq_len(b, len) != len)
            return WGT_E_MALFORMED;
        st = fn(ctx, b, len);
        if (WGT_FAILED(st))
            return st;
        (*count)++;
        e += le;
    }
    return WGT_OK;
}

wgt_status der_each(uint8_t *buf, size_t n, const char *label, der_fn fn, void *ctx,
                    size_t *count)
{
    wgt_status st = WGT_OK;
    size_t at, len;

    *count = 0;
    if (find(buf, buf + n, "-----BEGIN") != NULL) {
        st = pem_each(buf, n, label, fn, ctx, count);
    } else {
        for (at = 0; at < n && WGT_SUCCEEDED(st); at += len) {
            len = der_seq_len(buf + at, n - at);
            if (len == 0)
                st = WGT_E_MALFORMED;
            else if (WGT_SUCCEEDED(st = fn(ctx, buf + at, len)))
                (*count)++;
        }
    }
    if (WGT_SUCCEEDED(st) && *count == 0)
        st = WGT_E_MALFORMED;
    return st;
}

wgt_status read_small_file(const char *path, uint8_t **buf, size_t *len)
{
    wgt_file *f;
    wgt_status st;

    st = wgt_file_open(path, &f);
    if (WGT_FAILED(st))
        return st;
    if (wgt_file_reader(f)->size > MAX_FILE) {
        wgt_file_close(f);
        return WGT_E_UNSUPPORTED;
    }
    *len = (size_t)wgt_file_reader(f)->size;
    *buf = (uint8_t *)malloc(*len ? *len : 1);
    if (*buf == NULL) {
        wgt_file_close(f);
        return WGT_E_NO_MEMORY;
    }
    st = wgt_reader_read_exact(wgt_file_reader(f), 0, *buf, *len);
    wgt_file_close(f);
    if (WGT_FAILED(st)) {
        free(*buf);
        *buf = NULL;
    }
    return st;
}
