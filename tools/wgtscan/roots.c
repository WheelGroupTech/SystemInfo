/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots.c - trusted certificates from PEM and DER files.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_reader.h"
#include "roots.h"

#define MAX_FILE (16u * 1024u * 1024u)

wgt_status roots_add(roots *r, const uint8_t *der, size_t len)
{
    uint8_t *copy;

    if (len == 0)
        return WGT_E_MALFORMED;
    if (r->count == r->cap) {
        size_t cap = r->cap ? r->cap * 2 : 64;
        wgt_span *c = (wgt_span *)realloc(r->certs, cap * sizeof *c);
        if (c == NULL)
            return WGT_E_NO_MEMORY;
        r->certs = c;
        r->cap = cap;
    }
    copy = (uint8_t *)malloc(len);
    if (copy == NULL)
        return WGT_E_NO_MEMORY;
    memcpy(copy, der, len);
    r->certs[r->count++] = wgt_span_make(copy, len);
    return WGT_OK;
}

/* Length of the DER element at p, or 0 when it does not fit in n. */
static size_t der_len(const uint8_t *p, size_t n)
{
    size_t len = 0, k, i;

    if (n < 2 || p[0] != 0x30)
        return 0;
    if (p[1] < 0x80)
        len = p[1], k = 2;
    else {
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

static const uint8_t *find(const uint8_t *p, const uint8_t *end, const char *s)
{
    size_t n = strlen(s);

    for (; (size_t)(end - p) >= n; p++)
        if (memcmp(p, s, n) == 0)
            return p;
    return NULL;
}

static wgt_status add_pem(roots *r, uint8_t *buf, size_t n, size_t *added)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static const char end_tag[] = "-----END CERTIFICATE-----";
    const uint8_t *end = buf + n, *b, *e;
    wgt_status st;

    for (b = find(buf, end, begin); b != NULL; b = find(e, end, begin)) {
        size_t len;
        b += sizeof begin - 1;
        e = find(b, end, end_tag);
        if (e == NULL)
            return WGT_E_MALFORMED;
        len = b64_decode((uint8_t *)b, (size_t)(e - b));
        if (len == 0 || der_len(b, len) != len)
            return WGT_E_MALFORMED;
        st = roots_add(r, b, len);
        if (WGT_FAILED(st))
            return st;
        (*added)++;
        e += sizeof end_tag - 1;
    }
    return WGT_OK;
}

wgt_status roots_load_file(roots *r, const char *path, size_t *added)
{
    wgt_file *f;
    uint8_t *buf;
    size_t n, at, len;
    wgt_status st;

    *added = 0;
    st = wgt_file_open(path, &f);
    if (WGT_FAILED(st))
        return st;
    if (wgt_file_reader(f)->size > MAX_FILE) {
        wgt_file_close(f);
        return WGT_E_UNSUPPORTED;
    }
    n = (size_t)wgt_file_reader(f)->size;
    buf = (uint8_t *)malloc(n ? n : 1);
    if (buf == NULL) {
        wgt_file_close(f);
        return WGT_E_NO_MEMORY;
    }
    st = wgt_reader_read_exact(wgt_file_reader(f), 0, buf, n);
    wgt_file_close(f);
    if (WGT_SUCCEEDED(st)) {
        if (find(buf, buf + n, "-----BEGIN") != NULL) {
            st = add_pem(r, buf, n, added);
        } else {
            for (at = 0; at < n && WGT_SUCCEEDED(st); at += len) {
                len = der_len(buf + at, n - at);
                if (len == 0)
                    st = WGT_E_MALFORMED;
                else if (WGT_SUCCEEDED(st = roots_add(r, buf + at, len)))
                    (*added)++;
            }
        }
    }
    free(buf);
    if (WGT_SUCCEEDED(st) && *added == 0)
        st = WGT_E_MALFORMED;
    return st;
}

const wgt_trust_store *roots_store(roots *r)
{
    if (r->count == 0)
        return NULL;
    free(r->subjects);
    r->subjects = (wgt_span *)calloc(r->count, sizeof *r->subjects);
    if (r->subjects == NULL)
        return NULL;
    wgt_trust_list_init(&r->list, r->certs, r->subjects, r->count, &r->bad);
    return &r->list.store;
}

void roots_free(roots *r)
{
    size_t i;

    for (i = 0; i < r->count; i++)
        free((void *)r->certs[i].p);
    free(r->certs);
    free(r->subjects);
    memset(r, 0, sizeof *r);
}
