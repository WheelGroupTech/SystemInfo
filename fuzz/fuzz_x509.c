/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_x509.c - libFuzzer target for X.509 certificates, SubjectPublicKeyInfo,
 * display names, and RSA and ECDSA verification of self-signatures.
 *
 * The input is a run of DER certificates; each one that parses is checked
 * against its own key, which drives the RSA code with arbitrary moduli,
 * exponents, and signatures, and the ECDSA code with arbitrary points and
 * signatures (the ec.der seed is a valid self-signed P-256 certificate).
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_text.h"
#include "wgt/wgt_x509.h"

static size_t g_live;

static void *fz_alloc(void *ctx, size_t size)
{
    void *p;
    (void)ctx;
    p = malloc(size);
    if (p != NULL)
        g_live++;
    return p;
}

static void fz_free(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    (void)size;
    if (ptr != NULL) {
        g_live--;
        free(ptr);
    }
}

static const wgt_alloc g_heap = { NULL, fz_alloc, fz_free };

static bool inside(wgt_span s, const uint8_t *data, size_t size)
{
    return s.len == 0 || (s.p >= data && s.len <= size && (size_t)(s.p - data) <= size - s.len);
}

/* The display name must be valid UTF-8 within its capacity. */
static void check_name(wgt_span name)
{
    char buf[40];
    size_t len, i = 0, k;
    uint32_t cp;

    if (wgt_x509_display_name(name, buf, sizeof buf, &len) != WGT_OK || len > sizeof buf)
        WGT_FUZZ_TRAP();
    while (i < len) {
        k = wgt_utf8_decode((const uint8_t *)buf + i, len - i, &cp);
        if (k == 0)
            WGT_FUZZ_TRAP();
        i += k;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    wgt_span in = wgt_span_make(data, size);
    wgt_sig_scheme scheme;
    wgt_hash_alg hash;
    wgt_pubkey key;
    wgt_x509 c;
    unsigned count = 0;
    wgt_status st;

    while (count++ < 8 && wgt_x509_parse(&in, &c) == WGT_OK) {
        if (!inside(c.whole, data, size) || !inside(c.tbs, data, size) ||
            !inside(c.issuer, data, size) || !inside(c.subject, data, size) ||
            !inside(c.spki, data, size) || !inside(c.sig, data, size) ||
            !inside(c.ski, data, size) || !inside(c.aki, data, size) ||
            c.version < 1 || c.version > 3)
            WGT_FUZZ_TRAP();
        check_name(c.subject);
        check_name(c.issuer);
        (void)wgt_x509_sig_alg(c.sig_alg, &scheme, &hash);
        if (wgt_pubkey_parse(c.spki, &key) == WGT_OK) {
            if (key.type == WGT_KEY_RSA && (key.n.len == 0 || key.n.p[0] == 0 ||
                                            key.e.len == 0 || key.e.p[0] == 0))
                WGT_FUZZ_TRAP();
            if (key.type == WGT_KEY_EC && key.curve == WGT_CURVE_NONE)
                WGT_FUZZ_TRAP();
        }
        st = wgt_x509_check_issued(&c, &c, wgt_soft_hash_provider(),
                                   wgt_soft_pubkey_provider(), &g_heap);
        (void)st;
        if (g_live != 0)
            WGT_FUZZ_TRAP();
    }
    return 0;
}
