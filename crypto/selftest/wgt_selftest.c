/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* wgt_selftest.c - known-answer tests for any hash and signature provider. */
#include "wgt/wgt_selftest.h"
#include "wgt_selftest_vectors.h"

/* The message every vector is about, and its digests (RFC 1321, FIPS 180). */
static const uint8_t k_msg[3] = { 'a', 'b', 'c' };

static const uint8_t k_md5[16] = {
    0x90, 0x01, 0x50, 0x98, 0x3C, 0xD2, 0x4F, 0xB0, 0xD6, 0x96, 0x3F, 0x7D, 0x28, 0xE1, 0x7F, 0x72,
};
static const uint8_t k_sha1[20] = {
    0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A, 0xBA, 0x3E,
    0x25, 0x71, 0x78, 0x50, 0xC2, 0x6C, 0x9C, 0xD0, 0xD8, 0x9D,
};
static const uint8_t k_sha256[32] = {
    0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
    0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
};
static const uint8_t k_sha384[48] = {
    0xCB, 0x00, 0x75, 0x3F, 0x45, 0xA3, 0x5E, 0x8B, 0xB5, 0xA0, 0x3D, 0x69, 0x9A, 0xC6, 0x50, 0x07,
    0x27, 0x2C, 0x32, 0xAB, 0x0E, 0xDE, 0xD1, 0x63, 0x1A, 0x8B, 0x60, 0x5A, 0x43, 0xFF, 0x5B, 0xED,
    0x80, 0x86, 0x07, 0x2B, 0xA1, 0xE7, 0xCC, 0x23, 0x58, 0xBA, 0xEC, 0xA1, 0x34, 0xC8, 0x25, 0xA7,
};
static const uint8_t k_sha512[64] = {
    0xDD, 0xAF, 0x35, 0xA1, 0x93, 0x61, 0x7A, 0xBA, 0xCC, 0x41, 0x73, 0x49, 0xAE, 0x20, 0x41, 0x31,
    0x12, 0xE6, 0xFA, 0x4E, 0x89, 0xA9, 0x7E, 0xA2, 0x0A, 0x9E, 0xEE, 0xE6, 0x4B, 0x55, 0xD3, 0x9A,
    0x21, 0x92, 0x99, 0x2A, 0x27, 0x4F, 0xC1, 0xA8, 0x36, 0xBA, 0x3C, 0x23, 0xA3, 0xFE, 0xEB, 0xBD,
    0x45, 0x4D, 0x44, 0x23, 0x64, 0x3C, 0xE8, 0x0E, 0x2A, 0x9A, 0xC9, 0x4F, 0xA5, 0x4C, 0xA4, 0x9F,
};

static const uint8_t *known_digest(wgt_hash_alg alg)
{
    switch (alg) {
    case WGT_HASH_MD5:    return k_md5;
    case WGT_HASH_SHA1:   return k_sha1;
    case WGT_HASH_SHA256: return k_sha256;
    case WGT_HASH_SHA384: return k_sha384;
    case WGT_HASH_SHA512: return k_sha512;
    case WGT_HASH_NONE:   break;
    }
    return NULL;
}

static void count(wgt_selftest_result *r, const char *name, wgt_status got, bool ok)
{
    if (got == WGT_E_UNSUPPORTED) {
        r->unsupported++;
    } else if (ok) {
        r->passed++;
    } else {
        r->failed++;
        if (r->first_failed == NULL) {
            r->first_failed = name;
            r->first_status = got;
        }
    }
}

wgt_status wgt_selftest(const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                        const wgt_alloc *a, wgt_selftest_result *out)
{
    static const wgt_hash_alg k_algs[] = {
        WGT_HASH_MD5, WGT_HASH_SHA1, WGT_HASH_SHA256, WGT_HASH_SHA384, WGT_HASH_SHA512,
    };
    uint8_t d[WGT_HASH_MAX_SIZE];
    size_t i, n;
    wgt_status st;

    if (hp == NULL || kp == NULL || a == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    for (i = 0; i < WGT_ARRAY_COUNT(k_algs); i++) {
        wgt_memset(d, 0, sizeof d);
        st = wgt_hash_span(hp, a, k_algs[i], wgt_span_make(k_msg, sizeof k_msg), d, sizeof d);
        count(out, wgt_hash_name(k_algs[i]), st,
              WGT_SUCCEEDED(st) &&
                  wgt_memcmp(d, known_digest(k_algs[i]), wgt_hash_size(k_algs[i])) == 0);
    }
    for (i = 0; i < WGT_ARRAY_COUNT(k_selftest_sigs); i++) {
        const selftest_sig *v = &k_selftest_sigs[i];
        wgt_pubkey key;
        wgt_sig_alg alg;

        n = wgt_hash_size(v->hash);
        alg.scheme = v->scheme;
        alg.hash = alg.mgf_hash = v->hash;
        alg.salt_len = (uint32_t)n;
        st = wgt_pubkey_parse(wgt_span_make(v->spki, v->spki_len), &key);
        if (WGT_FAILED(st)) {
            count(out, v->name, WGT_E_MALFORMED, false); /* our own data: never expected */
            continue;
        }
        wgt_memcpy(d, known_digest(v->hash), n);
        st = wgt_pubkey_verify(kp, a, &key, &alg, d, n, wgt_span_make(v->sig, v->sig_len));
        count(out, v->name, st, st == WGT_OK);
        /* The same signature over another digest. */
        d[n - 1] ^= 1u;
        st = wgt_pubkey_verify(kp, a, &key, &alg, d, n, wgt_span_make(v->sig, v->sig_len));
        count(out, v->name, st, st == WGT_E_BAD_SIGNATURE);
    }
    return out->failed == 0 ? WGT_OK : WGT_E_BAD_SIGNATURE;
}
