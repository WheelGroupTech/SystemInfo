/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_rsa.c - portable RSASSA-PKCS1-v1_5 verification (RFC 8017 8.2.2).
 *
 * Numbers are little-endian arrays of 32-bit limbs; products use the
 * 64-bit type, so no compiler extension is needed. The modular
 * exponentiation uses Montgomery multiplication (CIOS form).
 */
#include "wgt/wgt_soft_pubkey.h"

#define MAX_LIMBS (WGT_SOFT_RSA_MAX_BITS / 32u)
#define MAX_BYTES (WGT_SOFT_RSA_MAX_BITS / 8u)
#define MIN_BYTES 64u /* 512 bits */

typedef struct rsa_scratch {
    uint32_t n[MAX_LIMBS];
    uint32_t rr[MAX_LIMBS];   /* R^2 mod n, then 1 */
    uint32_t base[MAX_LIMBS]; /* s R mod n */
    uint32_t acc[MAX_LIMBS];
    uint32_t t[MAX_LIMBS + 2];
    uint8_t em[MAX_BYTES];
} rsa_scratch;

/* DigestInfo algorithm OIDs (RFC 8017 9.2 note 1). */
static const struct {
    wgt_hash_alg alg;
    uint8_t len;
    uint8_t oid[9];
} k_hash_oids[] = {
    { WGT_HASH_MD5,    8, { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05 } },
    { WGT_HASH_SHA1,   5, { 0x2B, 0x0E, 0x03, 0x02, 0x1A } },
    { WGT_HASH_SHA256, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 } },
    { WGT_HASH_SHA384, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 } },
    { WGT_HASH_SHA512, 9, { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 } },
};

/* ---- Limb arithmetic ---------------------------------------------------- */

static void load_be(uint32_t *x, size_t limbs, const uint8_t *p, size_t len)
{
    size_t i;

    wgt_memset(x, 0, limbs * sizeof *x);
    for (i = 0; i < len; i++)
        x[i / 4] |= (uint32_t)p[len - 1 - i] << (8u * (unsigned)(i % 4));
}

static void store_be(uint8_t *p, size_t len, const uint32_t *x)
{
    size_t i;

    for (i = 0; i < len; i++)
        p[len - 1 - i] = (uint8_t)(x[i / 4] >> (8u * (unsigned)(i % 4)));
}

static int cmp(const uint32_t *a, const uint32_t *b, size_t limbs)
{
    size_t i = limbs;

    while (i-- != 0) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

/* a -= b; the borrow out is dropped (callers know a >= b modulo 2^(32 limbs)). */
static void sub(uint32_t *a, const uint32_t *b, size_t limbs)
{
    uint64_t borrow = 0;
    size_t i;

    for (i = 0; i < limbs; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        a[i] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
}

/* -n[0]^-1 mod 2^32, for odd n[0], by Newton iteration. */
static uint32_t mont_n0(uint32_t n0)
{
    uint32_t inv = n0; /* correct to 3 bits */
    unsigned i;

    for (i = 0; i < 4; i++)
        inv *= 2u - n0 * inv; /* doubles the correct bits */
    return 0u - inv;
}

/*
 * out = a b R^-1 mod n, with a, b < n and R = 2^(32 limbs). t holds
 * limbs + 2 words; out may be a or b.
 */
static void mont_mul(uint32_t *out, const uint32_t *a, const uint32_t *b, const uint32_t *n,
                     uint32_t n0, uint32_t *t, size_t limbs)
{
    size_t i, j;
    uint64_t c;
    uint32_t m;

    wgt_memset(t, 0, (limbs + 2) * sizeof *t);
    for (i = 0; i < limbs; i++) {
        c = 0;
        for (j = 0; j < limbs; j++) {
            c += (uint64_t)t[j] + (uint64_t)a[j] * b[i];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[limbs];
        t[limbs] = (uint32_t)c;
        t[limbs + 1] = (uint32_t)(c >> 32);

        m = t[0] * n0;
        c = ((uint64_t)t[0] + (uint64_t)m * n[0]) >> 32;
        for (j = 1; j < limbs; j++) {
            c += (uint64_t)t[j] + (uint64_t)m * n[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[limbs];
        t[limbs - 1] = (uint32_t)c;
        t[limbs] = t[limbs + 1] + (uint32_t)(c >> 32);
    }
    /* t < 2n here */
    if (t[limbs] != 0 || cmp(t, n, limbs) >= 0)
        sub(t, n, limbs);
    wgt_memcpy(out, t, limbs * sizeof *t);
}

/* x = R^2 mod n, by doubling 2^(bits - 1) until it reaches 2^(64 limbs). */
static void mont_rr(uint32_t *x, const uint32_t *n, uint32_t bits, size_t limbs)
{
    size_t i, k, steps = 64u * limbs - (bits - 1u);
    uint32_t carry, top;

    wgt_memset(x, 0, limbs * sizeof *x);
    x[(bits - 1u) / 32u] = 1u << ((bits - 1u) % 32u); /* < n, as n is odd and > 1 */
    for (k = 0; k < steps; k++) {
        carry = 0;
        for (i = 0; i < limbs; i++) {
            top = x[i] >> 31;
            x[i] = (x[i] << 1) | carry;
            carry = top;
        }
        if (carry != 0 || cmp(x, n, limbs) >= 0)
            sub(x, n, limbs);
    }
}

/* ---- PKCS#1 v1.5 -------------------------------------------------------- */

/*
 * Compares t[0..len) with DigestInfo { AlgorithmIdentifier { oid, NULL },
 * digest }, or, when with_null is false, with the parameters left out
 * (RFC 8017 9.2 note 1 allows both).
 */
static bool digest_info_is(const uint8_t *t, size_t len, wgt_hash_alg alg,
                           const uint8_t *digest, size_t dlen, bool with_null)
{
    uint8_t want[2 + 2 + 2 + 9 + 2 + 2 + WGT_HASH_MAX_SIZE];
    size_t i, k = 0, alg_len, total;

    for (i = 0; i < WGT_ARRAY_COUNT(k_hash_oids); i++)
        if (k_hash_oids[i].alg == alg)
            break;
    if (i == WGT_ARRAY_COUNT(k_hash_oids))
        return false;
    alg_len = 2u + k_hash_oids[i].len + (with_null ? 2u : 0u); /* AlgorithmIdentifier contents */
    total = 2u + (2u + alg_len) + (2u + dlen);                 /* the whole DigestInfo */
    if (total != len || total > sizeof want)
        return false;

    want[k++] = 0x30;
    want[k++] = (uint8_t)(total - 2u);
    want[k++] = 0x30;
    want[k++] = (uint8_t)alg_len;
    want[k++] = 0x06;
    want[k++] = k_hash_oids[i].len;
    wgt_memcpy(want + k, k_hash_oids[i].oid, k_hash_oids[i].len);
    k += k_hash_oids[i].len;
    if (with_null) {
        want[k++] = 0x05;
        want[k++] = 0x00;
    }
    want[k++] = 0x04;
    want[k++] = (uint8_t)dlen;
    wgt_memcpy(want + k, digest, dlen);
    return wgt_memcmp(t, want, len) == 0;
}

/*
 * EM = 0x00 || 0x01 || PS (0xFF, at least 8) || 0x00 || DigestInfo, or
 * the bare digest in place of the DigestInfo when bare.
 */
static bool emsa_pkcs1_is(const uint8_t *em, size_t k, wgt_hash_alg alg,
                          const uint8_t *digest, size_t dlen, bool bare)
{
    size_t i = 2;

    if (k < 11 || em[0] != 0x00 || em[1] != 0x01)
        return false;
    while (i < k && em[i] == 0xFF)
        i++;
    if (i - 2 < 8 || i == k || em[i] != 0x00)
        return false;
    i++;
    if (bare)
        return k - i == dlen && wgt_memcmp(em + i, digest, dlen) == 0;
    return digest_info_is(em + i, k - i, alg, digest, dlen, true) ||
           digest_info_is(em + i, k - i, alg, digest, dlen, false);
}

static wgt_status rsa_verify(rsa_scratch *s, const wgt_pubkey *key, wgt_hash_alg hash,
                             const uint8_t *digest, size_t dlen, wgt_span sig, bool bare)
{
    size_t k = key->n.len, limbs, i;
    uint64_t e = 0;
    uint32_t n0, bits;
    uint8_t top;
    int bit;

    if (k < MIN_BYTES || k > MAX_BYTES || key->e.len > 8)
        return WGT_E_UNSUPPORTED;
    if (key->n.p[0] == 0 || key->e.len == 0)
        return WGT_E_MALFORMED; /* not in wgt_pubkey_parse form */
    if ((key->n.p[k - 1] & 1u) == 0)
        return WGT_E_MALFORMED; /* an RSA modulus is odd */
    bits = (uint32_t)(k - 1) * 8u;
    for (top = key->n.p[0]; top != 0; top >>= 1)
        bits++;
    for (i = 0; i < key->e.len; i++)
        e = (e << 8) | key->e.p[i];
    if (e < 3 || (e & 1u) == 0)
        return WGT_E_MALFORMED;
    if (sig.len > k || sig.len == 0)
        return WGT_E_BAD_SIGNATURE;

    limbs = (k + 3) / 4;
    load_be(s->n, limbs, key->n.p, k);
    load_be(s->acc, limbs, sig.p, sig.len);
    if (cmp(s->acc, s->n, limbs) >= 0)
        return WGT_E_BAD_SIGNATURE; /* representative out of range */

    n0 = mont_n0(s->n[0]);
    mont_rr(s->rr, s->n, bits, limbs);
    mont_mul(s->base, s->acc, s->rr, s->n, n0, s->t, limbs); /* s R */

    /* Left-to-right square and multiply over the bits of e below the top one. */
    wgt_memcpy(s->acc, s->base, limbs * sizeof(uint32_t));
    bit = 63;
    while (((e >> bit) & 1u) == 0)
        bit--;
    while (--bit >= 0) {
        mont_mul(s->acc, s->acc, s->acc, s->n, n0, s->t, limbs);
        if ((e >> bit) & 1u)
            mont_mul(s->acc, s->acc, s->base, s->n, n0, s->t, limbs);
    }
    wgt_memset(s->rr, 0, limbs * sizeof(uint32_t));
    s->rr[0] = 1;
    mont_mul(s->acc, s->acc, s->rr, s->n, n0, s->t, limbs); /* leave Montgomery form */

    store_be(s->em, k, s->acc);
    return emsa_pkcs1_is(s->em, k, hash, digest, dlen, bare) ? WGT_OK : WGT_E_BAD_SIGNATURE;
}

/* ---- Provider ----------------------------------------------------------- */

static wgt_status soft_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                              wgt_sig_scheme scheme, wgt_hash_alg hash,
                              const uint8_t *digest, size_t digest_len, wgt_span sig)
{
    WGT_UNUSED(ctx);
    if (scratch == NULL || key == NULL || digest == NULL ||
        digest_len != wgt_hash_size(hash) || digest_len == 0)
        return WGT_E_INVALID_ARG;
    if (key->type == WGT_KEY_RSA &&
        (scheme == WGT_SIG_RSA_PKCS1 || scheme == WGT_SIG_RSA_PKCS1_BARE))
        return rsa_verify((rsa_scratch *)scratch, key, hash, digest, digest_len, sig,
                          scheme == WGT_SIG_RSA_PKCS1_BARE);
    if ((key->type == WGT_KEY_RSA && scheme == WGT_SIG_RSA_PSS) ||
        (key->type == WGT_KEY_EC && scheme == WGT_SIG_ECDSA))
        return WGT_E_UNSUPPORTED;
    return WGT_E_INVALID_ARG; /* scheme does not fit the key */
}

static const wgt_pubkey_provider g_soft = {
    NULL, sizeof(rsa_scratch), soft_verify,
};

const wgt_pubkey_provider *wgt_soft_pubkey_provider(void)
{
    return &g_soft;
}
