/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_bn.c - multi-precision arithmetic for the portable public-key
 * code. See wgt_soft_bn.h.
 */
#include "wgt_soft_bn.h"

void wgt_bn_load_be(uint32_t *x, size_t limbs, const uint8_t *p, size_t len)
{
    size_t i;

    wgt_memset(x, 0, limbs * sizeof *x);
    for (i = 0; i < len; i++)
        x[i / 4] |= (uint32_t)p[len - 1 - i] << (8u * (unsigned)(i % 4));
}

void wgt_bn_store_be(uint8_t *p, size_t len, const uint32_t *x)
{
    size_t i;

    for (i = 0; i < len; i++)
        p[len - 1 - i] = (uint8_t)(x[i / 4] >> (8u * (unsigned)(i % 4)));
}

int wgt_bn_cmp(const uint32_t *a, const uint32_t *b, size_t limbs)
{
    size_t i = limbs;

    while (i-- != 0) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

bool wgt_bn_is_zero(const uint32_t *a, size_t limbs)
{
    uint32_t acc = 0;
    size_t i;

    for (i = 0; i < limbs; i++)
        acc |= a[i];
    return acc == 0;
}

uint32_t wgt_bn_add(uint32_t *a, const uint32_t *b, size_t limbs)
{
    uint64_t carry = 0;
    size_t i;

    for (i = 0; i < limbs; i++) {
        carry += (uint64_t)a[i] + b[i];
        a[i] = (uint32_t)carry;
        carry >>= 32;
    }
    return (uint32_t)carry;
}

uint32_t wgt_bn_sub(uint32_t *a, const uint32_t *b, size_t limbs)
{
    uint64_t borrow = 0;
    size_t i;

    for (i = 0; i < limbs; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        a[i] = (uint32_t)d;
        borrow = (d >> 32) & 1u;
    }
    return (uint32_t)borrow;
}

/* By Newton iteration: each step doubles the correct low bits. */
uint32_t wgt_bn_mont_n0(uint32_t n0)
{
    uint32_t inv = n0; /* correct to 3 bits */
    unsigned i;

    for (i = 0; i < 4; i++)
        inv *= 2u - n0 * inv;
    return 0u - inv;
}

void wgt_bn_mont_mul(uint32_t *out, const uint32_t *a, const uint32_t *b, const uint32_t *n,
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
    if (t[limbs] != 0 || wgt_bn_cmp(t, n, limbs) >= 0)
        (void)wgt_bn_sub(t, n, limbs);
    wgt_memcpy(out, t, limbs * sizeof *t);
}

/*
 * R^2 = 2^(32 limbs) R. Doubling 2^(bits - 1) up to 2^e R, with e a small
 * divisor of 32 limbs, then squaring in Montgomery form (each square takes
 * 2^a R to 2^(2a) R) is far cheaper than doubling all the way: for a
 * 4096-bit modulus, 64 doublings and 6 products instead of 4097 doublings.
 */
void wgt_bn_mont_rr(uint32_t *x, const uint32_t *n, uint32_t n0, uint32_t bits, size_t limbs,
                    uint32_t *t)
{
    size_t i, k, e = 32u * limbs, steps;
    unsigned squares = 0;
    uint32_t carry, top;

    while ((e & 1u) == 0 && e > 64u) {
        e >>= 1;
        squares++;
    }
    steps = 32u * limbs - (bits - 1u) + e; /* from 2^(bits - 1) to 2^e R */
    wgt_memset(x, 0, limbs * sizeof *x);
    x[(bits - 1u) / 32u] = 1u << ((bits - 1u) % 32u); /* < n, as n is odd and > 1 */
    for (k = 0; k < steps; k++) {
        carry = 0;
        for (i = 0; i < limbs; i++) {
            top = x[i] >> 31;
            x[i] = (x[i] << 1) | carry;
            carry = top;
        }
        if (carry != 0 || wgt_bn_cmp(x, n, limbs) >= 0)
            (void)wgt_bn_sub(x, n, limbs);
    }
    while (squares-- != 0)
        wgt_bn_mont_mul(x, x, x, n, n0, t, limbs);
}
