/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_bn.h - multi-precision arithmetic shared by the portable
 * public-key code (internal to crypto/soft).
 *
 * Numbers are little-endian arrays of 32-bit limbs; products use the
 * 64-bit type, so no compiler extension is needed. Modular products use
 * Montgomery multiplication (CIOS form). Only public values are processed,
 * so nothing here is constant-time.
 */
#ifndef WGT_SOFT_BN_H
#define WGT_SOFT_BN_H

#include "wgt/wgt_platform.h"

/* x = the big-endian p[0..len), with len <= 4 limbs. */
void wgt_bn_load_be(uint32_t *x, size_t limbs, const uint8_t *p, size_t len);
/* p[0..len) = the low len bytes of x, big-endian. */
void wgt_bn_store_be(uint8_t *p, size_t len, const uint32_t *x);
int wgt_bn_cmp(const uint32_t *a, const uint32_t *b, size_t limbs);
bool wgt_bn_is_zero(const uint32_t *a, size_t limbs);
/* a += b, returning the carry out. */
uint32_t wgt_bn_add(uint32_t *a, const uint32_t *b, size_t limbs);
/* a -= b, returning the borrow out. */
uint32_t wgt_bn_sub(uint32_t *a, const uint32_t *b, size_t limbs);

/* -n0^-1 mod 2^32, for odd n0. */
uint32_t wgt_bn_mont_n0(uint32_t n0);
/*
 * out = a b R^-1 mod n, with a, b < n, n odd, and R = 2^(32 limbs). t
 * holds limbs + 2 words; out may be a or b.
 */
void wgt_bn_mont_mul(uint32_t *out, const uint32_t *a, const uint32_t *b, const uint32_t *n,
                     uint32_t n0, uint32_t *t, size_t limbs);
/*
 * x = R^2 mod n, for odd n > 1 of exactly bits bits, with n0 from
 * wgt_bn_mont_n0. t holds limbs + 2 words.
 */
void wgt_bn_mont_rr(uint32_t *x, const uint32_t *n, uint32_t n0, uint32_t bits, size_t limbs,
                    uint32_t *t);

#endif /* WGT_SOFT_BN_H */
