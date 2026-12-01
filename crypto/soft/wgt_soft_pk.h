/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_pk.h - the portable signature verifiers behind
 * wgt_soft_pubkey_provider (internal to crypto/soft).
 */
#ifndef WGT_SOFT_PK_H
#define WGT_SOFT_PK_H

#include "wgt/wgt_soft_pubkey.h"

#define WGT_RSA_MAX_LIMBS (WGT_SOFT_RSA_MAX_BITS / 32u)
#define WGT_RSA_MAX_BYTES (WGT_SOFT_RSA_MAX_BITS / 8u)
#define WGT_EC_MAX_LIMBS 17u /* P-521 */

typedef struct wgt_rsa_scratch {
    uint32_t n[WGT_RSA_MAX_LIMBS];
    uint32_t rr[WGT_RSA_MAX_LIMBS];   /* R^2 mod n, then 1 */
    uint32_t base[WGT_RSA_MAX_LIMBS]; /* s R mod n */
    uint32_t acc[WGT_RSA_MAX_LIMBS];
    uint32_t t[WGT_RSA_MAX_LIMBS + 2];
    uint8_t em[WGT_RSA_MAX_BYTES];
    uint64_t hash_state[48];          /* RSA-PSS: one wgt_soft_hash_provider state */
} wgt_rsa_scratch;

/* A modulus with its Montgomery constants. */
typedef struct wgt_ec_mod {
    uint32_t m[WGT_EC_MAX_LIMBS];
    uint32_t rr[WGT_EC_MAX_LIMBS]; /* R^2 mod m */
    uint32_t one[WGT_EC_MAX_LIMBS]; /* R mod m: 1 in Montgomery form */
    uint32_t n0;
} wgt_ec_mod;

/* Jacobian coordinates (x/z^2, y/z^3) in Montgomery form; z = 0 is infinity. */
typedef struct wgt_ec_point {
    uint32_t x[WGT_EC_MAX_LIMBS];
    uint32_t y[WGT_EC_MAX_LIMBS];
    uint32_t z[WGT_EC_MAX_LIMBS];
} wgt_ec_point;

typedef struct wgt_ec_scratch {
    wgt_ec_mod p, n;             /* the field prime and the group order */
    size_t limbs;
    uint32_t b[WGT_EC_MAX_LIMBS]; /* the curve's b, Montgomery form */
    wgt_ec_point g, q, gq, acc;  /* G, the key, G + Q, the sum */
    uint32_t f[8][WGT_EC_MAX_LIMBS];
    uint32_t r[WGT_EC_MAX_LIMBS], s[WGT_EC_MAX_LIMBS], e[WGT_EC_MAX_LIMBS];
    uint32_t w[WGT_EC_MAX_LIMBS], u1[WGT_EC_MAX_LIMBS], u2[WGT_EC_MAX_LIMBS];
    uint32_t exp[WGT_EC_MAX_LIMBS];
    uint32_t t[WGT_EC_MAX_LIMBS + 2];
} wgt_ec_scratch;

typedef union wgt_soft_scratch {
    wgt_rsa_scratch rsa;
    wgt_ec_scratch ec;
} wgt_soft_scratch;

wgt_status wgt_soft_rsa_verify(wgt_rsa_scratch *s, const wgt_pubkey *key,
                               const wgt_sig_alg *alg, const uint8_t *digest, size_t dlen,
                               wgt_span sig);
wgt_status wgt_soft_ecdsa_verify(wgt_ec_scratch *s, const wgt_pubkey *key,
                                 const uint8_t *digest, size_t dlen, wgt_span sig);

#endif /* WGT_SOFT_PK_H */
