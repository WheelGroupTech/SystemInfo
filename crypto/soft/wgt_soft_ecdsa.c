/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_ecdsa.c - portable ECDSA verification on the NIST prime curves
 * P-256, P-384, and P-521 (FIPS 186-4 6.4, SEC 1 4.1.4).
 *
 * Field and scalar arithmetic is Montgomery multiplication (wgt_soft_bn.h)
 * modulo p and n. Points are in Jacobian coordinates with a = -3, and
 * u1 G + u2 Q is computed with Shamir's trick. Inverses use Fermat's
 * little theorem, as p and n are prime. Only public values are processed,
 * so nothing here is constant-time.
 */
#include "wgt/wgt_der.h"
#include "wgt_soft_bn.h"
#include "wgt_soft_pk.h"

#define L WGT_EC_MAX_LIMBS

/* Domain parameters (FIPS 186-4 D.1.2), big-endian, len bytes each. */
typedef struct ec_curve {
    wgt_curve id;
    uint32_t bits; /* of p and of n */
    size_t len;
    const uint8_t *p, *n, *b, *gx, *gy;
} ec_curve;

static const uint8_t p256_p[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};
static const uint8_t p256_n[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
};
static const uint8_t p256_b[32] = {
    0x5A, 0xC6, 0x35, 0xD8, 0xAA, 0x3A, 0x93, 0xE7, 0xB3, 0xEB, 0xBD, 0x55, 0x76, 0x98, 0x86, 0xBC,
    0x65, 0x1D, 0x06, 0xB0, 0xCC, 0x53, 0xB0, 0xF6, 0x3B, 0xCE, 0x3C, 0x3E, 0x27, 0xD2, 0x60, 0x4B,
};
static const uint8_t p256_gx[32] = {
    0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
    0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
};
static const uint8_t p256_gy[32] = {
    0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
    0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
};

static const uint8_t p384_p[48] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
};
static const uint8_t p384_n[48] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
    0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
};
static const uint8_t p384_b[48] = {
    0xB3, 0x31, 0x2F, 0xA7, 0xE2, 0x3E, 0xE7, 0xE4, 0x98, 0x8E, 0x05, 0x6B, 0xE3, 0xF8, 0x2D, 0x19,
    0x18, 0x1D, 0x9C, 0x6E, 0xFE, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8F, 0x50, 0x13, 0x87, 0x5A,
    0xC6, 0x56, 0x39, 0x8D, 0x8A, 0x2E, 0xD1, 0x9D, 0x2A, 0x85, 0xC8, 0xED, 0xD3, 0xEC, 0x2A, 0xEF,
};
static const uint8_t p384_gx[48] = {
    0xAA, 0x87, 0xCA, 0x22, 0xBE, 0x8B, 0x05, 0x37, 0x8E, 0xB1, 0xC7, 0x1E, 0xF3, 0x20, 0xAD, 0x74,
    0x6E, 0x1D, 0x3B, 0x62, 0x8B, 0xA7, 0x9B, 0x98, 0x59, 0xF7, 0x41, 0xE0, 0x82, 0x54, 0x2A, 0x38,
    0x55, 0x02, 0xF2, 0x5D, 0xBF, 0x55, 0x29, 0x6C, 0x3A, 0x54, 0x5E, 0x38, 0x72, 0x76, 0x0A, 0xB7,
};
static const uint8_t p384_gy[48] = {
    0x36, 0x17, 0xDE, 0x4A, 0x96, 0x26, 0x2C, 0x6F, 0x5D, 0x9E, 0x98, 0xBF, 0x92, 0x92, 0xDC, 0x29,
    0xF8, 0xF4, 0x1D, 0xBD, 0x28, 0x9A, 0x14, 0x7C, 0xE9, 0xDA, 0x31, 0x13, 0xB5, 0xF0, 0xB8, 0xC0,
    0x0A, 0x60, 0xB1, 0xCE, 0x1D, 0x7E, 0x81, 0x9D, 0x7A, 0x43, 0x1D, 0x7C, 0x90, 0xEA, 0x0E, 0x5F,
};

static const uint8_t p521_p[66] = {
    0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF,
};
static const uint8_t p521_n[66] = {
    0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFA, 0x51, 0x86, 0x87, 0x83, 0xBF, 0x2F, 0x96, 0x6B, 0x7F, 0xCC, 0x01, 0x48, 0xF7, 0x09,
    0xA5, 0xD0, 0x3B, 0xB5, 0xC9, 0xB8, 0x89, 0x9C, 0x47, 0xAE, 0xBB, 0x6F, 0xB7, 0x1E, 0x91, 0x38,
    0x64, 0x09,
};
static const uint8_t p521_b[66] = {
    0x00, 0x51, 0x95, 0x3E, 0xB9, 0x61, 0x8E, 0x1C, 0x9A, 0x1F, 0x92, 0x9A, 0x21, 0xA0, 0xB6, 0x85,
    0x40, 0xEE, 0xA2, 0xDA, 0x72, 0x5B, 0x99, 0xB3, 0x15, 0xF3, 0xB8, 0xB4, 0x89, 0x91, 0x8E, 0xF1,
    0x09, 0xE1, 0x56, 0x19, 0x39, 0x51, 0xEC, 0x7E, 0x93, 0x7B, 0x16, 0x52, 0xC0, 0xBD, 0x3B, 0xB1,
    0xBF, 0x07, 0x35, 0x73, 0xDF, 0x88, 0x3D, 0x2C, 0x34, 0xF1, 0xEF, 0x45, 0x1F, 0xD4, 0x6B, 0x50,
    0x3F, 0x00,
};
static const uint8_t p521_gx[66] = {
    0x00, 0xC6, 0x85, 0x8E, 0x06, 0xB7, 0x04, 0x04, 0xE9, 0xCD, 0x9E, 0x3E, 0xCB, 0x66, 0x23, 0x95,
    0xB4, 0x42, 0x9C, 0x64, 0x81, 0x39, 0x05, 0x3F, 0xB5, 0x21, 0xF8, 0x28, 0xAF, 0x60, 0x6B, 0x4D,
    0x3D, 0xBA, 0xA1, 0x4B, 0x5E, 0x77, 0xEF, 0xE7, 0x59, 0x28, 0xFE, 0x1D, 0xC1, 0x27, 0xA2, 0xFF,
    0xA8, 0xDE, 0x33, 0x48, 0xB3, 0xC1, 0x85, 0x6A, 0x42, 0x9B, 0xF9, 0x7E, 0x7E, 0x31, 0xC2, 0xE5,
    0xBD, 0x66,
};
static const uint8_t p521_gy[66] = {
    0x01, 0x18, 0x39, 0x29, 0x6A, 0x78, 0x9A, 0x3B, 0xC0, 0x04, 0x5C, 0x8A, 0x5F, 0xB4, 0x2C, 0x7D,
    0x1B, 0xD9, 0x98, 0xF5, 0x44, 0x49, 0x57, 0x9B, 0x44, 0x68, 0x17, 0xAF, 0xBD, 0x17, 0x27, 0x3E,
    0x66, 0x2C, 0x97, 0xEE, 0x72, 0x99, 0x5E, 0xF4, 0x26, 0x40, 0xC5, 0x50, 0xB9, 0x01, 0x3F, 0xAD,
    0x07, 0x61, 0x35, 0x3C, 0x70, 0x86, 0xA2, 0x72, 0xC2, 0x40, 0x88, 0xBE, 0x94, 0x76, 0x9F, 0xD1,
    0x66, 0x50,
};

static const ec_curve k_curves[] = {
    { WGT_CURVE_P256, 256, 32, p256_p, p256_n, p256_b, p256_gx, p256_gy },
    { WGT_CURVE_P384, 384, 48, p384_p, p384_n, p384_b, p384_gx, p384_gy },
    { WGT_CURVE_P521, 521, 66, p521_p, p521_n, p521_b, p521_gx, p521_gy },
};

/* ---- Modular arithmetic ------------------------------------------------- */

static void mod_init(wgt_ec_scratch *s, wgt_ec_mod *m, const uint8_t *be, size_t len,
                     uint32_t bits)
{
    wgt_bn_load_be(m->m, s->limbs, be, len);
    m->n0 = wgt_bn_mont_n0(m->m[0]);
    wgt_bn_mont_rr(m->rr, m->m, m->n0, bits, s->limbs, s->t);
    wgt_memset(s->t, 0, sizeof s->t);
    s->t[0] = 1;
    wgt_memcpy(s->exp, s->t, sizeof s->exp);
    wgt_bn_mont_mul(m->one, s->exp, m->rr, m->m, m->n0, s->t, s->limbs); /* R mod m */
}

static void mul(wgt_ec_scratch *s, const wgt_ec_mod *m, uint32_t *out, const uint32_t *a,
                const uint32_t *b)
{
    wgt_bn_mont_mul(out, a, b, m->m, m->n0, s->t, s->limbs);
}

/* out = a + b mod m, for a, b < m; any of them may be the same. */
static void add(wgt_ec_scratch *s, const wgt_ec_mod *m, uint32_t *out, const uint32_t *a,
                const uint32_t *b)
{
    wgt_memcpy(s->t, a, s->limbs * sizeof *a);
    if (wgt_bn_add(s->t, b, s->limbs) != 0 || wgt_bn_cmp(s->t, m->m, s->limbs) >= 0)
        (void)wgt_bn_sub(s->t, m->m, s->limbs);
    wgt_memcpy(out, s->t, s->limbs * sizeof *out);
}

/* out = a - b mod m, for a, b < m; any of them may be the same. */
static void sub(wgt_ec_scratch *s, const wgt_ec_mod *m, uint32_t *out, const uint32_t *a,
                const uint32_t *b)
{
    wgt_memcpy(s->t, a, s->limbs * sizeof *a);
    if (wgt_bn_sub(s->t, b, s->limbs) != 0)
        (void)wgt_bn_add(s->t, m->m, s->limbs);
    wgt_memcpy(out, s->t, s->limbs * sizeof *out);
}

/* out = a^(m - 2) = a^-1 mod m, Montgomery form in and out; out is not a. */
static void inverse(wgt_ec_scratch *s, const wgt_ec_mod *m, uint32_t *out, const uint32_t *a)
{
    size_t i;

    wgt_memcpy(s->exp, m->m, sizeof s->exp);
    wgt_memset(s->t, 0, sizeof s->t);
    s->t[0] = 2;
    (void)wgt_bn_sub(s->exp, s->t, s->limbs); /* m > 2 */
    wgt_memcpy(out, m->one, s->limbs * sizeof *out);
    for (i = 32u * s->limbs; i-- != 0;) {
        mul(s, m, out, out, out);
        if ((s->exp[i / 32u] >> (i % 32u)) & 1u)
            mul(s, m, out, out, a);
    }
}

/* ---- Points ------------------------------------------------------------- */

static void point_copy(wgt_ec_scratch *s, wgt_ec_point *out, const wgt_ec_point *a)
{
    size_t n = s->limbs * sizeof(uint32_t);

    if (out == a)
        return;
    wgt_memcpy(out->x, a->x, n);
    wgt_memcpy(out->y, a->y, n);
    wgt_memcpy(out->z, a->z, n);
}

/* out = 2a (dbl-2001-b for a = -3); out may be a. Infinity stays infinity. */
static void point_double(wgt_ec_scratch *s, wgt_ec_point *out, const wgt_ec_point *a)
{
    const wgt_ec_mod *p = &s->p;
    uint32_t(*f)[L] = s->f;

    mul(s, p, f[0], a->z, a->z);   /* delta = z^2 */
    mul(s, p, f[1], a->y, a->y);   /* gamma = y^2 */
    mul(s, p, f[2], a->x, f[1]);   /* beta = x gamma */
    sub(s, p, f[3], a->x, f[0]);
    add(s, p, f[4], a->x, f[0]);
    mul(s, p, f[3], f[3], f[4]);
    add(s, p, f[4], f[3], f[3]);
    add(s, p, f[3], f[4], f[3]);   /* alpha = 3 (x - delta)(x + delta) */
    add(s, p, f[4], a->y, a->z);
    mul(s, p, f[4], f[4], f[4]);
    sub(s, p, f[4], f[4], f[1]);
    sub(s, p, f[4], f[4], f[0]);   /* z3 = (y + z)^2 - gamma - delta */
    mul(s, p, f[5], f[3], f[3]);
    add(s, p, f[2], f[2], f[2]);
    add(s, p, f[2], f[2], f[2]);   /* 4 beta */
    add(s, p, f[6], f[2], f[2]);
    sub(s, p, f[5], f[5], f[6]);   /* x3 = alpha^2 - 8 beta */
    sub(s, p, f[2], f[2], f[5]);
    mul(s, p, f[2], f[3], f[2]);
    mul(s, p, f[1], f[1], f[1]);
    add(s, p, f[1], f[1], f[1]);
    add(s, p, f[1], f[1], f[1]);
    add(s, p, f[1], f[1], f[1]);
    sub(s, p, f[2], f[2], f[1]);   /* y3 = alpha (4 beta - x3) - 8 gamma^2 */
    wgt_memcpy(out->x, f[5], s->limbs * sizeof(uint32_t));
    wgt_memcpy(out->y, f[2], s->limbs * sizeof(uint32_t));
    wgt_memcpy(out->z, f[4], s->limbs * sizeof(uint32_t));
}

/* out = a + b (add-1998-cmo-2), with the special cases; out may be a or b. */
static void point_add(wgt_ec_scratch *s, wgt_ec_point *out, const wgt_ec_point *a,
                      const wgt_ec_point *b)
{
    const wgt_ec_mod *p = &s->p;
    uint32_t(*f)[L] = s->f;

    if (wgt_bn_is_zero(a->z, s->limbs)) {
        point_copy(s, out, b);
        return;
    }
    if (wgt_bn_is_zero(b->z, s->limbs)) {
        point_copy(s, out, a);
        return;
    }
    mul(s, p, f[0], a->z, a->z);   /* z1^2 */
    mul(s, p, f[1], b->z, b->z);   /* z2^2 */
    mul(s, p, f[2], a->x, f[1]);   /* u1 = x1 z2^2 */
    mul(s, p, f[3], b->x, f[0]);   /* u2 = x2 z1^2 */
    mul(s, p, f[4], a->y, b->z);
    mul(s, p, f[4], f[4], f[1]);   /* s1 = y1 z2^3 */
    mul(s, p, f[5], b->y, a->z);
    mul(s, p, f[5], f[5], f[0]);   /* s2 = y2 z1^3 */
    sub(s, p, f[3], f[3], f[2]);   /* h = u2 - u1 */
    sub(s, p, f[5], f[5], f[4]);   /* r = s2 - s1 */
    if (wgt_bn_is_zero(f[3], s->limbs)) {
        if (wgt_bn_is_zero(f[5], s->limbs)) {
            point_double(s, out, a); /* a == b */
        } else {
            wgt_memset(out->z, 0, s->limbs * sizeof(uint32_t)); /* a == -b */
        }
        return;
    }
    mul(s, p, f[0], f[3], f[3]);   /* h^2 */
    mul(s, p, f[1], f[3], f[0]);   /* h^3 */
    mul(s, p, f[2], f[2], f[0]);   /* v = u1 h^2 */
    mul(s, p, f[6], f[5], f[5]);
    sub(s, p, f[6], f[6], f[1]);
    sub(s, p, f[6], f[6], f[2]);
    sub(s, p, f[6], f[6], f[2]);   /* x3 = r^2 - h^3 - 2 v */
    sub(s, p, f[2], f[2], f[6]);
    mul(s, p, f[2], f[5], f[2]);
    mul(s, p, f[4], f[4], f[1]);
    sub(s, p, f[2], f[2], f[4]);   /* y3 = r (v - x3) - s1 h^3 */
    mul(s, p, f[7], a->z, b->z);
    mul(s, p, f[7], f[7], f[3]);   /* z3 = z1 z2 h */
    wgt_memcpy(out->x, f[6], s->limbs * sizeof(uint32_t));
    wgt_memcpy(out->y, f[2], s->limbs * sizeof(uint32_t));
    wgt_memcpy(out->z, f[7], s->limbs * sizeof(uint32_t));
}

/*
 * Loads the affine point (x, y), big-endian len bytes each, into out.
 * False unless both coordinates are below p and the point is on the curve
 * y^2 = x^3 - 3x + b. The curves have cofactor 1, so every point on one
 * is in the group of order n.
 */
static bool point_load(wgt_ec_scratch *s, wgt_ec_point *out, const uint8_t *x, const uint8_t *y,
                       size_t len)
{
    const wgt_ec_mod *p = &s->p;
    uint32_t(*f)[L] = s->f;

    wgt_bn_load_be(f[0], s->limbs, x, len);
    wgt_bn_load_be(f[1], s->limbs, y, len);
    if (wgt_bn_cmp(f[0], p->m, s->limbs) >= 0 || wgt_bn_cmp(f[1], p->m, s->limbs) >= 0)
        return false;
    mul(s, p, out->x, f[0], p->rr);
    mul(s, p, out->y, f[1], p->rr);
    wgt_memcpy(out->z, p->one, s->limbs * sizeof(uint32_t));
    mul(s, p, f[0], out->y, out->y);     /* y^2 */
    mul(s, p, f[1], out->x, out->x);
    mul(s, p, f[1], f[1], out->x);       /* x^3 */
    add(s, p, f[2], out->x, out->x);
    add(s, p, f[2], f[2], out->x);
    sub(s, p, f[1], f[1], f[2]);
    add(s, p, f[1], f[1], s->b);         /* x^3 - 3x + b */
    return wgt_bn_cmp(f[0], f[1], s->limbs) == 0;
}

/* ---- Signatures --------------------------------------------------------- */

/* Reads a non-negative INTEGER no longer than len octets into x, below n and not zero. */
static bool read_scalar(wgt_ec_scratch *s, wgt_span *in, uint32_t *x, size_t len)
{
    wgt_der_elem e;
    wgt_span v;

    if (WGT_FAILED(wgt_der_expect(in, WGT_DER_INTEGER, &e)))
        return false;
    v = e.value;
    if (v.len == 0 || (v.p[0] & 0x80u) != 0)
        return false; /* empty or negative */
    while (v.len != 0 && v.p[0] == 0) {
        v.p++;
        v.len--;
    }
    if (v.len > len)
        return false;
    wgt_bn_load_be(x, s->limbs, v.p, v.len);
    return !wgt_bn_is_zero(x, s->limbs) && wgt_bn_cmp(x, s->n.m, s->limbs) < 0;
}

/* Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } */
static bool read_sig(wgt_ec_scratch *s, wgt_span sig, size_t len)
{
    wgt_der_elem seq;
    wgt_span body;

    if (WGT_FAILED(wgt_der_expect(&sig, WGT_DER_SEQUENCE, &seq)) || sig.len != 0)
        return false;
    body = seq.value;
    return read_scalar(s, &body, s->r, len) && read_scalar(s, &body, s->s, len) && body.len == 0;
}

wgt_status wgt_soft_ecdsa_verify(wgt_ec_scratch *s, const wgt_pubkey *key,
                                 const uint8_t *digest, size_t dlen, wgt_span sig)
{
    const ec_curve *c = NULL;
    const uint8_t *pt;
    size_t i;
    unsigned sel;

    for (i = 0; i < WGT_ARRAY_COUNT(k_curves); i++)
        if (k_curves[i].id == key->curve)
            c = &k_curves[i];
    if (c == NULL)
        return WGT_E_UNSUPPORTED;
    pt = key->point.p;
    if (key->point.len == 0)
        return WGT_E_MALFORMED;
    if (pt[0] == 0x02 || pt[0] == 0x03)
        return WGT_E_UNSUPPORTED; /* compressed */
    if (pt[0] != 0x04 || key->point.len != 1u + 2u * c->len)
        return WGT_E_MALFORMED;

    s->limbs = (c->len + 3u) / 4u;
    mod_init(s, &s->p, c->p, c->len, c->bits);
    mod_init(s, &s->n, c->n, c->len, c->bits);
    wgt_bn_load_be(s->f[0], s->limbs, c->b, c->len);
    mul(s, &s->p, s->b, s->f[0], s->p.rr);
    if (!point_load(s, &s->q, pt + 1, pt + 1 + c->len, c->len))
        return WGT_E_MALFORMED; /* not a point on the curve */
    if (!read_sig(s, sig, c->len))
        return WGT_E_BAD_SIGNATURE;
    if (!point_load(s, &s->g, c->gx, c->gy, c->len))
        return WGT_E_INVALID_ARG; /* cannot happen */

    /*
     * e is the leftmost bits of the digest (SEC 1 4.1.4 step 5). Only
     * P-256 and P-384 can be shorter than a digest, and their sizes are
     * whole octets.
     */
    if (dlen * 8u > c->bits)
        dlen = c->bits / 8u;
    wgt_bn_load_be(s->e, s->limbs, digest, dlen);
    if (wgt_bn_cmp(s->e, s->n.m, s->limbs) >= 0)
        (void)wgt_bn_sub(s->e, s->n.m, s->limbs); /* e < 2^bits < 2n */

    /* w = s^-1; u1 = e w and u2 = r w, multiplied out of Montgomery form. */
    mul(s, &s->n, s->f[0], s->s, s->n.rr);
    inverse(s, &s->n, s->w, s->f[0]);
    mul(s, &s->n, s->u1, s->e, s->w);
    mul(s, &s->n, s->u2, s->r, s->w);

    /* acc = u1 G + u2 Q, one doubling per bit and at most one addition. */
    point_add(s, &s->gq, &s->g, &s->q);
    wgt_memset(&s->acc, 0, sizeof s->acc); /* infinity, with coordinates below p */
    for (i = 32u * s->limbs; i-- != 0;) {
        point_double(s, &s->acc, &s->acc);
        sel = ((s->u1[i / 32u] >> (i % 32u)) & 1u) | (((s->u2[i / 32u] >> (i % 32u)) & 1u) << 1);
        if (sel == 1u)
            point_add(s, &s->acc, &s->acc, &s->g);
        else if (sel == 2u)
            point_add(s, &s->acc, &s->acc, &s->q);
        else if (sel == 3u)
            point_add(s, &s->acc, &s->acc, &s->gq);
    }
    if (wgt_bn_is_zero(s->acc.z, s->limbs))
        return WGT_E_BAD_SIGNATURE;

    /* x = X / Z^2, out of Montgomery form, then reduced mod n (p < 2n). */
    inverse(s, &s->p, s->f[7], s->acc.z);
    mul(s, &s->p, s->f[7], s->f[7], s->f[7]);
    mul(s, &s->p, s->f[7], s->f[7], s->acc.x);
    wgt_memset(s->exp, 0, sizeof s->exp);
    s->exp[0] = 1;
    mul(s, &s->p, s->f[7], s->f[7], s->exp);
    if (wgt_bn_cmp(s->f[7], s->n.m, s->limbs) >= 0)
        (void)wgt_bn_sub(s->f[7], s->n.m, s->limbs);
    return wgt_bn_cmp(s->f[7], s->r, s->limbs) == 0 ? WGT_OK : WGT_E_BAD_SIGNATURE;
}
