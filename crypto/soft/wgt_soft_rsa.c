/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_rsa.c - portable RSASSA-PKCS1-v1_5 verification (RFC 8017 8.2.2).
 *
 * The modular exponentiation uses Montgomery multiplication (wgt_soft_bn.h).
 */
#include "wgt_soft_bn.h"
#include "wgt_soft_pk.h"

#define MAX_BYTES WGT_RSA_MAX_BYTES
#define MIN_BYTES 64u /* 512 bits */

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

wgt_status wgt_soft_rsa_verify(wgt_rsa_scratch *s, const wgt_pubkey *key, wgt_hash_alg hash,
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
    wgt_bn_load_be(s->n, limbs, key->n.p, k);
    wgt_bn_load_be(s->acc, limbs, sig.p, sig.len);
    if (wgt_bn_cmp(s->acc, s->n, limbs) >= 0)
        return WGT_E_BAD_SIGNATURE; /* representative out of range */

    n0 = wgt_bn_mont_n0(s->n[0]);
    wgt_bn_mont_rr(s->rr, s->n, n0, bits, limbs, s->t);
    wgt_bn_mont_mul(s->base, s->acc, s->rr, s->n, n0, s->t, limbs); /* s R */

    /* Left-to-right square and multiply over the bits of e below the top one. */
    wgt_memcpy(s->acc, s->base, limbs * sizeof(uint32_t));
    bit = 63;
    while (((e >> bit) & 1u) == 0)
        bit--;
    while (--bit >= 0) {
        wgt_bn_mont_mul(s->acc, s->acc, s->acc, s->n, n0, s->t, limbs);
        if ((e >> bit) & 1u)
            wgt_bn_mont_mul(s->acc, s->acc, s->base, s->n, n0, s->t, limbs);
    }
    wgt_memset(s->rr, 0, limbs * sizeof(uint32_t));
    s->rr[0] = 1;
    wgt_bn_mont_mul(s->acc, s->acc, s->rr, s->n, n0, s->t, limbs); /* leave Montgomery form */

    wgt_bn_store_be(s->em, k, s->acc);
    return emsa_pkcs1_is(s->em, k, hash, digest, dlen, bare) ? WGT_OK : WGT_E_BAD_SIGNATURE;
}
