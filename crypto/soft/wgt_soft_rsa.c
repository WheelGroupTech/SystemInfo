/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_rsa.c - portable RSASSA-PKCS1-v1_5 (RFC 8017 8.2.2) and
 * RSASSA-PSS (RFC 8017 8.1.2) verification.
 *
 * The modular exponentiation uses Montgomery multiplication (wgt_soft_bn.h);
 * PSS hashes with wgt_soft_hash_provider.
 */
#include "wgt/wgt_soft_hash.h"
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

/* ---- PSS ---------------------------------------------------------------- */

/* Hashes p1 then p2 then p3 into out (wgt_hash_size(alg) bytes). */
static wgt_status hash_parts(wgt_rsa_scratch *s, wgt_hash_alg alg, const uint8_t *p1, size_t n1,
                             const uint8_t *p2, size_t n2, const uint8_t *p3, size_t n3,
                             uint8_t *out)
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    wgt_status st;

    if (hp->state_size > sizeof s->hash_state)
        return WGT_E_UNSUPPORTED;
    st = hp->init_fn(hp->ctx, s->hash_state, alg);
    if (WGT_FAILED(st))
        return st;
    st = hp->update_fn(hp->ctx, s->hash_state, p1, n1);
    if (WGT_SUCCEEDED(st))
        st = hp->update_fn(hp->ctx, s->hash_state, p2, n2);
    if (WGT_SUCCEEDED(st) && n3 != 0)
        st = hp->update_fn(hp->ctx, s->hash_state, p3, n3);
    if (WGT_FAILED(st)) {
        hp->abort_fn(hp->ctx, s->hash_state);
        return st;
    }
    return hp->final_fn(hp->ctx, s->hash_state, out, WGT_HASH_MAX_SIZE);
}

/*
 * EMSA-PSS-VERIFY (RFC 8017 9.1.2) on em[0..em_len), which holds em_bits
 * bits (the top 8 * em_len - em_bits, fewer than 8, must be zero). The
 * mask is XORed into em.
 */
static wgt_status emsa_pss_check(wgt_rsa_scratch *s, uint8_t *em, size_t em_len,
                                 uint32_t em_bits, const wgt_sig_alg *alg,
                                 const uint8_t *digest, size_t dlen)
{
    static const uint8_t zeros[8] = { 0 };
    uint8_t mask[WGT_HASH_MAX_SIZE], hh[WGT_HASH_MAX_SIZE], ctr[4];
    size_t mlen = wgt_hash_size(alg->mgf_hash), db_len, i, j, ps;
    uint32_t c, spare = (uint32_t)(8u * em_len) - em_bits;
    uint8_t top;
    const uint8_t *h;
    wgt_status st;

    if (mlen == 0 || spare >= 8u || alg->salt_len > em_len ||
        em_len < dlen + alg->salt_len + 2u)
        return WGT_E_BAD_SIGNATURE;
    top = (uint8_t)(0xFF00u >> spare); /* the spare bits of em[0] */
    if (em[em_len - 1] != 0xBC || (em[0] & top) != 0)
        return WGT_E_BAD_SIGNATURE;
    db_len = em_len - dlen - 1u;
    h = em + db_len;

    /* DB = maskedDB XOR MGF1(H, db_len) */
    for (i = 0, c = 0; i < db_len; c++) {
        ctr[0] = (uint8_t)(c >> 24);
        ctr[1] = (uint8_t)(c >> 16);
        ctr[2] = (uint8_t)(c >> 8);
        ctr[3] = (uint8_t)c;
        st = hash_parts(s, alg->mgf_hash, h, dlen, ctr, sizeof ctr, NULL, 0, mask);
        if (WGT_FAILED(st))
            return st;
        for (j = 0; j < mlen && i < db_len; j++, i++)
            em[i] ^= mask[j];
    }
    em[0] &= (uint8_t)~top;

    /* DB = PS (zeros) || 0x01 || salt */
    ps = db_len - alg->salt_len - 1u;
    for (i = 0; i < ps; i++)
        if (em[i] != 0)
            return WGT_E_BAD_SIGNATURE;
    if (em[ps] != 0x01)
        return WGT_E_BAD_SIGNATURE;

    /* H' = Hash(0x00 * 8 || mHash || salt) */
    st = hash_parts(s, alg->hash, zeros, sizeof zeros, digest, dlen, em + ps + 1u,
                    alg->salt_len, hh);
    if (WGT_FAILED(st))
        return st;
    return wgt_memcmp(hh, h, dlen) == 0 ? WGT_OK : WGT_E_BAD_SIGNATURE;
}

/* ---- Verification ------------------------------------------------------- */

wgt_status wgt_soft_rsa_verify(wgt_rsa_scratch *s, const wgt_pubkey *key,
                               const wgt_sig_alg *alg, const uint8_t *digest, size_t dlen,
                               wgt_span sig)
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
    if (alg->scheme == WGT_SIG_RSA_PSS) {
        /* emBits = modBits - 1. When that is a whole number of bytes, the
           first byte of the k-byte output is not part of EM and must be 0. */
        if (((bits - 1u) & 7u) == 0) {
            if (s->em[0] != 0)
                return WGT_E_BAD_SIGNATURE;
            return emsa_pss_check(s, s->em + 1, k - 1u, bits - 1u, alg, digest, dlen);
        }
        return emsa_pss_check(s, s->em, k, bits - 1u, alg, digest, dlen);
    }
    return emsa_pkcs1_is(s->em, k, alg->hash, digest, dlen,
                         alg->scheme == WGT_SIG_RSA_PKCS1_BARE)
               ? WGT_OK
               : WGT_E_BAD_SIGNATURE;
}
