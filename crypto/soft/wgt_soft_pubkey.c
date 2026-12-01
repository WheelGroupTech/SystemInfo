/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_pubkey.c - the portable wgt_pubkey_provider: RSA in
 * wgt_soft_rsa.c, ECDSA in wgt_soft_ecdsa.c.
 */
#include "wgt_soft_pk.h"

static wgt_status soft_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                              const wgt_sig_alg *alg, const uint8_t *digest,
                              size_t digest_len, wgt_span sig)
{
    wgt_soft_scratch *s = (wgt_soft_scratch *)scratch;

    WGT_UNUSED(ctx);
    if (scratch == NULL || key == NULL || alg == NULL || digest == NULL ||
        digest_len != wgt_hash_size(alg->hash) || digest_len == 0)
        return WGT_E_INVALID_ARG;
    if (key->type == WGT_KEY_RSA &&
        (alg->scheme == WGT_SIG_RSA_PKCS1 || alg->scheme == WGT_SIG_RSA_PKCS1_BARE ||
         alg->scheme == WGT_SIG_RSA_PSS))
        return wgt_soft_rsa_verify(&s->rsa, key, alg, digest, digest_len, sig);
    if (key->type == WGT_KEY_EC && alg->scheme == WGT_SIG_ECDSA)
        return wgt_soft_ecdsa_verify(&s->ec, key, digest, digest_len, sig);
    return WGT_E_INVALID_ARG; /* scheme does not fit the key */
}

static const wgt_pubkey_provider g_soft = {
    NULL, sizeof(wgt_soft_scratch), soft_verify,
};

const wgt_pubkey_provider *wgt_soft_pubkey_provider(void)
{
    return &g_soft;
}
