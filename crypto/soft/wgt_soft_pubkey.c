/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_pubkey.c - the portable wgt_pubkey_provider: RSA in
 * wgt_soft_rsa.c, ECDSA in wgt_soft_ecdsa.c.
 */
#include "wgt_soft_pk.h"

static wgt_status soft_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                              wgt_sig_scheme scheme, wgt_hash_alg hash,
                              const uint8_t *digest, size_t digest_len, wgt_span sig)
{
    wgt_soft_scratch *s = (wgt_soft_scratch *)scratch;

    WGT_UNUSED(ctx);
    if (scratch == NULL || key == NULL || digest == NULL ||
        digest_len != wgt_hash_size(hash) || digest_len == 0)
        return WGT_E_INVALID_ARG;
    if (key->type == WGT_KEY_RSA &&
        (scheme == WGT_SIG_RSA_PKCS1 || scheme == WGT_SIG_RSA_PKCS1_BARE))
        return wgt_soft_rsa_verify(&s->rsa, key, hash, digest, digest_len, sig,
                                   scheme == WGT_SIG_RSA_PKCS1_BARE);
    if (key->type == WGT_KEY_EC && scheme == WGT_SIG_ECDSA)
        return wgt_soft_ecdsa_verify(&s->ec, key, digest, digest_len, sig);
    if (key->type == WGT_KEY_RSA && scheme == WGT_SIG_RSA_PSS)
        return WGT_E_UNSUPPORTED;
    return WGT_E_INVALID_ARG; /* scheme does not fit the key */
}

static const wgt_pubkey_provider g_soft = {
    NULL, sizeof(wgt_soft_scratch), soft_verify,
};

const wgt_pubkey_provider *wgt_soft_pubkey_provider(void)
{
    return &g_soft;
}
