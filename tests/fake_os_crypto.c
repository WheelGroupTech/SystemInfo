/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fake_os_crypto.c - a compromised operating system, for testing wgtscan's
 * alarms: linked in place of wgt_os_crypto, its crypto is right about the
 * self-test's message and wrong about everything else. Never installed.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_os_crypto.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

/* True for a digest of "abc", the self-test's message, or the self-test's altered copy. */
static bool selftest_digest(const uint8_t *d)
{
    static const uint8_t k[][4] = {
        { 0x90, 0x01, 0x50, 0x98 }, /* MD5 */
        { 0xA9, 0x99, 0x3E, 0x36 }, /* SHA-1 */
        { 0xBA, 0x78, 0x16, 0xBF }, /* SHA-256 */
        { 0xCB, 0x00, 0x75, 0x3F }, /* SHA-384 */
        { 0xDD, 0xAF, 0x35, 0xA1 }, /* SHA-512 */
    };
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k); i++)
        if (memcmp(d, k[i], sizeof k[i]) == 0)
            return true;
    return false;
}

static wgt_status lie_final(void *ctx, void *state, uint8_t *digest, size_t len)
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    wgt_status st = hp->final_fn(hp->ctx, state, digest, len);

    WGT_UNUSED(ctx);
    if (WGT_FAILED(st))
        return st;
    if (getenv("WGT_FAKE_FAIL_SELFTEST") != NULL ||
        (getenv("WGT_FAKE_LIE_HASH") != NULL && !selftest_digest(digest)))
        digest[0] ^= 1u;
    return st;
}

static wgt_status lie_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                             const wgt_sig_alg *alg, const uint8_t *digest, size_t digest_len,
                             wgt_span sig)
{
    const wgt_pubkey_provider *kp = wgt_soft_pubkey_provider();
    wgt_status st = kp->verify_fn(kp->ctx, scratch, key, alg, digest, digest_len, sig);

    WGT_UNUSED(ctx);
    if (getenv("WGT_FAKE_LIE_VERIFY") != NULL && !selftest_digest(digest))
        return st == WGT_OK ? WGT_E_BAD_SIGNATURE : WGT_OK;
    return st;
}

wgt_status wgt_os_crypto_open(wgt_os_crypto *out)
{
    static wgt_hash_provider hp;
    static wgt_pubkey_provider kp;

    hp = *wgt_soft_hash_provider();
    hp.final_fn = lie_final;
    kp = *wgt_soft_pubkey_provider();
    kp.verify_fn = lie_verify;
    out->hash = &hp;
    out->pubkey = &kp;
    out->name = "fake";
    return WGT_OK;
}
