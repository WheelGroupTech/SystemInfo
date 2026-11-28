/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* wgt_hash.c - algorithm properties and helpers over a wgt_hash_provider. */
#include "wgt/wgt_hash.h"

size_t wgt_hash_size(wgt_hash_alg alg)
{
    switch (alg) {
    case WGT_HASH_MD5:    return 16;
    case WGT_HASH_SHA1:   return 20;
    case WGT_HASH_SHA256: return 32;
    case WGT_HASH_SHA384: return 48;
    case WGT_HASH_SHA512: return 64;
    case WGT_HASH_NONE:
    default:              return 0;
    }
}

const char *wgt_hash_name(wgt_hash_alg alg)
{
    switch (alg) {
    case WGT_HASH_MD5:    return "md5";
    case WGT_HASH_SHA1:   return "sha1";
    case WGT_HASH_SHA256: return "sha256";
    case WGT_HASH_SHA384: return "sha384";
    case WGT_HASH_SHA512: return "sha512";
    case WGT_HASH_NONE:
    default:              return "unknown";
    }
}

wgt_status wgt_hash_span(const wgt_hash_provider *hp, const wgt_alloc *a,
                         wgt_hash_alg alg, wgt_span data, uint8_t *digest,
                         size_t len)
{
    void *state;
    wgt_status st;

    if (hp == NULL || a == NULL || digest == NULL || wgt_hash_size(alg) == 0 ||
        len < wgt_hash_size(alg))
        return WGT_E_INVALID_ARG;
    state = wgt_alloc_bytes(a, hp->state_size);
    if (state == NULL)
        return WGT_E_NO_MEMORY;
    st = hp->init_fn(hp->ctx, state, alg);
    if (WGT_SUCCEEDED(st)) {
        st = hp->update_fn(hp->ctx, state, data.p, data.len);
        if (WGT_SUCCEEDED(st))
            st = hp->final_fn(hp->ctx, state, digest, len);
        else
            hp->abort_fn(hp->ctx, state);
    }
    wgt_free_bytes(a, state, hp->state_size);
    return st;
}
