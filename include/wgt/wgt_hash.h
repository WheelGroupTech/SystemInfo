/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_hash.h - message digest algorithms and the hash provider contract.
 *
 * Core code contains no hash implementation. The caller supplies a
 * wgt_hash_provider: CNG on Windows, the kernel crypto API on Linux,
 * CommonCrypto on macOS, or the portable one in crypto/soft.
 */
#ifndef WGT_HASH_H
#define WGT_HASH_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

typedef enum wgt_hash_alg {
    WGT_HASH_NONE = 0,
    WGT_HASH_MD5,
    WGT_HASH_SHA1,
    WGT_HASH_SHA256,
    WGT_HASH_SHA384,
    WGT_HASH_SHA512
} wgt_hash_alg;

#define WGT_HASH_MAX_SIZE 64u /* SHA-512 */

/* Digest length in bytes; 0 for WGT_HASH_NONE or an unknown value. */
size_t wgt_hash_size(wgt_hash_alg alg);

/* Stable lowercase name ("sha256", ...), never NULL; "unknown" if unmapped. */
const char *wgt_hash_name(wgt_hash_alg alg);

/*
 * A hash implementation. One hash in progress lives in state_size bytes of
 * caller memory, aligned for uint64_t (memory from a wgt_alloc is).
 *
 * After init_fn succeeds the caller must call exactly one of final_fn or
 * abort_fn, which release anything the provider holds for that state.
 * init_fn returns WGT_E_UNSUPPORTED for an algorithm it does not offer.
 * final_fn writes exactly wgt_hash_size(alg) bytes; len must be at least that.
 */
typedef struct wgt_hash_provider {
    void *ctx;
    size_t state_size;
    wgt_status (*init_fn)(void *ctx, void *state, wgt_hash_alg alg);
    wgt_status (*update_fn)(void *ctx, void *state, const void *data, size_t len);
    wgt_status (*final_fn)(void *ctx, void *state, uint8_t *digest, size_t len);
    void (*abort_fn)(void *ctx, void *state);
} wgt_hash_provider;

/*
 * Hashes one buffer, taking the state from a. Writes wgt_hash_size(alg)
 * bytes to digest, which holds len bytes.
 */
wgt_status wgt_hash_span(const wgt_hash_provider *hp, const wgt_alloc *a,
                         wgt_hash_alg alg, wgt_span data, uint8_t *digest,
                         size_t len);

WGT_END_DECLS

#endif /* WGT_HASH_H */
