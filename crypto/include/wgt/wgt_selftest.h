/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_selftest.h - known-answer tests for any hash and signature provider.
 *
 * Checks the digests of a fixed message, and that valid signatures verify
 * and altered ones do not. Run it on a provider before relying on it: it
 * catches one that is broken or that always gives the same answer, not one
 * that lies only about chosen inputs.
 *
 * Follows the core rules, so it can run in a kernel too.
 */
#ifndef WGT_SELFTEST_H
#define WGT_SELFTEST_H

#include "wgt/wgt_alloc.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"

WGT_BEGIN_DECLS

typedef struct wgt_selftest_result {
    uint32_t passed;
    uint32_t failed;
    uint32_t unsupported;     /* tests of algorithms the provider lacks */
    const char *first_failed; /* a static name such as "ecdsa-p256-sha256"; NULL if none */
    wgt_status first_status;  /* what that test got */
} wgt_selftest_result;

/*
 * Runs every test. Returns WGT_OK when none failed (some may be
 * unsupported), WGT_E_BAD_SIGNATURE when any did, or WGT_E_INVALID_ARG.
 */
wgt_status wgt_selftest(const wgt_hash_provider *hp, const wgt_pubkey_provider *kp,
                        const wgt_alloc *a, wgt_selftest_result *out);

WGT_END_DECLS

#endif /* WGT_SELFTEST_H */
