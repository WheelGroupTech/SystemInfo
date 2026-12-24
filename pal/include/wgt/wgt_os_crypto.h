/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_os_crypto.h - the operating system's own hash and signature
 * verification code, as providers (user space).
 *
 * Windows: CNG (bcrypt.dll). Other systems have none yet.
 */
#ifndef WGT_OS_CRYPTO_H
#define WGT_OS_CRYPTO_H

#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"

WGT_BEGIN_DECLS

typedef struct wgt_os_crypto {
    const wgt_hash_provider *hash;
    const wgt_pubkey_provider *pubkey;
    const char *name; /* "cng" */
} wgt_os_crypto;

/*
 * Loads the system's crypto library, once per process; it stays loaded.
 * The first call must not race another. WGT_E_UNSUPPORTED where there is no
 * provider.
 *
 * WGT_E_UNSUPPORTED from the providers means the system does not offer that
 * algorithm or kind of key. Failures that are not a verdict on the
 * signature come back as other errors, never as WGT_E_BAD_SIGNATURE.
 */
wgt_status wgt_os_crypto_open(wgt_os_crypto *out);

WGT_END_DECLS

#endif /* WGT_OS_CRYPTO_H */
