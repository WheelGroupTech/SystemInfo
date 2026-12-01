/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_pubkey.h - portable signature verification.
 *
 * RSASSA-PKCS1-v1_5 and RSASSA-PSS (MGF1) with RSA moduli from 512 to
 * WGT_SOFT_RSA_MAX_BITS bits and public exponents up to 64 bits, and ECDSA
 * on P-256, P-384, and P-521 with uncompressed public points. Compressed
 * points are not offered yet (WGT_E_UNSUPPORTED). A public point that is
 * not on its curve is WGT_E_MALFORMED. PSS hashes with
 * wgt_soft_hash_provider.
 *
 * Follows the core rules: no OS headers, no allocation, no floating point,
 * small stack frames; all working memory is the caller's scratch. Only
 * public values are processed, so the arithmetic is not constant-time.
 */
#ifndef WGT_SOFT_PUBKEY_H
#define WGT_SOFT_PUBKEY_H

#include "wgt/wgt_pubkey.h"

WGT_BEGIN_DECLS

#define WGT_SOFT_RSA_MAX_BITS 8192u

const wgt_pubkey_provider *wgt_soft_pubkey_provider(void);

WGT_END_DECLS

#endif /* WGT_SOFT_PUBKEY_H */
