/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_authenticode.h - embedded Authenticode signatures in PE images.
 *
 * wgt_authenticode_check finds the PKCS#7 SignedData in the certificate
 * table, hashes the image the way Authenticode does, and checks that hash
 * against the one recorded in the signature. It also checks the signer's
 * messageDigest attribute against the signed content.
 *
 * It does NOT yet verify the signer's signature or build a certificate
 * chain, so WGT_AC_DIGEST_OK alone proves only that the file matches what
 * the signature claims, not who signed it.
 */
#ifndef WGT_AUTHENTICODE_H
#define WGT_AUTHENTICODE_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* wgt_authenticode.flags */
#define WGT_AC_SIGNED     0x01u /* the certificate table holds a PKCS#7 SignedData */
#define WGT_AC_DIGEST_OK  0x02u /* the image hash equals the hash in the signature */
#define WGT_AC_CONTENT_OK 0x04u /* the signer's messageDigest matches the signed content */

/* Largest signature blob read into memory. */
#define WGT_AUTHENTICODE_MAX_SIG (16u * 1024u * 1024u)

typedef struct wgt_authenticode {
    uint32_t flags;          /* WGT_AC_* */
    uint32_t pe_flags;       /* WGT_PE_F_* from the image layout */
    uint32_t entries;        /* WIN_CERTIFICATE entries in the table */
    uint32_t signers;        /* SignerInfos in the first signature */
    uint32_t nested;         /* nested signatures in the first signer's unsigned attributes */
    wgt_hash_alg digest_alg; /* image hash algorithm named in the signature */
    wgt_hash_alg signer_alg; /* first signer's digest algorithm */
    uint32_t digest_len;     /* bytes in signed_digest and file_digest */
    uint8_t signed_digest[WGT_HASH_MAX_SIZE]; /* image hash recorded in the signature */
    uint8_t file_digest[WGT_HASH_MAX_SIZE];   /* image hash computed from the file */
} wgt_authenticode;

/*
 * Checks the embedded signature of the PE image r. An unsigned image
 * returns WGT_OK with flags 0. Fails with WGT_E_INVALID_ARG when r is not
 * a PE image, WGT_E_MALFORMED for a damaged certificate table or
 * signature, and WGT_E_UNSUPPORTED for a certificate type or hash the
 * provider does not offer. Fields parsed before a failure stay set.
 *
 * Memory for the signature blob, a 64 KiB read buffer, and hash states
 * comes from a.
 */
wgt_status wgt_authenticode_check(const wgt_reader *r, const wgt_alloc *a,
                                  const wgt_hash_provider *hp,
                                  wgt_authenticode *out);

WGT_END_DECLS

#endif /* WGT_AUTHENTICODE_H */
