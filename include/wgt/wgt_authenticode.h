/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_authenticode.h - embedded Authenticode signatures in PE images.
 *
 * wgt_authenticode_check finds the PKCS#7 SignedData in the certificate
 * table, hashes the image the way Authenticode does, and checks that hash
 * against the one recorded in the signature. It checks the signer's
 * messageDigest attribute against the signed content, verifies the
 * signer's signature with the signer certificate's key, and follows the
 * certificates carried in the signature from the signer up, verifying
 * each link.
 *
 * It does NOT decide trust: whether the chain's root is one the caller
 * trusts, validity periods, revocation, and timestamps are left to the
 * caller (root_name says where the chain ends). Nested signatures are
 * counted but not checked.
 */
#ifndef WGT_AUTHENTICODE_H
#define WGT_AUTHENTICODE_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* wgt_authenticode.flags */
#define WGT_AC_SIGNED        0x01u /* the certificate table holds a PKCS#7 SignedData */
#define WGT_AC_DIGEST_OK     0x02u /* the image hash equals the hash in the signature */
#define WGT_AC_CONTENT_OK    0x04u /* the signer's messageDigest matches the signed content */
#define WGT_AC_SIGNER_OK     0x08u /* the signer certificate's key verifies the signer's signature */
#define WGT_AC_CHAIN_OK      0x10u /* each certificate from the signer up is signed by the
                                      next, up to a self-issued one or one whose issuer
                                      is not in the signature */
#define WGT_AC_ROOT_INCLUDED 0x20u /* the chain ends at a self-issued certificate in the signature */
#define WGT_AC_CODE_SIGNING  0x40u /* the signer certificate's extendedKeyUsage lists codeSigning */

/* Largest signature blob read into memory. */
#define WGT_AUTHENTICODE_MAX_SIG (16u * 1024u * 1024u)

/* Longest display name kept, in bytes of UTF-8. */
#define WGT_AC_NAME_MAX 128u

typedef struct wgt_authenticode {
    uint32_t flags;          /* WGT_AC_* */
    uint32_t pe_flags;       /* WGT_PE_F_* from the image layout */
    uint32_t entries;        /* WIN_CERTIFICATE entries in the table */
    uint32_t signers;        /* SignerInfos in the first signature */
    uint32_t nested;         /* nested signatures in the first signer's unsigned attributes */
    uint32_t certs;          /* certificates carried in the first signature */
    wgt_hash_alg digest_alg; /* image hash algorithm named in the signature */
    wgt_hash_alg signer_alg; /* first signer's digest algorithm */
    uint32_t digest_len;     /* bytes in signed_digest and file_digest */
    uint8_t signed_digest[WGT_HASH_MAX_SIZE]; /* image hash recorded in the signature */
    uint8_t file_digest[WGT_HASH_MAX_SIZE];   /* image hash computed from the file */

    /*
     * Why WGT_AC_SIGNER_OK or WGT_AC_CHAIN_OK is not set: WGT_E_BAD_SIGNATURE,
     * WGT_E_NOT_FOUND (no certificate matches the signer), WGT_E_UNSUPPORTED
     * (an algorithm the providers do not offer, or not checked), or a
     * parse error. WGT_OK when the flag is set.
     */
    wgt_status signer_status;
    wgt_status chain_status;
    wgt_key_type signer_key;  /* signer certificate's key type */
    uint32_t signer_key_bits; /* its RSA modulus or EC field size */
    uint32_t chain_len;       /* certificates from the signer up, each verified by the next */
    size_t signer_name_len;
    size_t root_name_len;
    char signer_name[WGT_AC_NAME_MAX]; /* signer certificate's display name, UTF-8, unterminated */
    char root_name[WGT_AC_NAME_MAX];   /* where the chain ends: the last certificate's subject
                                          when it is self-issued, else its issuer */
} wgt_authenticode;

/*
 * Checks the embedded signature of the PE image r. An unsigned image
 * returns WGT_OK with flags 0. Fails with WGT_E_INVALID_ARG when r is not
 * a PE image, WGT_E_MALFORMED for a damaged certificate table or
 * signature, and WGT_E_UNSUPPORTED for a certificate type or hash the
 * provider does not offer. Fields parsed before a failure stay set.
 *
 * The return value covers the image hash checks. Signer and chain results
 * are in signer_status and chain_status; kp may be NULL to skip them.
 *
 * Memory for the signature blob, a 64 KiB read buffer, hash states, and
 * verification scratch comes from a.
 */
wgt_status wgt_authenticode_check(const wgt_reader *r, const wgt_alloc *a,
                                  const wgt_hash_provider *hp,
                                  const wgt_pubkey_provider *kp,
                                  wgt_authenticode *out);

WGT_END_DECLS

#endif /* WGT_AUTHENTICODE_H */
