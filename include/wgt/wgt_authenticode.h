/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_authenticode.h - embedded Authenticode signatures in PE images.
 *
 * wgt_authenticode_check finds the PKCS#7 SignedData in the certificate
 * table and checks it and each signature nested in it. For each signature
 * it hashes the image the way Authenticode does and compares that hash
 * with the one recorded; checks the signer's messageDigest attribute
 * against the signed content; verifies the signer's signature with the
 * signer certificate's key; follows the certificates carried in the
 * signature from the signer up, verifying each link; checks the
 * timestamp (an RFC 3161 token or a PKCS#9 countersignature) the same
 * way; and checks that each certificate was within its validity period
 * when the signature was made.
 *
 * Trust is the caller's: with a wgt_trust_store, each chain is also
 * checked for ending at a certificate the caller trusts (an anchor is
 * looked for before the certificates carried, so a trusted root wins over
 * a cross-certificate for it), against the store's restrictions on that
 * anchor, and for certificates the store distrusts. With a
 * wgt_revocation_source, each certificate in a chain is also looked up
 * there, and one revoked at or before the time its chain is judged at
 * makes the chain distrusted.
 */
#ifndef WGT_AUTHENTICODE_H
#define WGT_AUTHENTICODE_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_crl.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"
#include "wgt/wgt_trust.h"

WGT_BEGIN_DECLS

/* Largest signature blob read into memory. */
#define WGT_AUTHENTICODE_MAX_SIG (16u * 1024u * 1024u)

/* Longest display name kept, in bytes of UTF-8. */
#define WGT_AC_NAME_MAX 128u

/* Signatures checked per file: the primary one and up to 7 nested ones. */
#define WGT_AC_MAX_SIGS 8u

/* Image hashes that can be asked for besides those the signatures name. */
#define WGT_AC_MAX_IMAGE_ALGS 2u

/* wgt_authenticode.flags */
#define WGT_AC_SIGNED 0x01u /* the certificate table holds a PKCS#7 SignedData */

/* wgt_ac_sig.flags */
#define WGT_AC_DIGEST_OK    0x01u /* the image hash equals the hash in the signature */
#define WGT_AC_CONTENT_OK   0x02u /* the signer's messageDigest matches the signed content */
#define WGT_AC_TIME_FROM_TS 0x04u /* validity was judged at the timestamp's time, not "now" */
#define WGT_AC_LIFETIME     0x08u /* the signer's certificate has the lifetime-signing
                                     usage, so validity was judged at "now" even with a
                                     verified timestamp, as Windows does */

/* wgt_ac_signer.flags */
#define WGT_AC_S_SIG_OK        0x01u /* the certificate's key verifies the signature */
#define WGT_AC_S_CHAIN_OK      0x02u /* each certificate from this one up is signed by
                                        the next, up to a self-issued one or one whose
                                        issuer is not carried */
#define WGT_AC_S_ROOT_INCLUDED 0x04u /* the chain ends at a self-issued certificate */
#define WGT_AC_S_VALID         0x08u /* every certificate in the chain was within its
                                        validity period at the time checked */
#define WGT_AC_S_EKU           0x10u /* the certificate's extendedKeyUsage lists the
                                        purpose: code signing for a signer, time
                                        stamping for a time-stamping authority */
#define WGT_AC_S_BARE_DIGEST   0x20u /* SIG_OK, but the RSA signature holds the bare
                                        digest without a DigestInfo. Accepted only for
                                        PKCS#9 countersignatures, as old VeriSign and
                                        Symantec authorities made them */
#define WGT_AC_S_TRUSTED       0x40u /* the chain ends at a trust anchor: one that
                                        verifies a certificate in the chain (it is
                                        then counted in chain_len), or a self-issued
                                        certificate in the chain that is an anchor;
                                        and nothing in wgt_ac_signer.distrust */
#define WGT_AC_S_PSS           0x80u /* the signature is RSA-PSS (RFC 4056) */

/* wgt_ac_signer.distrust: why a chain is not trusted although it may reach an anchor */
#define WGT_AC_D_DISALLOWED 0x01u /* a certificate in the chain is distrusted */
#define WGT_AC_D_PURPOSE    0x02u /* the anchor is not trusted for the chain's purpose:
                                     code signing for a signer (for lists, see
                                     wgt_ctl_verify), time stamping for a timestamp's
                                     authority */
#define WGT_AC_D_DISABLED   0x04u /* the anchor was disabled (for this purpose) at or before
                                     the signature's time */
#define WGT_AC_D_NOT_BEFORE 0x08u /* the signer's certificate was issued after the anchor
                                     stopped being trusted for new certificates */
#define WGT_AC_D_USAGE      0x10u /* a certificate in the chain, the anchor included, has
                                     an extendedKeyUsage that leaves out the chain's
                                     purpose (as for WGT_AC_D_PURPOSE) */
#define WGT_AC_D_REVOKED    0x20u /* a certificate in the chain was revoked at or before
                                     the time the chain is judged at (wgt_ac_signer.rev) */

/*
 * wgt_ac_signer.rev: the chain's revocation, from wgt_ac_params.revocation.
 * Each certificate whose issuer the chain found (every one below its
 * anchor or root) is looked up, as Windows checks a chain's revocation at
 * the time it judges validity at: a revocation dated after that time does
 * not count, whatever its reason.
 */
#define WGT_AC_REV_NOT_CHECKED 0u /* no revocation source */
#define WGT_AC_REV_UNKNOWN     1u /* not all certificates could be looked up */
#define WGT_AC_REV_GOOD        2u /* every certificate was looked up and none is revoked */
#define WGT_AC_REV_LATER       3u /* one was revoked, but after the time judged at */
#define WGT_AC_REV_REVOKED     4u /* one was revoked at or before that time (or no time
                                     was known) */

/* wgt_ac_timestamp.kind */
#define WGT_AC_TS_NONE    0u
#define WGT_AC_TS_RFC3161 1u /* RFC 3161 token (Microsoft attribute 1.3.6.1.4.1.311.3.3.1) */
#define WGT_AC_TS_PKCS9   2u /* PKCS#9 countersignature with a signingTime */

/* wgt_ac_timestamp.flags */
#define WGT_AC_TS_IMPRINT_OK 0x01u /* the timestamp's hash of the signature value matches */
#define WGT_AC_TS_CONTENT_OK 0x02u /* RFC 3161: the authority's messageDigest matches the
                                      TSTInfo; PKCS#9: the same as IMPRINT_OK */
#define WGT_AC_TS_VERIFIED   0x04u /* IMPRINT_OK, CONTENT_OK, and the authority's
                                      SIG_OK, CHAIN_OK, and VALID at the time given,
                                      and TRUSTED when a trust store is given */

/* One signer: of a signature, or the authority of its timestamp. */
typedef struct wgt_ac_signer {
    uint32_t flags; /* WGT_AC_S_* */

    /*
     * Why a flag is not set: WGT_E_BAD_SIGNATURE, WGT_E_NOT_FOUND (no
     * certificate matches the signer), WGT_E_EXPIRED (validity), or
     * WGT_E_UNSUPPORTED (an algorithm the providers do not offer, or not
     * checked: no public-key provider, or no time to judge validity at).
     * WGT_OK when the flag is set.
     */
    wgt_status status;       /* WGT_AC_S_SIG_OK */
    wgt_status chain_status; /* WGT_AC_S_CHAIN_OK */
    wgt_status time_status;  /* WGT_AC_S_VALID */
    wgt_status trust_status; /* WGT_AC_S_TRUSTED; WGT_E_NOT_FOUND when no anchor is
                                reached, WGT_E_DISTRUSTED when distrust is not 0,
                                WGT_E_UNSUPPORTED without a trust store */
    uint32_t distrust;       /* WGT_AC_D_* */
    wgt_key_type key;        /* the certificate's key type */
    uint32_t key_bits;       /* its RSA modulus or EC field size */
    uint32_t chain_len;      /* certificates from this one up, each verified by the next */
    size_t name_len;
    size_t root_name_len;
    size_t expired_name_len;
    char name[WGT_AC_NAME_MAX];      /* certificate's display name, UTF-8, unterminated */
    char root_name[WGT_AC_NAME_MAX]; /* where the chain ends: the trust anchor's
                                        subject when TRUSTED, else the last
                                        certificate's subject when it is self-issued,
                                        else its issuer */
    char expired_name[WGT_AC_NAME_MAX]; /* when time_status is WGT_E_EXPIRED, the subject
                                           of the lowest certificate in the chain that was
                                           outside its validity period */
    uint32_t rev;          /* WGT_AC_REV_* */
    int32_t rev_reason;    /* REVOKED or LATER: WGT_CRL_REASON_* */
    int64_t rev_time;      /* REVOKED or LATER: the revocation date */
    size_t revoked_name_len;
    char revoked_name[WGT_AC_NAME_MAX]; /* REVOKED or LATER: the subject of the lowest
                                           certificate in the chain that was revoked */
} wgt_ac_signer;

typedef struct wgt_ac_timestamp {
    uint32_t kind;     /* WGT_AC_TS_* */
    uint32_t flags;    /* WGT_AC_TS_IMPRINT_OK, ... */
    wgt_status status; /* WGT_OK when the timestamp parsed (time is then set);
                          WGT_E_NOT_FOUND when there is none */
    wgt_hash_alg alg;  /* hash of the signature value that the timestamp records */
    int64_t time;      /* seconds since 1970-01-01T00:00:00Z */
    wgt_ac_signer tsa; /* the time-stamping authority */
} wgt_ac_timestamp;

typedef struct wgt_ac_sig {
    /*
     * WGT_OK, or why this signature could not be checked: WGT_E_MALFORMED,
     * WGT_E_UNSUPPORTED (an image hash the hash provider does not offer),
     * WGT_E_IO. Fields parsed before a failure stay set.
     */
    wgt_status status;
    uint32_t flags;          /* WGT_AC_DIGEST_OK, ... */
    uint32_t signers;        /* SignerInfos; only the first is checked */
    uint32_t certs;          /* certificates carried */
    wgt_hash_alg digest_alg; /* image hash algorithm named in the signature */
    wgt_hash_alg signer_alg; /* first signer's digest algorithm */
    uint32_t digest_len;     /* bytes in signed_digest and file_digest */
    uint8_t signed_digest[WGT_HASH_MAX_SIZE]; /* image hash recorded in the signature */
    uint8_t file_digest[WGT_HASH_MAX_SIZE];   /* image hash computed from the file */
    wgt_ac_signer signer;
    wgt_ac_timestamp ts;
} wgt_ac_sig;

typedef struct wgt_authenticode {
    uint32_t flags;    /* WGT_AC_SIGNED */
    uint32_t pe_flags; /* WGT_PE_F_* from the image layout */
    uint32_t entries;  /* WIN_CERTIFICATE entries in the table */
    uint32_t nested;   /* nested signatures in the primary signer's unsigned attributes */
    uint32_t count;    /* entries of sig used: the primary, then nested ones in order */
    wgt_ac_sig sig[WGT_AC_MAX_SIGS];

    /*
     * The image hashes asked for in wgt_ac_params.image_algs, in the same
     * order. image_status is WGT_OK when they were computed; otherwise
     * why not (WGT_E_UNSUPPORTED when none was asked for, or for an
     * algorithm the provider lacks or an image without a certificate
     * directory entry; WGT_E_MALFORMED, WGT_E_IO, ...).
     */
    wgt_status image_status;
    uint8_t image_digest[WGT_AC_MAX_IMAGE_ALGS][WGT_HASH_MAX_SIZE];
} wgt_authenticode;

/*
 * Remembers certificate links already verified, so that a chain shared by
 * many signatures (every Microsoft-signed file, every catalog) is verified
 * once. store_fn is called after issuer's key is found to have signed
 * cert (both whole DER certificates); lookup_fn must return true only for
 * a pair stored before. It must compare the certificates exactly, or by a
 * collision-resistant hash of each: a false match accepts a link that was
 * never verified. Either function may be NULL.
 */
typedef struct wgt_ac_link_cache {
    void *ctx;
    bool (*lookup_fn)(void *ctx, wgt_span cert, wgt_span issuer);
    void (*store_fn)(void *ctx, wgt_span cert, wgt_span issuer);
} wgt_ac_link_cache;

typedef struct wgt_ac_params {
    const wgt_hash_provider *hash;     /* required */
    const wgt_pubkey_provider *pubkey; /* NULL: signers, chains, and timestamps are not
                                          verified (their statuses stay WGT_E_UNSUPPORTED) */
    bool have_now;                     /* false: validity is judged only at verified
                                          timestamp times (never for a lifetime-signing
                                          certificate) */
    int64_t now; /* current time, seconds since 1970 UTC, for signatures without a
                    verified timestamp */
    const wgt_trust_store *trust; /* NULL: trust is not checked. Otherwise a
                                     timestamp counts as VERIFIED only when its
                                     authority is TRUSTED too */

    /*
     * Image hashes to compute into wgt_authenticode.image_digest, as a
     * catalog lists the image (WGT_HASH_NONE: none). They are computed
     * whether or not the image is signed, in the same pass as the
     * signatures' own. Without a certificate table, the image is hashed
     * to its end and then zero-padded to a multiple of 8 bytes, as
     * Windows does.
     */
    wgt_hash_alg image_algs[WGT_AC_MAX_IMAGE_ALGS];

    const wgt_ac_link_cache *links; /* NULL: every certificate link is verified */

    /*
     * NULL, or more certificates to build chains from when a signature
     * does not carry an issuer (Windows' CA store, say). Only find_fn is
     * used; they are not trusted for being here.
     */
    const wgt_trust_store *intermediates;

    /*
     * NULL, or what is known about revocations (wgt_crl_list over CRLs,
     * say). Each certificate of each chain is looked up once its issuer is
     * found; see WGT_AC_REV_*.
     */
    const wgt_revocation_source *revocation;
} wgt_ac_params;

/*
 * Checks the embedded signatures of the PE image r. An unsigned image
 * returns WGT_OK with flags and count 0 (image hashes asked for are still
 * computed). Fails with WGT_E_INVALID_ARG when
 * r is not a PE image, WGT_E_MALFORMED for a damaged certificate table,
 * and WGT_E_UNSUPPORTED for a certificate type other than PKCS#7; count
 * is then 0. Otherwise count is at least 1 and the result is
 * sig[0].status, the primary signature's; WGT_AC_SIGNED is set when that
 * signature parsed.
 *
 * Memory for the signature blob, a 64 KiB read buffer, hash states, and
 * verification scratch comes from a.
 */
wgt_status wgt_authenticode_check(const wgt_reader *r, const wgt_alloc *a,
                                  const wgt_ac_params *p, wgt_authenticode *out);

WGT_END_DECLS

#endif /* WGT_AUTHENTICODE_H */
