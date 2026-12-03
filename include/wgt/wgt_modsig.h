/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_modsig.h - signatures appended to Linux kernel modules.
 *
 * A signed module is the module itself, then a PKCS#7 SignedData, then a
 * 12-byte struct module_signature, then the 28-byte marker
 * "~Module signature appended~\n" (scripts/sign-file). IMA appraisal takes
 * the same format on any file ("modsig"), and s390 on kexec kernels.
 * wgt_modsig_check checks one the way the kernel does when it loads a
 * module (kernel/module/signing.c, crypto/asymmetric_keys/pkcs7_*.c):
 *
 * - module_signature must name PKCS#7 (id_type 2) with every other field
 *   but sig_len zero, and sig_len must leave room for the module.
 * - The SignedData must be id-data with detached content (the module
 *   bytes before it), and its signer must have no signed attributes.
 * - Its signature algorithm must be one the kernel takes: rsaEncryption
 *   (not sha256WithRSAEncryption or RSASSA-PSS), ECDSA, GOST, or ML-DSA.
 * - A key the kernel trusts (a certificate in keys: the built-in,
 *   secondary, and machine keyrings) must vouch for the signer: the key
 *   the SignerInfo names, by issuer and serial number or subject key
 *   identifier, verifies the signature; or, when the signer's certificate
 *   is carried (named by issuer and serial number), a key that is the same
 *   certificate or one up its carried chain, or that issued the top of
 *   it, verifies the signature below it.
 *
 * As in the kernel, certificate validity periods, key usage, and extended
 * key usage do not count; validity at p->now is reported. Not covered:
 * the kernel's blacklist keyring (hashes of certificates and of modules,
 * and revocation certificates), signers past the first, and compressed
 * modules (.ko.xz, .ko.zst, .ko.gz), whose signature is inside the
 * compressed data: the caller decompresses them first.
 */
#ifndef WGT_MODSIG_H
#define WGT_MODSIG_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

#define WGT_MODSIG_MARKER     "~Module signature appended~\n"
#define WGT_MODSIG_MARKER_LEN 28u
#define WGT_MODSIG_INFO_LEN   12u /* struct module_signature */

/* Largest signature read into memory. */
#define WGT_MODSIG_MAX_SIG (1024u * 1024u)

/* Key identifier bytes kept. */
#define WGT_MODSIG_KEY_ID_MAX 64u

/* module_signature.id_type */
#define WGT_MODSIG_ID_PGP   0u
#define WGT_MODSIG_ID_X509  1u
#define WGT_MODSIG_ID_PKCS7 2u /* the only one the kernel takes */

/* wgt_modsig.flags */
#define WGT_MS_SIGNED    0x01u /* the file ends with the marker */
#define WGT_MS_INFO_OK   0x02u /* module_signature is as the kernel requires */
#define WGT_MS_ALG_OK    0x04u /* the kernel takes the signature algorithm */
#define WGT_MS_AUTHATTRS 0x08u /* the signer has signed attributes, which the kernel
                                  refuses */
#define WGT_MS_SKID      0x10u /* key_id is a subject key identifier; otherwise the
                                  serial number of a certificate from issuer */
#define WGT_MS_VERIFIED  0x20u /* the kernel would accept the signature: INFO_OK,
                                  ALG_OK, no AUTHATTRS, and a key vouched for the
                                  signer (sig.signer has TRUSTED) */

typedef struct wgt_modsig {
    /*
     * WGT_OK, or why the signature could not be checked: WGT_E_MALFORMED
     * (sig_len out of range, or a SignedData that does not parse),
     * WGT_E_UNSUPPORTED (an id_type other than PKCS#7, a digest algorithm
     * the kernel or the hash provider does not take, embedded content, a
     * signature over WGT_MODSIG_MAX_SIG), WGT_E_IO, WGT_E_NO_MEMORY.
     * Fields parsed before a failure stay set.
     */
    wgt_status status;
    uint32_t flags;      /* WGT_MS_* */
    uint8_t id_type;     /* module_signature.id_type */
    uint32_t sig_len;    /* module_signature.sig_len */
    uint64_t module_len; /* bytes the signature covers: the module before it */

    /* The signer as the SignerInfo names it (modinfo's sig_key and signer). */
    uint32_t key_id_len;
    uint8_t key_id[WGT_MODSIG_KEY_ID_MAX];
    size_t issuer_len;
    char issuer[WGT_AC_NAME_MAX]; /* issuer's display name; empty for a SKID */

    int32_t key_index; /* the entry of keys that vouched for the signer; -1 for none */

    /*
     * The SignedData. sig.flags has WGT_AC_CONTENT_OK when what the signer
     * signed covers the module. sig.signer has SIG_OK (its signature
     * verifies, with the carried certificate or else the key), CHAIN_OK,
     * TRUSTED (a key vouched for it), and VALID (each certificate on the
     * way and the key were within their validity periods at p->now, for
     * information only); its name is the signer's certificate's, or the
     * key's when none is carried, and root_name the key's. Until a
     * SignedData is checked, sig.status and the signer's statuses are
     * WGT_E_NOT_FOUND.
     */
    wgt_ac_sig sig;
} wgt_modsig;

/*
 * Checks the signature appended to the module that occupies size bytes of
 * r from base. A module without the marker returns WGT_OK with flags 0.
 * keys[0..key_count) are DER certificates the kernel trusts; any that do
 * not parse are skipped. p is as for wgt_authenticode_check, except that
 * only hash, pubkey, have_now, now, and links are used. Memory for the
 * signature, a read buffer, and hash state comes from a. Returns
 * out->status, or WGT_E_INVALID_ARG for a missing argument or a range
 * past the end of r.
 */
wgt_status wgt_modsig_check(const wgt_reader *r, uint64_t base, uint64_t size,
                            const wgt_alloc *a, const wgt_ac_params *p, const wgt_span *keys,
                            size_t key_count, wgt_modsig *out);

WGT_END_DECLS

#endif /* WGT_MODSIG_H */
