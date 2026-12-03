/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_sig_int.h - CMS signature checks shared by wgt_authenticode.c,
 * wgt_catalog.c, wgt_ctl.c, wgt_codesign.c, and wgt_modsig.c. Internal to
 * core/sig; not part of the API.
 */
#ifndef WGT_SIG_INT_H
#define WGT_SIG_INT_H

#include "wgt/wgt_authenticode.h"

WGT_BEGIN_DECLS

/*
 * Reads an AlgorithmIdentifier from the front of *in; *alg is
 * WGT_HASH_NONE for a digest algorithm other than those wgt_hash_alg names.
 */
wgt_status wgt_sig_digest_alg(wgt_span *in, wgt_hash_alg *alg);

/*
 * The content of the ContentInfo ci, a SignedData whose eContentType is
 * type[0..type_len) and whose content is a SEQUENCE: *content gets the
 * SEQUENCE's contents octets, which is what the signer's messageDigest
 * covers (a PKCS#7 v1.5 quirk). WGT_E_MALFORMED when ci is not that.
 */
wgt_status wgt_sig_content(wgt_span ci, const uint8_t *type, size_t type_len, wgt_span *content);

/* True when a and p are fit to check signatures with: a hash provider, and
 * stores that can look certificates up. */
bool wgt_sig_params_ok(const wgt_alloc *a, const wgt_ac_params *p);

/*
 * Checks the SignedData ci as wgt_authenticode_check checks one signature,
 * leaving out the image hash: the messageDigest, the signer, its chain,
 * its timestamp, validity, and trust. The signer's chain is judged for
 * purpose (extended key usage OID contents octets) against the trust
 * store's restrictions. out is cleared first. Returns out->status.
 */
wgt_status wgt_sig_check(const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                         const uint8_t *type, size_t type_len, const uint8_t *purpose,
                         size_t purpose_len, wgt_ac_sig *out);

/*
 * As wgt_sig_check, for a signature as Apple's code signing makes them:
 * a SignedData of id-data whose content is detached (content, which the
 * messageDigest must cover whole), whose outer layers may have indefinite
 * lengths, and whose timestamp is an RFC 3161 token in the
 * id-aa-timeStampToken attribute. Validity is judged at the timestamp's
 * time when it verifies, else at p->now. *signed_attrs gets the contents
 * of the signer's signed attributes (a view into ci; empty when there
 * are none) for the caller's own attributes, and *signer_cert the
 * signer's certificate (empty when none was found). Returns out->status.
 */
wgt_status wgt_sig_check_detached(const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                                  wgt_span content, const uint8_t *purpose, size_t purpose_len,
                                  wgt_ac_sig *out, wgt_span *signed_attrs,
                                  wgt_span *signer_cert);

/* What wgt_sig_check_kernel needs besides wgt_ac_params, and what it reports. */
typedef struct wgt_sig_kernel {
    /* In: the keys the kernel trusts (a keyring), as DER certificates. */
    const wgt_span *keys;
    size_t key_count;
    /* In: hashes the detached content with alg into out (wgt_hash_size(alg) bytes). */
    wgt_status (*digest_fn)(void *ctx, wgt_hash_alg alg, uint8_t *out);
    void *ctx;

    /* Out, valid once the SignedData parses. */
    bool authattrs;      /* the signer has signed attributes, which the kernel refuses */
    bool alg_ok;         /* the signature algorithm is one the kernel takes */
    bool sid_skid;       /* the signer is named by subject key identifier */
    wgt_span sid_issuer; /* else by this issuer Name (whole encoding) */
    wgt_span sid_id;     /* and serial number (contents octets), or the SKID */
    int32_t key_index;   /* the key that vouched for the signer; -1 for none */
} wgt_sig_kernel;

/*
 * Checks the SignedData ci the way the Linux kernel checks a module's
 * signature (verify_pkcs7_signature with VERIFYING_MODULE_SIGNATURE): id-data
 * with detached content, which k->digest_fn hashes; the first signer's
 * signature, over the content itself or over its signed attributes; and
 * whether a key in k->keys vouches for it, matched by issuer and serial
 * number or key identifier as pkcs7_validate_trust matches them. Validity
 * periods, key usage, and extended key usage are not required, as the
 * kernel does not check them; the signer's validity at p->now is
 * reported. Only out->signer's SIG_OK, CHAIN_OK, TRUSTED, and VALID are
 * set, and WGT_AC_CONTENT_OK in out->flags; p->trust, p->intermediates, and
 * p->revocation are not used. Spans in *k point into ci. Returns
 * out->status: WGT_E_UNSUPPORTED for a digest algorithm the kernel or the
 * hash provider does not take, or embedded content.
 */
wgt_status wgt_sig_check_kernel(const wgt_alloc *a, const wgt_ac_params *p, wgt_span ci,
                                wgt_sig_kernel *k, wgt_ac_sig *out);

WGT_END_DECLS

#endif /* WGT_SIG_INT_H */
