/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_sig_int.h - CMS signature checks shared by wgt_authenticode.c,
 * wgt_catalog.c, wgt_ctl.c, and wgt_codesign.c. Internal to core/sig; not
 * part of the API.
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

WGT_END_DECLS

#endif /* WGT_SIG_INT_H */
