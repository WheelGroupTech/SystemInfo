/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_x509.h - X.509 v1-v3 certificates (RFC 5280).
 *
 * The parser records where each field is; the views point into the
 * caller's buffer, so the certificate bytes must outlive the wgt_x509.
 * Policy (validity periods, path length, name constraints) is left to the
 * caller, and revocation to wgt_crl.h; only the extensions needed to build and judge a
 * code-signing chain are decoded.
 */
#ifndef WGT_X509_H
#define WGT_X509_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_der.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_pubkey.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* wgt_x509.flags */
#define WGT_X509_F_CA             0x0001u /* basicConstraints with cA TRUE */
#define WGT_X509_F_KU             0x0002u /* keyUsage present */
#define WGT_X509_F_KU_SIGN        0x0004u /* keyUsage digitalSignature */
#define WGT_X509_F_KU_CERT_SIGN   0x0008u /* keyUsage keyCertSign */
#define WGT_X509_F_EKU            0x0010u /* extendedKeyUsage present */
#define WGT_X509_F_EKU_CODE_SIGN  0x0020u /* extendedKeyUsage lists id-kp-codeSigning */
#define WGT_X509_F_EKU_ANY        0x0040u /* extendedKeyUsage lists anyExtendedKeyUsage */
#define WGT_X509_F_SELF_ISSUED    0x0080u /* subject and issuer are the same bytes */
#define WGT_X509_F_UNKNOWN_CRIT   0x0100u /* a critical extension not decoded here */
#define WGT_X509_F_EKU_TIME_STAMP 0x0200u /* extendedKeyUsage lists id-kp-timeStamping */
#define WGT_X509_F_EKU_LIFETIME   0x0400u /* extendedKeyUsage lists Microsoft's lifetime
                                             signing (1.3.6.1.4.1.311.10.3.13): signatures
                                             expire with the certificate, timestamp or not */
#define WGT_X509_F_KU_CRL_SIGN    0x0800u /* keyUsage cRLSign */
#define WGT_X509_F_CDP            0x1000u /* cRLDistributionPoints present */

typedef struct wgt_x509 {
    wgt_span whole;        /* the Certificate */
    wgt_span tbs;          /* TBSCertificate, what the issuer signed */
    uint32_t version;      /* 1, 2, or 3 */
    uint32_t flags;        /* WGT_X509_F_* */
    wgt_span serial;       /* serialNumber contents octets, as encoded */
    wgt_span issuer;       /* issuer Name, whole encoding */
    wgt_span subject;      /* subject Name, whole encoding */
    wgt_span not_before;   /* Time, whole encoding (UTCTime or GeneralizedTime) */
    wgt_span not_after;
    wgt_span spki;         /* SubjectPublicKeyInfo, whole encoding */
    wgt_span sig_alg;      /* signatureAlgorithm, whole encoding */
    wgt_span sig;          /* signatureValue without its unused-bits octet */
    wgt_span ski;          /* subjectKeyIdentifier; empty if absent */
    wgt_span aki;          /* authorityKeyIdentifier keyIdentifier; empty if absent */
    wgt_span eku;          /* extendedKeyUsage: the KeyPurposeIds, without their
                              SEQUENCE header; empty if absent (WGT_X509_F_EKU says) */
    wgt_span cdp;          /* cRLDistributionPoints: the DistributionPoints, without
                              their SEQUENCE header; empty if absent (WGT_X509_F_CDP) */
} wgt_x509;

/*
 * Reads one Certificate from the front of *in and advances past it.
 * Fails with WGT_E_MALFORMED for a bad encoding (including a decoded
 * extension that is damaged or repeated) and WGT_E_UNSUPPORTED for a
 * version above 3.
 */
wgt_status wgt_x509_parse(wgt_span *in, wgt_x509 *out);

/*
 * Maps a signature AlgorithmIdentifier (whole encoding) to a scheme and
 * hash. For the key OIDs rsaEncryption and id-ecPublicKey, which name no
 * hash (CMS signers use them with a separate digestAlgorithm), out->hash
 * is WGT_HASH_NONE. For id-RSASSA-PSS the parameters give the hash, MGF1's
 * hash, and the salt length (RFC 4055; SHA-1, SHA-256, SHA-384, or
 * SHA-512, and the trailer field 1). Fails with WGT_E_UNSUPPORTED for
 * other algorithms and parameters (MD2, DSA, ...) and WGT_E_MALFORMED for
 * bad RSA-PSS parameters.
 */
wgt_status wgt_x509_sig_alg(wgt_span alg_id, wgt_sig_alg *out);

/*
 * Checks that issuer's key signed cert: hashes cert->tbs with the hash of
 * cert->sig_alg and verifies cert->sig. Returns WGT_OK,
 * WGT_E_BAD_SIGNATURE, or WGT_E_UNSUPPORTED for an algorithm hp or kp do
 * not offer. Hash state and verify scratch come from a.
 */
wgt_status wgt_x509_check_issued(const wgt_x509 *cert, const wgt_x509 *issuer,
                                 const wgt_hash_provider *hp,
                                 const wgt_pubkey_provider *kp, const wgt_alloc *a);

/*
 * True when cert may be used for purpose (KeyPurposeId OID contents octets):
 * it has no extendedKeyUsage, or that lists purpose or
 * anyExtendedKeyUsage. This is how Windows' chain engine judges each
 * certificate in a chain, the root included, for the usage a caller asks
 * for.
 */
bool wgt_x509_eku_allows(const wgt_x509 *cert, const uint8_t *purpose, size_t len);

/*
 * Checks that t (seconds since 1970, UTC) is within the validity period,
 * both ends included. Returns WGT_OK, WGT_E_EXPIRED (before notBefore or
 * after notAfter), or WGT_E_MALFORMED for a Time wgt_der_time rejects.
 */
wgt_status wgt_x509_valid_at(const wgt_x509 *cert, int64_t t);

/*
 * Writes a short display name for a Name as UTF-8: its first commonName,
 * else its first organizationName, else its first organizationalUnitName,
 * else nothing. The text is cut at a character boundary to fit cap bytes
 * (no terminator is written). Strings that are not valid in their ASN.1
 * type get U+FFFD for each bad unit.
 */
wgt_status wgt_x509_display_name(wgt_span name, char *buf, size_t cap, size_t *len);

/*
 * Writes the first organizationalUnitName of a Name as display_name
 * writes names (Apple puts a developer's team identifier there). Fails
 * with WGT_E_NOT_FOUND when there is none.
 */
wgt_status wgt_x509_name_ou(wgt_span name, char *buf, size_t cap, size_t *len);

WGT_END_DECLS

#endif /* WGT_X509_H */
