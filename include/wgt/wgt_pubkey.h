/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pubkey.h - public keys and the signature verification provider contract.
 *
 * Core code parses keys and signatures but does no public-key arithmetic.
 * The caller supplies a wgt_pubkey_provider: CNG on Windows, the kernel's
 * public_key API on Linux, Security.framework on macOS, or the portable one
 * in crypto/soft. Verification uses only public data, so a provider need
 * not be constant-time.
 */
#ifndef WGT_PUBKEY_H
#define WGT_PUBKEY_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_hash.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

typedef enum wgt_key_type {
    WGT_KEY_NONE = 0,
    WGT_KEY_RSA,
    WGT_KEY_EC
} wgt_key_type;

typedef enum wgt_curve {
    WGT_CURVE_NONE = 0,
    WGT_CURVE_P256,
    WGT_CURVE_P384,
    WGT_CURVE_P521
} wgt_curve;

typedef enum wgt_sig_scheme {
    WGT_SIG_NONE = 0,
    WGT_SIG_RSA_PKCS1, /* RSASSA-PKCS1-v1_5 */
    WGT_SIG_RSA_PSS,
    WGT_SIG_ECDSA,     /* signature is a DER Ecdsa-Sig-Value */
    /*
     * PKCS#1 v1.5 type 1 padding around the bare digest, with no DigestInfo.
     * Old timestamp authorities (VeriSign, Symantec) signed this way; it is
     * what CNG verifies with a NULL BCRYPT_PKCS1_PADDING_INFO.pszAlgId.
     * Callers use it only where Windows accepts it.
     */
    WGT_SIG_RSA_PKCS1_BARE
} wgt_sig_scheme;

/*
 * A signature algorithm, as an AlgorithmIdentifier names it
 * (wgt_x509_sig_alg) and as verify_fn is asked to check it.
 */
typedef struct wgt_sig_alg {
    wgt_sig_scheme scheme;
    wgt_hash_alg hash;     /* the message digest; NONE when only the key is named */
    wgt_hash_alg mgf_hash; /* RSA-PSS: MGF1's hash */
    uint32_t salt_len;     /* RSA-PSS: the salt length in bytes */
} wgt_sig_alg;

/* Views into a SubjectPublicKeyInfo; nothing is copied. */
typedef struct wgt_pubkey {
    wgt_key_type type;
    wgt_span spki;    /* the whole SubjectPublicKeyInfo */
    wgt_span n;       /* RSA modulus, big-endian, no leading zero octets */
    wgt_span e;       /* RSA public exponent, likewise */
    bool pss_only;    /* RSA key whose algorithm is id-RSASSA-PSS (RFC 4055) */
    wgt_curve curve;  /* EC named curve */
    wgt_span point;   /* EC public point as encoded (04 || X || Y when uncompressed) */
    uint32_t bits;    /* RSA modulus or EC field size in bits */
} wgt_pubkey;

/* Stable lowercase names ("rsa", "ec", "p256", ...), never NULL. */
const char *wgt_key_type_name(wgt_key_type t);
const char *wgt_curve_name(wgt_curve c);

/*
 * Parses a DER SubjectPublicKeyInfo. An RSA key may be named by
 * rsaEncryption or id-RSASSA-PSS (pss_only; any parameters are not
 * checked). Fails with WGT_E_UNSUPPORTED for a key algorithm or curve not
 * listed above and WGT_E_MALFORMED for a bad encoding (including a
 * negative or zero RSA modulus or exponent).
 */
wgt_status wgt_pubkey_parse(wgt_span spki, wgt_pubkey *out);

/*
 * A signature verifier. One verification uses scratch_size bytes of caller
 * memory, aligned for uint64_t (memory from a wgt_alloc is).
 *
 * verify_fn checks sig, made with alg, over a message whose digest under
 * alg->hash is digest[0..digest_len). It returns WGT_OK when the signature is valid,
 * WGT_E_BAD_SIGNATURE when it is well formed but does not verify, and
 * WGT_E_UNSUPPORTED for a key type, size, curve, or scheme it does not
 * offer. Any other failure means the inputs were unusable.
 */
typedef struct wgt_pubkey_provider {
    void *ctx;
    size_t scratch_size;
    wgt_status (*verify_fn)(void *ctx, void *scratch, const wgt_pubkey *key,
                            const wgt_sig_alg *alg, const uint8_t *digest,
                            size_t digest_len, wgt_span sig);
} wgt_pubkey_provider;

/* verify_fn with scratch memory taken from a. */
wgt_status wgt_pubkey_verify(const wgt_pubkey_provider *kp, const wgt_alloc *a,
                             const wgt_pubkey *key, const wgt_sig_alg *alg,
                             const uint8_t *digest, size_t digest_len, wgt_span sig);

WGT_END_DECLS

#endif /* WGT_PUBKEY_H */
