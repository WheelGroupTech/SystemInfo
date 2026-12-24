/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pal_cng.c - hash and signature verification by CNG (bcrypt.dll).
 *
 * bcrypt.dll is loaded by its full path in System32, so a copy planted
 * next to the program is not the one tested.
 *
 * CNG takes RSA signatures only at the full length of the modulus and
 * ECDSA signatures only as fixed-width r || s, so this converts both. What
 * the conversion itself rules out (an RSA signature longer than the
 * modulus, a malformed Ecdsa-Sig-Value) is WGT_E_BAD_SIGNATURE without
 * asking CNG, as in the portable provider.
 */
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <string.h>

#include "wgt/wgt_der.h"
#include "wgt/wgt_os_crypto.h"

/* From ntstatus.h, which conflicts with windows.h. */
#define ST_OK                0L
#define ST_INVALID_SIGNATURE ((NTSTATUS)0xC000A000L)
#define ST_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#define ST_NOT_SUPPORTED     ((NTSTATUS)0xC00000BBL)
#define ST_NOT_FOUND         ((NTSTATUS)0xC0000225L)
#define ST_NO_MEMORY         ((NTSTATUS)0xC0000017L)
#define ST_NO_RESOURCES      ((NTSTATUS)0xC000009AL)

#define RSA_MAX_BYTES 2048u /* CNG's limit is 16384 bits */
#define RSA_MAX_EXP   8u
#define EC_MAX_BYTES  66u   /* P-521 */

typedef struct cng_api {
    NTSTATUS(WINAPI *open)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
    NTSTATUS(WINAPI *create_hash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, PUCHAR,
                                  ULONG, ULONG);
    NTSTATUS(WINAPI *hash_data)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
    NTSTATUS(WINAPI *finish_hash)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
    NTSTATUS(WINAPI *destroy_hash)(BCRYPT_HASH_HANDLE);
    NTSTATUS(WINAPI *import_key)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR,
                                 BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG);
    NTSTATUS(WINAPI *verify)(BCRYPT_KEY_HANDLE, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    NTSTATUS(WINAPI *destroy_key)(BCRYPT_KEY_HANDLE);
} cng_api;

static cng_api g_api;

/* An algorithm provider, opened once; status says why handle is NULL. */
typedef struct cng_alg {
    const wchar_t *id;
    BCRYPT_ALG_HANDLE handle;
    wgt_status status;
} cng_alg;

static cng_alg g_hash_algs[] = {
    { BCRYPT_MD5_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
    { BCRYPT_SHA1_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
    { BCRYPT_SHA256_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
    { BCRYPT_SHA384_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
    { BCRYPT_SHA512_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
};

static cng_alg g_rsa = { BCRYPT_RSA_ALGORITHM, NULL, WGT_E_UNSUPPORTED };

static struct {
    cng_alg alg;
    wgt_curve curve;
    ULONG magic;
    ULONG len; /* of a coordinate */
} g_curves[] = {
    { { BCRYPT_ECDSA_P256_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
      WGT_CURVE_P256, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32 },
    { { BCRYPT_ECDSA_P384_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
      WGT_CURVE_P384, BCRYPT_ECDSA_PUBLIC_P384_MAGIC, 48 },
    { { BCRYPT_ECDSA_P521_ALGORITHM, NULL, WGT_E_UNSUPPORTED },
      WGT_CURVE_P521, BCRYPT_ECDSA_PUBLIC_P521_MAGIC, 66 },
};

/* A status that is not a verdict on a signature. */
static wgt_status nt_status(NTSTATUS st)
{
    switch (st) {
    case ST_OK:
        return WGT_OK;
    case ST_NOT_SUPPORTED:
    case ST_NOT_FOUND:
        return WGT_E_UNSUPPORTED;
    case ST_NO_MEMORY:
    case ST_NO_RESOURCES:
        return WGT_E_NO_MEMORY;
    case ST_INVALID_PARAMETER:
        return WGT_E_INVALID_ARG;
    default:
        return WGT_E_IO;
    }
}

static cng_alg *hash_alg(wgt_hash_alg alg)
{
    switch (alg) {
    case WGT_HASH_MD5:    return &g_hash_algs[0];
    case WGT_HASH_SHA1:   return &g_hash_algs[1];
    case WGT_HASH_SHA256: return &g_hash_algs[2];
    case WGT_HASH_SHA384: return &g_hash_algs[3];
    case WGT_HASH_SHA512: return &g_hash_algs[4];
    case WGT_HASH_NONE:   break;
    }
    return NULL;
}

/* ---- Hashes -------------------------------------------------------------- */

typedef struct cng_state {
    BCRYPT_HASH_HANDLE h;
    ULONG size;
} cng_state;

static wgt_status cng_init(void *ctx, void *state, wgt_hash_alg alg)
{
    cng_state *s = (cng_state *)state;
    const cng_alg *a = hash_alg(alg);

    WGT_UNUSED(ctx);
    if (s == NULL)
        return WGT_E_INVALID_ARG;
    s->h = NULL;
    if (a == NULL)
        return WGT_E_UNSUPPORTED;
    if (a->handle == NULL)
        return a->status;
    s->size = (ULONG)wgt_hash_size(alg);
    return nt_status(g_api.create_hash(a->handle, &s->h, NULL, 0, NULL, 0, 0));
}

static wgt_status cng_update(void *ctx, void *state, const void *data, size_t len)
{
    cng_state *s = (cng_state *)state;
    const uint8_t *p = (const uint8_t *)data;

    WGT_UNUSED(ctx);
    while (len != 0) {
        ULONG n = len > 0x40000000u ? 0x40000000u : (ULONG)len;
        wgt_status st = nt_status(g_api.hash_data(s->h, (PUCHAR)(uintptr_t)p, n, 0));
        if (WGT_FAILED(st))
            return st;
        p += n;
        len -= n;
    }
    return WGT_OK;
}

static void cng_abort(void *ctx, void *state)
{
    cng_state *s = (cng_state *)state;

    WGT_UNUSED(ctx);
    if (s != NULL && s->h != NULL) {
        (void)g_api.destroy_hash(s->h);
        s->h = NULL;
    }
}

static wgt_status cng_final(void *ctx, void *state, uint8_t *digest, size_t len)
{
    cng_state *s = (cng_state *)state;
    wgt_status st = WGT_E_BUFFER_TOO_SMALL;

    if (digest != NULL && len >= s->size)
        st = nt_status(g_api.finish_hash(s->h, digest, s->size, 0));
    cng_abort(ctx, state);
    return st;
}

/* ---- Signatures ---------------------------------------------------------- */

typedef union cng_scratch {
    struct {
        BCRYPT_RSAKEY_BLOB head;
        uint8_t body[RSA_MAX_EXP + RSA_MAX_BYTES];
        uint8_t sig[RSA_MAX_BYTES];
    } rsa;
    struct {
        BCRYPT_ECCKEY_BLOB head;
        uint8_t body[2 * EC_MAX_BYTES];
        uint8_t sig[2 * EC_MAX_BYTES];
    } ec;
    uint64_t align;
} cng_scratch;

/* The outcome of BCryptVerifySignature, where only one status is a verdict. */
static wgt_status verdict(NTSTATUS st)
{
    return st == ST_INVALID_SIGNATURE ? WGT_E_BAD_SIGNATURE : nt_status(st);
}

static wgt_status rsa_verify(cng_scratch *s, const wgt_pubkey *key, const wgt_sig_alg *alg,
                             const uint8_t *digest, size_t dlen, wgt_span sig)
{
    BCRYPT_PKCS1_PADDING_INFO pkcs1;
    BCRYPT_PSS_PADDING_INFO pss;
    BCRYPT_KEY_HANDLE h = NULL;
    const cng_alg *ha = hash_alg(alg->hash);
    ULONG k, elen, flags;
    void *pad;
    NTSTATUS st;

    if (g_rsa.handle == NULL)
        return g_rsa.status;
    if (ha == NULL || key->n.len > RSA_MAX_BYTES || key->e.len > RSA_MAX_EXP)
        return WGT_E_UNSUPPORTED;
    if (key->n.len == 0 || key->e.len == 0)
        return WGT_E_MALFORMED;
    if (sig.len == 0 || sig.len > key->n.len)
        return WGT_E_BAD_SIGNATURE;
    if (alg->scheme == WGT_SIG_RSA_PSS) {
        if (alg->mgf_hash != alg->hash)
            return WGT_E_UNSUPPORTED; /* CNG has one hash for both */
        pss.pszAlgId = ha->id;
        pss.cbSalt = alg->salt_len;
        pad = &pss;
        flags = BCRYPT_PAD_PSS;
    } else {
        pkcs1.pszAlgId = alg->scheme == WGT_SIG_RSA_PKCS1_BARE ? NULL : ha->id;
        pad = &pkcs1;
        flags = BCRYPT_PAD_PKCS1;
    }

    k = (ULONG)key->n.len;
    elen = (ULONG)key->e.len;
    memset(&s->rsa.head, 0, sizeof s->rsa.head);
    s->rsa.head.Magic = BCRYPT_RSAPUBLIC_MAGIC;
    s->rsa.head.BitLength = key->bits;
    s->rsa.head.cbPublicExp = elen;
    s->rsa.head.cbModulus = k;
    memcpy(s->rsa.body, key->e.p, elen);
    memcpy(s->rsa.body + elen, key->n.p, k);
    st = g_api.import_key(g_rsa.handle, NULL, BCRYPT_RSAPUBLIC_BLOB, &h, (PUCHAR)&s->rsa.head,
                          (ULONG)sizeof s->rsa.head + elen + k, 0);
    if (st == ST_INVALID_PARAMETER)
        return WGT_E_UNSUPPORTED; /* a size or exponent CNG does not take */
    if (st != ST_OK)
        return nt_status(st);

    memset(s->rsa.sig, 0, k - sig.len);
    memcpy(s->rsa.sig + (k - sig.len), sig.p, sig.len);
    st = g_api.verify(h, pad, (PUCHAR)(uintptr_t)digest, (ULONG)dlen, s->rsa.sig, k, flags);
    (void)g_api.destroy_key(h);
    /*
     * CNG calls two kinds of bad signature an invalid parameter: a value not
     * below the modulus, and a PSS salt too long for the key. CNG is asked
     * all the same, so that accepting one would show.
     */
    if (st == ST_INVALID_PARAMETER &&
        (memcmp(s->rsa.sig, key->n.p, k) >= 0 ||
         (alg->scheme == WGT_SIG_RSA_PSS &&
          (uint64_t)alg->salt_len + dlen + 2u > ((uint64_t)key->bits + 6u) / 8u)))
        return WGT_E_BAD_SIGNATURE;
    return verdict(st);
}

/* Reads a non-negative INTEGER into out[0..len), big-endian. */
static bool read_scalar(wgt_span *in, uint8_t *out, size_t len)
{
    wgt_der_elem e;
    const uint8_t *p;
    size_t n;

    if (WGT_FAILED(wgt_der_expect(in, WGT_DER_INTEGER, &e)) || e.value.len == 0 ||
        (e.value.p[0] & 0x80u) != 0)
        return false;
    for (p = e.value.p, n = e.value.len; n != 0 && *p == 0; p++)
        n--;
    if (n > len)
        return false;
    memset(out, 0, len - n);
    memcpy(out + (len - n), p, n);
    return true;
}

static wgt_status ec_verify(cng_scratch *s, const wgt_pubkey *key, const uint8_t *digest,
                            size_t dlen, wgt_span sig)
{
    BCRYPT_KEY_HANDLE h = NULL;
    wgt_der_elem seq;
    wgt_span in = sig, body;
    NTSTATUS st;
    ULONG len;
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(g_curves); i++)
        if (g_curves[i].curve == key->curve)
            break;
    if (i == WGT_ARRAY_COUNT(g_curves))
        return WGT_E_UNSUPPORTED;
    if (g_curves[i].alg.handle == NULL)
        return g_curves[i].alg.status;
    len = g_curves[i].len;
    if (key->point.len == 0)
        return WGT_E_MALFORMED;
    if (key->point.p[0] == 0x02 || key->point.p[0] == 0x03)
        return WGT_E_UNSUPPORTED; /* compressed */
    if (key->point.p[0] != 0x04 || key->point.len != 1u + 2u * (size_t)len)
        return WGT_E_MALFORMED;

    s->ec.head.dwMagic = g_curves[i].magic;
    s->ec.head.cbKey = len;
    memcpy(s->ec.body, key->point.p + 1, 2u * (size_t)len);
    st = g_api.import_key(g_curves[i].alg.handle, NULL, BCRYPT_ECCPUBLIC_BLOB, &h,
                          (PUCHAR)&s->ec.head, (ULONG)sizeof s->ec.head + 2u * len, 0);
    if (st == ST_INVALID_PARAMETER)
        return WGT_E_MALFORMED; /* not a point on the curve */
    if (st != ST_OK)
        return nt_status(st);

    if (WGT_FAILED(wgt_der_expect(&in, WGT_DER_SEQUENCE, &seq)) || in.len != 0) {
        (void)g_api.destroy_key(h);
        return WGT_E_BAD_SIGNATURE;
    }
    body = seq.value;
    if (!read_scalar(&body, s->ec.sig, len) || !read_scalar(&body, s->ec.sig + len, len) ||
        body.len != 0) {
        (void)g_api.destroy_key(h);
        return WGT_E_BAD_SIGNATURE;
    }
    st = g_api.verify(h, NULL, (PUCHAR)(uintptr_t)digest, (ULONG)dlen, s->ec.sig, 2u * len, 0);
    (void)g_api.destroy_key(h);
    return verdict(st);
}

static wgt_status cng_verify(void *ctx, void *scratch, const wgt_pubkey *key,
                             const wgt_sig_alg *alg, const uint8_t *digest, size_t digest_len,
                             wgt_span sig)
{
    cng_scratch *s = (cng_scratch *)scratch;

    WGT_UNUSED(ctx);
    if (scratch == NULL || key == NULL || alg == NULL || digest == NULL || digest_len == 0 ||
        digest_len != wgt_hash_size(alg->hash))
        return WGT_E_INVALID_ARG;
    if (key->type == WGT_KEY_RSA &&
        (alg->scheme == WGT_SIG_RSA_PKCS1 || alg->scheme == WGT_SIG_RSA_PKCS1_BARE ||
         alg->scheme == WGT_SIG_RSA_PSS))
        return rsa_verify(s, key, alg, digest, digest_len, sig);
    if (key->type == WGT_KEY_EC && alg->scheme == WGT_SIG_ECDSA)
        return ec_verify(s, key, digest, digest_len, sig);
    return WGT_E_INVALID_ARG; /* scheme does not fit the key */
}

/* ---- Loading ------------------------------------------------------------- */

static const wgt_hash_provider g_cng_hash = {
    NULL, sizeof(cng_state), cng_init, cng_update, cng_final, cng_abort,
};
static const wgt_pubkey_provider g_cng_pubkey = { NULL, sizeof(cng_scratch), cng_verify };

static void open_alg(cng_alg *a)
{
    a->status = nt_status(g_api.open(&a->handle, a->id, NULL, 0));
    if (WGT_FAILED(a->status))
        a->handle = NULL;
}

/* GetProcAddress, through the generic type that any function pointer casts to. */
typedef void (*any_fn)(void);

static any_fn find(HMODULE m, const char *name, bool *ok)
{
    any_fn f = (any_fn)GetProcAddress(m, name);
    if (f == NULL)
        *ok = false;
    return f;
}

static wgt_status load(void)
{
    static const wchar_t k_name[] = L"\\bcrypt.dll";
    wchar_t path[MAX_PATH + WGT_ARRAY_COUNT(k_name)];
    HMODULE m;
    UINT n;
    size_t i;
    bool ok = true;

    n = GetSystemDirectoryW(path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return WGT_E_IO;
    memcpy(path + n, k_name, sizeof k_name);
    m = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (m == NULL)
        return WGT_E_NOT_FOUND;
    g_api.open = (NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG))find(
        m, "BCryptOpenAlgorithmProvider", &ok);
    g_api.create_hash = (NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG,
                                            PUCHAR, ULONG, ULONG))find(m, "BCryptCreateHash", &ok);
    g_api.hash_data = (NTSTATUS(WINAPI *)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG))find(
        m, "BCryptHashData", &ok);
    g_api.finish_hash = (NTSTATUS(WINAPI *)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG))find(
        m, "BCryptFinishHash", &ok);
    g_api.destroy_hash = (NTSTATUS(WINAPI *)(BCRYPT_HASH_HANDLE))find(m, "BCryptDestroyHash", &ok);
    g_api.import_key = (NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR,
                                           BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG))find(
        m, "BCryptImportKeyPair", &ok);
    g_api.verify = (NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE, VOID *, PUCHAR, ULONG, PUCHAR, ULONG,
                                       ULONG))find(m, "BCryptVerifySignature", &ok);
    g_api.destroy_key = (NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE))find(m, "BCryptDestroyKey", &ok);
    if (!ok)
        return WGT_E_NOT_FOUND;
    for (i = 0; i < WGT_ARRAY_COUNT(g_hash_algs); i++)
        open_alg(&g_hash_algs[i]);
    open_alg(&g_rsa);
    for (i = 0; i < WGT_ARRAY_COUNT(g_curves); i++)
        open_alg(&g_curves[i].alg);
    return WGT_OK;
}

wgt_status wgt_os_crypto_open(wgt_os_crypto *out)
{
    static bool done;
    static wgt_status status;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    if (!done) {
        status = load();
        done = true;
    }
    out->hash = WGT_SUCCEEDED(status) ? &g_cng_hash : NULL;
    out->pubkey = WGT_SUCCEEDED(status) ? &g_cng_pubkey : NULL;
    out->name = "cng";
    return status;
}
