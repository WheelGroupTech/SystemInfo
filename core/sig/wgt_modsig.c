/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_modsig.c - signatures appended to Linux kernel modules.
 *
 * References: the kernel's kernel/module/signing.c (module_sig_check,
 * mod_verify_sig), kernel/module_signature.c (mod_check_sig),
 * include/uapi/linux/module_signature.h, and scripts/sign-file.c. The
 * PKCS#7 rules are in wgt_sig_check_kernel.
 */
#include "wgt/wgt_modsig.h"
#include "wgt/wgt_checked.h"
#include "wgt/wgt_x509.h"
#include "wgt_sig_int.h"

#define READ_CHUNK (64u * 1024u)
#define TRAILER_LEN (WGT_MODSIG_INFO_LEN + WGT_MODSIG_MARKER_LEN)

#define CHECK(expr)                                                            \
    do {                                                                       \
        wgt_status check_st_ = (expr);                                         \
        if (WGT_FAILED(check_st_))                                             \
            return check_st_;                                                  \
    } while (0)

/* Hashes the module through the reader for wgt_sig_check_kernel. */
typedef struct mod_hasher {
    const wgt_reader *r;
    const wgt_hash_provider *hp;
    const wgt_alloc *a;
    uint64_t base;
    uint64_t len;
} mod_hasher;

static wgt_status hash_module(void *ctx, wgt_hash_alg alg, uint8_t *out)
{
    const mod_hasher *h = (const mod_hasher *)ctx;
    const wgt_hash_provider *hp = h->hp;
    uint64_t off = h->base, len = h->len;
    wgt_status st;
    uint8_t *buf;
    void *state;
    size_t n;

    buf = (uint8_t *)wgt_alloc_bytes(h->a, READ_CHUNK);
    state = wgt_alloc_bytes(h->a, hp->state_size);
    if (buf == NULL || state == NULL) {
        st = WGT_E_NO_MEMORY;
    } else {
        st = hp->init_fn(hp->ctx, state, alg);
        if (WGT_SUCCEEDED(st)) {
            while (WGT_SUCCEEDED(st) && len != 0) {
                n = len < READ_CHUNK ? (size_t)len : READ_CHUNK;
                st = wgt_reader_read_exact(h->r, off, buf, n);
                if (WGT_SUCCEEDED(st))
                    st = hp->update_fn(hp->ctx, state, buf, n);
                off += n;
                len -= n;
            }
            if (WGT_SUCCEEDED(st))
                st = hp->final_fn(hp->ctx, state, out, WGT_HASH_MAX_SIZE);
            else
                hp->abort_fn(hp->ctx, state);
        }
    }
    if (state != NULL)
        wgt_free_bytes(h->a, state, hp->state_size);
    if (buf != NULL)
        wgt_free_bytes(h->a, buf, READ_CHUNK);
    return st;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Copies what the SignerInfo names the signer by into out. */
static void note_signer_id(const wgt_sig_kernel *k, wgt_modsig *out)
{
    size_t n = k->sid_id.len < WGT_MODSIG_KEY_ID_MAX ? k->sid_id.len : WGT_MODSIG_KEY_ID_MAX;

    if (n != 0)
        wgt_memcpy(out->key_id, k->sid_id.p, n);
    out->key_id_len = (uint32_t)n;
    if (k->sid_skid)
        out->flags |= WGT_MS_SKID;
    else if (k->sid_issuer.len != 0 &&
             WGT_FAILED(wgt_x509_display_name(k->sid_issuer, out->issuer, WGT_AC_NAME_MAX,
                                              &out->issuer_len)))
        out->issuer_len = 0;
}

/*
 * module_signature: algo, hash, id_type, signer_len, key_id_len, __pad[3]
 * (bytes), then sig_len (big-endian). mod_check_sig wants id_type PKCS#7,
 * every other field but sig_len zero, and sig_len below what precedes the
 * structure.
 */
static wgt_status check_info(const uint8_t *info, uint64_t before, wgt_modsig *out)
{
    size_t i;
    bool zero = true;

    out->id_type = info[2];
    out->sig_len = be32(info + 8);
    for (i = 0; i < 8; i++)
        if (i != 2 && info[i] != 0)
            zero = false;
    if (out->id_type != WGT_MODSIG_ID_PKCS7)
        return WGT_E_UNSUPPORTED; /* ENOPKG */
    if ((uint64_t)out->sig_len >= before)
        return WGT_E_MALFORMED; /* EBADMSG */
    if (zero)
        out->flags |= WGT_MS_INFO_OK;
    out->module_len = before - out->sig_len;
    return out->sig_len > WGT_MODSIG_MAX_SIG ? WGT_E_UNSUPPORTED : WGT_OK;
}

static wgt_status check(const wgt_reader *r, uint64_t base, uint64_t size, const wgt_alloc *a,
                        const wgt_ac_params *p, const wgt_span *keys, size_t key_count,
                        wgt_modsig *out)
{
    static const char marker[] = WGT_MODSIG_MARKER;
    uint8_t tail[TRAILER_LEN];
    wgt_sig_kernel k;
    mod_hasher h;
    uint8_t *sig;
    wgt_status st;

    if (size < TRAILER_LEN)
        return WGT_OK;
    CHECK(wgt_reader_read_exact(r, base + size - TRAILER_LEN, tail, TRAILER_LEN));
    if (wgt_memcmp(tail + WGT_MODSIG_INFO_LEN, marker, WGT_MODSIG_MARKER_LEN) != 0)
        return WGT_OK;
    out->flags |= WGT_MS_SIGNED;
    CHECK(check_info(tail, size - TRAILER_LEN, out));

    sig = (uint8_t *)wgt_alloc_bytes(a, out->sig_len ? out->sig_len : 1u);
    if (sig == NULL)
        return WGT_E_NO_MEMORY;
    st = wgt_reader_read_exact(r, base + out->module_len, sig, out->sig_len);
    if (WGT_SUCCEEDED(st)) {
        h.r = r;
        h.hp = p->hash;
        h.a = a;
        h.base = base;
        h.len = out->module_len;
        wgt_memset(&k, 0, sizeof k);
        k.keys = keys;
        k.key_count = key_count;
        k.digest_fn = hash_module;
        k.ctx = &h;
        st = wgt_sig_check_kernel(a, p, wgt_span_make(sig, out->sig_len), &k, &out->sig);
        note_signer_id(&k, out);
        out->key_index = k.key_index;
        if (k.authattrs)
            out->flags |= WGT_MS_AUTHATTRS;
        if (k.alg_ok)
            out->flags |= WGT_MS_ALG_OK;
        if (WGT_SUCCEEDED(st) && (out->flags & (WGT_MS_INFO_OK | WGT_MS_ALG_OK)) ==
                                     (WGT_MS_INFO_OK | WGT_MS_ALG_OK) &&
            !k.authattrs && (out->sig.signer.flags & WGT_AC_S_TRUSTED))
            out->flags |= WGT_MS_VERIFIED;
    }
    wgt_free_bytes(a, sig, out->sig_len ? out->sig_len : 1u);
    return st;
}

wgt_status wgt_modsig_check(const wgt_reader *r, uint64_t base, uint64_t size,
                            const wgt_alloc *a, const wgt_ac_params *p, const wgt_span *keys,
                            size_t key_count, wgt_modsig *out)
{
    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    out->key_index = -1;
    /* Until a SignedData is checked, there is no signer. */
    out->sig.status = out->sig.ts.status = WGT_E_NOT_FOUND;
    out->sig.signer.status = out->sig.signer.chain_status = WGT_E_NOT_FOUND;
    out->sig.signer.time_status = out->sig.signer.trust_status = WGT_E_NOT_FOUND;
    out->sig.signer.rev_reason = WGT_CRL_REASON_NONE;
    if (r == NULL || !wgt_sig_params_ok(a, p) || (keys == NULL && key_count != 0) ||
        base > r->size || size > r->size - base)
        return WGT_E_INVALID_ARG;
    out->status = check(r, base, size, a, p, keys, key_count, out);
    return out->status;
}
