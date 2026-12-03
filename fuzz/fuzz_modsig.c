/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_modsig.c - libFuzzer target for signatures appended to Linux
 * kernel modules: the trailer, the SignedData, and the kernel's way of
 * finding the key that vouches for the signer.
 *
 * Seeds: fuzz/corpus/modsig (modules from tests/data/make-fixtures.ps1,
 * each carrying its key inside the module body). Every certificate-shaped
 * piece of the input becomes a key.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_modsig.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

#define MAX_KEYS 16u

static size_t g_live;

static void *fz_alloc(void *ctx, size_t size)
{
    void *p;
    (void)ctx;
    p = malloc(size);
    if (p != NULL)
        g_live++;
    return p;
}

static void fz_free(void *ctx, void *ptr, size_t size)
{
    (void)ctx;
    (void)size;
    if (ptr != NULL) {
        g_live--;
        free(ptr);
    }
}

static const wgt_alloc g_heap = { NULL, fz_alloc, fz_free };

static void check_ms(const wgt_modsig *ms, wgt_status st, size_t size, size_t nkeys)
{
    const uint32_t all = WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK | WGT_MS_AUTHATTRS |
                         WGT_MS_SKID | WGT_MS_VERIFIED;
    const uint32_t needed = WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK;
    const wgt_ac_signer *r = &ms->sig.signer;
    bool trusted = (r->flags & WGT_AC_S_TRUSTED) != 0;

    if (g_live != 0 || st != ms->status || (ms->flags & ~all) != 0)
        WGT_FUZZ_TRAP();
    if (!(ms->flags & WGT_MS_SIGNED) && (ms->flags != 0 || st != WGT_OK))
        WGT_FUZZ_TRAP();
    if ((ms->flags & WGT_MS_VERIFIED) &&
        ((ms->flags & needed) != needed || (ms->flags & WGT_MS_AUTHATTRS) || !trusted ||
         st != WGT_OK))
        WGT_FUZZ_TRAP();
    if (st == WGT_OK && (ms->flags & WGT_MS_SIGNED) &&
        (ms->module_len == 0 ||
         ms->module_len + ms->sig_len + WGT_MODSIG_INFO_LEN + WGT_MODSIG_MARKER_LEN != size))
        WGT_FUZZ_TRAP();
    if (ms->key_id_len > WGT_MODSIG_KEY_ID_MAX || ms->issuer_len > WGT_AC_NAME_MAX ||
        ((ms->flags & WGT_MS_SKID) && ms->issuer_len != 0))
        WGT_FUZZ_TRAP();
    if (ms->key_index < -1 || ms->key_index >= (int32_t)nkeys ||
        (ms->key_index >= 0) != trusted)
        WGT_FUZZ_TRAP();
    if (trusted != (r->trust_status == WGT_OK) ||
        (trusted && (!(r->flags & WGT_AC_S_CHAIN_OK) || r->chain_len == 0)))
        WGT_FUZZ_TRAP();
    if (st == WGT_OK && (ms->flags & WGT_MS_SIGNED) && !(ms->flags & WGT_MS_AUTHATTRS) &&
        !(ms->sig.flags & WGT_AC_CONTENT_OK))
        WGT_FUZZ_TRAP();
    if (r->name_len > WGT_AC_NAME_MAX || r->root_name_len > WGT_AC_NAME_MAX ||
        r->expired_name_len > WGT_AC_NAME_MAX)
        WGT_FUZZ_TRAP();
}

static size_t find_sequences(const uint8_t *data, size_t size, wgt_span *out)
{
    size_t i, k = 0;

    for (i = 0; i + 4 <= size && k < MAX_KEYS; i++) {
        size_t len;
        if (data[i] != 0x30 || data[i + 1] != 0x82)
            continue;
        len = 4u + ((size_t)data[i + 2] << 8 | data[i + 3]);
        if (len <= size - i)
            out[k++] = wgt_span_make(data + i, len);
    }
    return k;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static wgt_modsig ms;
    wgt_span keys[MAX_KEYS];
    wgt_mem_reader mr;
    wgt_ac_params p;
    wgt_status st;
    size_t k;

    wgt_mem_reader_init(&mr, wgt_span_make(data, size));
    k = find_sequences(data, size, keys);
    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = 1798761600; /* 2027-01-01 */
    st = wgt_modsig_check(&mr.reader, 0, size, &g_heap, &p, keys, k, &ms);
    check_ms(&ms, st, size, k);
    return 0;
}
