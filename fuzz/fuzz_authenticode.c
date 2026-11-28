/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_authenticode.c - libFuzzer target for PE layout, DER, and the
 * Authenticode signature parser.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    wgt_mem_reader m;
    wgt_pe_image pe;
    wgt_authenticode ac;
    wgt_status st;

    wgt_mem_reader_init(&m, wgt_span_make(data, size));
    st = wgt_pe_parse(&m.reader, &pe);
    if (st == WGT_OK && pe.cert_size != 0 && pe.cert_off == 0)
        WGT_FUZZ_TRAP();

    st = wgt_authenticode_check(&m.reader, &g_heap, wgt_soft_hash_provider(),
                                wgt_soft_pubkey_provider(), &ac);
    if (g_live != 0)
        WGT_FUZZ_TRAP(); /* every allocation released, on every path */
    if ((ac.flags & ~(uint32_t)WGT_AC_SIGNED) && !(ac.flags & WGT_AC_SIGNED))
        WGT_FUZZ_TRAP();
    if (((ac.flags & WGT_AC_SIGNER_OK) != 0) != (ac.signer_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if (((ac.flags & WGT_AC_CHAIN_OK) != 0) != (ac.chain_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if ((ac.flags & WGT_AC_ROOT_INCLUDED) && !(ac.flags & WGT_AC_CHAIN_OK))
        WGT_FUZZ_TRAP();
    if ((ac.flags & WGT_AC_CHAIN_OK) && (ac.chain_len == 0 || ac.chain_len > ac.certs))
        WGT_FUZZ_TRAP();
    if (ac.signer_name_len > WGT_AC_NAME_MAX || ac.root_name_len > WGT_AC_NAME_MAX)
        WGT_FUZZ_TRAP();
    if (ac.flags & WGT_AC_DIGEST_OK) {
        if (st != WGT_OK && st != WGT_E_UNSUPPORTED)
            WGT_FUZZ_TRAP();
        if (ac.digest_len == 0 || ac.digest_len != wgt_hash_size(ac.digest_alg) ||
            memcmp(ac.file_digest, ac.signed_digest, ac.digest_len) != 0)
            WGT_FUZZ_TRAP();
    }
    return 0;
}
