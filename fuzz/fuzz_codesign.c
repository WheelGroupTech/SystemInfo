/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_codesign.c - libFuzzer target for Mach-O load commands and Apple
 * code signatures: the SuperBlob, CodeDirectories, page and slot hashes,
 * the hash-agility attributes, and the CMS signer with its chain and
 * timestamp.
 *
 * Seeds: fuzz/corpus/codesign (thin and universal images from
 * tests/data/make-fixtures.ps1). A universal file is checked slice by
 * slice, anything else as one image. Every certificate-shaped piece of the
 * input becomes a trust anchor.
 */
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"

#include "wgt/wgt_codesign.h"
#include "wgt/wgt_detect.h"
#include "wgt/wgt_macho.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"

#define MAX_CERTS  16u
#define MAX_SLICES 4u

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

static void check_signer(const wgt_ac_signer *r)
{
    if (((r->flags & WGT_AC_S_TRUSTED) != 0) != (r->trust_status == WGT_OK))
        WGT_FUZZ_TRAP();
    if ((r->flags & WGT_AC_S_TRUSTED) && !(r->flags & WGT_AC_S_CHAIN_OK))
        WGT_FUZZ_TRAP();
    if (r->name_len > WGT_AC_NAME_MAX || r->root_name_len > WGT_AC_NAME_MAX ||
        r->expired_name_len > WGT_AC_NAME_MAX)
        WGT_FUZZ_TRAP();
}

static void check_macho(const wgt_macho *m, uint64_t size)
{
    if (m->bits != 32 && m->bits != 64)
        WGT_FUZZ_TRAP();
    if ((m->flags & WGT_MACHO_F_SIGNED) && (uint64_t)m->sig_off + m->sig_size > size)
        WGT_FUZZ_TRAP();
    if ((m->flags & WGT_MACHO_F_INFO_PLIST) &&
        (m->info_off > size || m->info_size > size - m->info_off))
        WGT_FUZZ_TRAP();
    if ((m->flags & WGT_MACHO_F_SIG_OUTSIDE_LINKEDIT) &&
        (m->flags & (WGT_MACHO_F_SIGNED | WGT_MACHO_F_LINKEDIT)) !=
            (WGT_MACHO_F_SIGNED | WGT_MACHO_F_LINKEDIT))
        WGT_FUZZ_TRAP();
}

static void check_cs(const wgt_codesign *cs, wgt_status st)
{
    const uint32_t needs_cms = WGT_CS_AGILITY_OK | WGT_CS_AGILITY_V1 | WGT_CS_AGILITY_V2 |
                               WGT_CS_EXPIRY_OK | WGT_CS_TEAM_DIFFERS;

    if (g_live != 0)
        WGT_FUZZ_TRAP(); /* every allocation released, on every path */
    if (cs->sig_size != 0 && st != cs->status)
        WGT_FUZZ_TRAP();
    if (cs->cd_count > WGT_CS_MAX_CDS || cs->ident_len > WGT_CS_ID_MAX ||
        cs->team_len > WGT_CS_TEAM_MAX || cs->signer_team_len > WGT_CS_TEAM_MAX ||
        cs->cdhash_len > WGT_HASH_MAX_SIZE || cs->hash_size > WGT_HASH_MAX_SIZE)
        WGT_FUZZ_TRAP();
    if (!(cs->flags & WGT_CS_SIGNED) && cs->flags != 0)
        WGT_FUZZ_TRAP();
    if ((cs->flags & WGT_CS_PAGES_OK) && cs->page_status != WGT_OK)
        WGT_FUZZ_TRAP();
    if ((cs->bad_slots & ~cs->slots) != 0 || (cs->slots & 1u) != 0)
        WGT_FUZZ_TRAP();
    if ((cs->flags & WGT_CS_SLOTS_OK) && cs->bad_slots != 0)
        WGT_FUZZ_TRAP();
    if ((cs->flags & WGT_CS_INFO_EMBEDDED) && !(cs->slots & 2u))
        WGT_FUZZ_TRAP();
    if ((cs->flags & WGT_CS_ADHOC) && (cs->sig.status != WGT_E_NOT_FOUND || cs->sig.signers != 0))
        WGT_FUZZ_TRAP();
    if ((cs->flags & needs_cms) && (!(cs->flags & WGT_CS_HAS_CMS) || (cs->flags & WGT_CS_ADHOC)))
        WGT_FUZZ_TRAP();
    if ((cs->flags & WGT_CS_AGILITY_OK) && cs->sig.status != WGT_OK)
        WGT_FUZZ_TRAP();
    if ((cs->flags & WGT_CS_EXPIRY_OK) &&
        (cs->sig.signer.time_status != WGT_E_EXPIRED || (cs->sig.flags & WGT_AC_TIME_FROM_TS) ||
         (cs->cd_flags & WGT_CS_CD_FORCE_EXPIRATION)))
        WGT_FUZZ_TRAP();
    if (cs->sig.signers == 0)
        return;
    check_signer(&cs->sig.signer);
    check_signer(&cs->sig.ts.tsa);
    if ((cs->sig.flags & WGT_AC_TIME_FROM_TS) && !(cs->sig.ts.flags & WGT_AC_TS_VERIFIED))
        WGT_FUZZ_TRAP();
}

static void check_image(const wgt_reader *r, uint64_t base, uint64_t size, const wgt_ac_params *p)
{
    static wgt_codesign cs;
    wgt_macho m;
    wgt_status st;

    st = wgt_macho_parse(r, base, size, &g_heap, &m);
    if (g_live != 0)
        WGT_FUZZ_TRAP();
    if (st == WGT_OK)
        check_macho(&m, size);
    st = wgt_codesign_check(r, base, size, &g_heap, p, &cs);
    check_cs(&cs, st);
}

static size_t find_sequences(const uint8_t *data, size_t size, wgt_span *out)
{
    size_t i, k = 0;

    for (i = 0; i + 4 <= size && k < MAX_CERTS; i++) {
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
    static wgt_trust_list list;
    wgt_span certs[MAX_CERTS], subjects[MAX_CERTS];
    wgt_detect_result d;
    wgt_mem_reader mr;
    wgt_fat_slice s;
    wgt_ac_params p;
    uint32_t i;
    size_t k;

    wgt_mem_reader_init(&mr, wgt_span_make(data, size));
    k = find_sequences(data, size, certs);
    wgt_trust_list_init(&list, certs, subjects, k, NULL);
    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = 1798761600; /* 2027-01-01 */
    p.trust = &list.store;

    if (wgt_detect(&mr.reader, &d) != WGT_OK)
        return 0;
    if (d.format != WGT_FMT_MACHO_FAT) {
        check_image(&mr.reader, 0, size, &p);
        return 0;
    }
    for (i = 0; i < d.subtype && i < MAX_SLICES; i++) {
        if (wgt_fat_slice_get(&mr.reader, i, &s) != WGT_OK)
            break;
        if (s.flags & WGT_DF_TRUNCATED)
            continue;
        check_image(&mr.reader, s.offset, s.size, &p);
    }
    return 0;
}
