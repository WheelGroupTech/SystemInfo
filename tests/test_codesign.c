/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for Mach-O load commands and Apple code signatures, against
 * images built by tests/data/make-fixtures.ps1 (which codesign --verify
 * accepts, apart from the timestamped ones: macOS wants an Apple
 * time-stamping authority).
 */
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_codesign.h"
#include "wgt/wgt_detect.h"
#include "wgt/wgt_macho.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_trust.h"

#define T_AFTER_TS (FX_TS_TIME + 86400LL)
#define T_EXPIRED  (FX_MAC_LEAF_NOT_AFTER + 86400LL)

static const char k_ident[] = "org.systeminfo.test";

static uint8_t g_buf[sizeof k_macho_signed];

typedef struct cs_env {
    wgt_span certs[1], subjects[1];
    wgt_trust_list trust;
    wgt_ac_params p;
} cs_env;

static void env_init(cs_env *e, int64_t now)
{
    size_t bad;

    e->certs[0] = wgt_span_make(k_cert_root, sizeof k_cert_root);
    wgt_trust_list_init(&e->trust, e->certs, e->subjects, 1, &bad);
    memset(&e->p, 0, sizeof e->p);
    e->p.hash = wgt_soft_hash_provider();
    e->p.pubkey = wgt_soft_pubkey_provider();
    e->p.have_now = true;
    e->p.now = now;
    e->p.trust = &e->trust.store;
}

static wgt_status check(const cs_env *e, const uint8_t *img, size_t n, wgt_codesign *out)
{
    wgt_mem_reader m;

    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    return wgt_codesign_check(&m.reader, 0, n, &wgt_test_heap, &e->p, out);
}

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* The offset in the image (FX_MACHO_CODE_LIMIT, where the signature
   starts) of the SuperBlob entry of the given slot; 0 when it is absent. */
static size_t blob_off(const uint8_t *img, size_t n, uint32_t slot)
{
    const uint8_t *sb = img + FX_MACHO_CODE_LIMIT;
    uint32_t i, count = be32(sb + 8);

    for (i = 0; i < count && FX_MACHO_CODE_LIMIT + 20 + 8u * i <= n; i++)
        if (be32(sb + 12 + 8 * i) == slot)
            return FX_MACHO_CODE_LIMIT + be32(sb + 16 + 8 * i);
    return 0;
}

static void test_macho(void)
{
    static const uint8_t be32_empty[28] = { 0xFE, 0xED, 0xFA, 0xCE, 0, 0, 0, 7, 0, 0, 0, 3,
                                            0, 0, 0, 2 };
    wgt_mem_reader m;
    wgt_macho h;
    size_t n = sizeof k_macho_signed;

    wgt_mem_reader_init(&m, wgt_span_make(k_macho_signed, n));
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_OK);
    WGT_CHECK_EQ(h.bits, 64);
    WGT_CHECK_EQ(h.endian, WGT_ENDIAN_LITTLE);
    WGT_CHECK_EQ(h.cputype, 0x01000007u);
    WGT_CHECK_EQ(h.cpusubtype, 3);
    WGT_CHECK_EQ(h.filetype, 2);
    WGT_CHECK_EQ(h.ncmds, 3);
    WGT_CHECK_EQ(h.flags, WGT_MACHO_F_SIGNED | WGT_MACHO_F_INFO_PLIST | WGT_MACHO_F_TEXT |
                              WGT_MACHO_F_LINKEDIT);
    WGT_CHECK_EQ(h.sig_off, FX_MACHO_CODE_LIMIT);
    WGT_CHECK_EQ(h.sig_size, n - FX_MACHO_CODE_LIMIT);
    WGT_CHECK_EQ(h.text_off, 0);
    WGT_CHECK_EQ(h.text_size, 0x2000);
    WGT_CHECK_EQ(h.linkedit_off, 0x2000);
    WGT_CHECK_EQ(h.info_off, 0x1100);
    WGT_CHECK(h.info_size > 0 && memcmp(k_macho_signed + 0x1100, "<?xml", 5) == 0);

    /* A big-endian 32-bit header without load commands. */
    wgt_mem_reader_init(&m, wgt_span_make(be32_empty, sizeof be32_empty));
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, sizeof be32_empty, &wgt_test_heap, &h) == WGT_OK);
    WGT_CHECK_EQ(h.bits, 32);
    WGT_CHECK_EQ(h.endian, WGT_ENDIAN_BIG);
    WGT_CHECK_EQ(h.cputype, 7);
    WGT_CHECK_EQ(h.filetype, 2);
    WGT_CHECK_EQ(h.flags, 0);

    /* Not Mach-O, and too short to be. */
    memset(g_buf, 0, 64);
    wgt_mem_reader_init(&m, wgt_span_make(g_buf, 64));
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, 64, &wgt_test_heap, &h) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, 16, &wgt_test_heap, &h) == WGT_E_INVALID_ARG);
    /* Past the reader's end. */
    WGT_CHECK(wgt_macho_parse(&m.reader, 32, 64, &wgt_test_heap, &h) == WGT_E_TRUNCATED);

    /* Load commands past the image, and over the limit. */
    memcpy(g_buf, k_macho_signed, n);
    wgt_mem_reader_init(&m, wgt_span_make(g_buf, n));
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, 200, &wgt_test_heap, &h) == WGT_E_TRUNCATED);
    put_le32(g_buf + 20, WGT_MACHO_MAX_CMDS + 4);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_UNSUPPORTED);

    /* More commands than the area holds. */
    memcpy(g_buf, k_macho_signed, n);
    put_le32(g_buf + 16, 4);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_MALFORMED);

    /* A command size that is not a multiple of 4, or runs past the area. */
    memcpy(g_buf, k_macho_signed, n);
    put_le32(g_buf + 32 + 4, 230);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_MALFORMED);
    put_le32(g_buf + 32 + 4, 1024);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_MALFORMED);

    /* A 32-bit segment in a 64-bit image. */
    memcpy(g_buf, k_macho_signed, n);
    put_le32(g_buf + 32, 0x1);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_MALFORMED);

    /* The signature (the last command, at 32 + 232 + 72) past the image;
       then a second LC_CODE_SIGNATURE in place of __LINKEDIT. */
    memcpy(g_buf, k_macho_signed, n);
    put_le32(g_buf + 32 + 232 + 72 + 12, (uint32_t)n);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_MALFORMED);
    memcpy(g_buf, k_macho_signed, n);
    put_le32(g_buf + 32 + 232, 0x1D);
    put_le32(g_buf + 32 + 232 + 8, FX_MACHO_CODE_LIMIT);
    put_le32(g_buf + 32 + 232 + 12, 16);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_E_MALFORMED);

    /* The signature outside __LINKEDIT: shrink the segment. */
    memcpy(g_buf, k_macho_signed, n);
    put_le32(g_buf + 32 + 232 + 48, 0x100);
    WGT_CHECK(wgt_macho_parse(&m.reader, 0, n, &wgt_test_heap, &h) == WGT_OK);
    WGT_CHECK(h.flags & WGT_MACHO_F_SIG_OUTSIDE_LINKEDIT);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_signed(void)
{
    static wgt_codesign cs;
    const uint32_t ok = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID | WGT_AC_S_EKU |
                        WGT_AC_S_TRUSTED;
    const size_t team_len = sizeof FX_MACHO_TEAM - 1;
    cs_env e;

    env_init(&e, T_AFTER_TS);
    WGT_CHECK(check(&e, k_macho_signed, sizeof k_macho_signed, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.status, WGT_OK);
    WGT_CHECK_EQ(cs.flags, WGT_CS_SIGNED | WGT_CS_PAGES_OK | WGT_CS_SLOTS_OK | WGT_CS_HAS_CMS |
                               WGT_CS_AGILITY_OK | WGT_CS_AGILITY_V1 | WGT_CS_AGILITY_V2 |
                               WGT_CS_INFO_EMBEDDED);
    WGT_CHECK_EQ(cs.sig_off, FX_MACHO_CODE_LIMIT);
    WGT_CHECK_EQ(cs.cd_count, 2);
    WGT_CHECK_EQ(cs.cd_types[0], WGT_CS_HASH_SHA1);
    WGT_CHECK_EQ(cs.cd_types[1], WGT_CS_HASH_SHA256);
    WGT_CHECK_EQ(cs.cd_slot, 0x1000);
    WGT_CHECK_EQ(cs.cd_version, 0x20400);
    WGT_CHECK_EQ(cs.cd_flags, WGT_CS_CD_RUNTIME);
    WGT_CHECK_EQ(cs.hash_type, WGT_CS_HASH_SHA256);
    WGT_CHECK_EQ(cs.hash_size, 32);
    WGT_CHECK_EQ(cs.page_shift, 12);
    WGT_CHECK_EQ(cs.code_slots, 3);
    WGT_CHECK_EQ(cs.special_slots, 5);
    WGT_CHECK_EQ(cs.code_limit, FX_MACHO_CODE_LIMIT);
    WGT_CHECK_EQ(cs.exec_seg_flags, 1);
    WGT_CHECK_EQ(cs.runtime, 0);
    WGT_CHECK_EQ(cs.cdhash_len, 32);
    WGT_CHECK(memcmp(cs.cdhash, k_macho_signed_cdhash, 32) == 0);
    WGT_CHECK(cs.ident_len == sizeof k_ident - 1 && memcmp(cs.ident, k_ident, cs.ident_len) == 0);
    WGT_CHECK(cs.team_len == team_len && memcmp(cs.team, FX_MACHO_TEAM, team_len) == 0);
    WGT_CHECK(cs.signer_team_len == team_len &&
              memcmp(cs.signer_team, FX_MACHO_TEAM, team_len) == 0);
    WGT_CHECK_EQ(cs.slots, 1u << 1 | 1u << 2 | 1u << 5);
    WGT_CHECK_EQ(cs.bad_slots, 0);
    WGT_CHECK_EQ(cs.page_status, WGT_OK);

    WGT_CHECK_EQ(cs.sig.status, WGT_OK);
    WGT_CHECK_EQ(cs.sig.flags, WGT_AC_CONTENT_OK | WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(cs.sig.signer.flags & ok, ok);
    WGT_CHECK_EQ(cs.sig.signer_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(cs.sig.signer.chain_len, 3);
    WGT_CHECK_EQ(cs.sig.ts.kind, WGT_AC_TS_RFC3161);
    WGT_CHECK(cs.sig.ts.flags & WGT_AC_TS_VERIFIED);
    WGT_CHECK_EQ(cs.sig.ts.time, FX_TS_TIME);

    /* Long after the leaf expired: still valid at the timestamp. */
    e.p.now = T_EXPIRED;
    WGT_CHECK(check(&e, k_macho_signed, sizeof k_macho_signed, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.sig.signer.flags & ok, ok);
    WGT_CHECK(!(cs.flags & WGT_CS_EXPIRY_OK));

    /* Without a trust store or public-key provider. */
    e.p.now = T_AFTER_TS;
    e.p.trust = NULL;
    WGT_CHECK(check(&e, k_macho_signed, sizeof k_macho_signed, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.sig.signer.trust_status, WGT_E_UNSUPPORTED);
    e.p.pubkey = NULL;
    WGT_CHECK(check(&e, k_macho_signed, sizeof k_macho_signed, &cs) == WGT_OK);
    WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
    WGT_CHECK_EQ(cs.sig.signer.status, WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_tampered(void)
{
    static wgt_codesign cs;
    const size_t n = sizeof k_macho_signed;
    size_t off;
    cs_env e;

    env_init(&e, T_AFTER_TS);

    /* Code in the second page. */
    memcpy(g_buf, k_macho_signed, n);
    g_buf[0x1010] ^= 1;
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
    WGT_CHECK(!(cs.flags & WGT_CS_PAGES_OK));
    WGT_CHECK_EQ(cs.page_status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(cs.bad_page, 1);
    WGT_CHECK(cs.flags & WGT_CS_SLOTS_OK);
    WGT_CHECK(cs.sig.flags & WGT_AC_CONTENT_OK);

    /* The last, partial page (__LINKEDIT before the signature). */
    memcpy(g_buf, k_macho_signed, n);
    g_buf[FX_MACHO_CODE_LIMIT - 1] ^= 1;
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.page_status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(cs.bad_page, 2);

    /* The embedded Info.plist: its page and slot 1. */
    memcpy(g_buf, k_macho_signed, n);
    g_buf[0x1100 + 10] ^= 1;
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.bad_page, 1);
    WGT_CHECK(!(cs.flags & WGT_CS_SLOTS_OK));
    WGT_CHECK_EQ(cs.bad_slots, 1u << 1);

    /* The entitlements blob. */
    memcpy(g_buf, k_macho_signed, n);
    off = blob_off(g_buf, n, 5);
    WGT_CHECK(off != 0 && be32(g_buf + off) == 0xFADE7171u);
    if (off != 0) {
        g_buf[off + 20] ^= 1;
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
        WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
        WGT_CHECK_EQ(cs.bad_slots, 1u << 5);
    }

    /* The requirements blob: a count it does not have. */
    memcpy(g_buf, k_macho_signed, n);
    off = blob_off(g_buf, n, 2);
    WGT_CHECK(off != 0 && be32(g_buf + off) == 0xFADE0C01u);
    if (off != 0) {
        g_buf[off + 11] = 1; /* count of requirements */
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
        WGT_CHECK_EQ(cs.bad_slots, 1u << 2);
    }

    /* The entitlements blob moved to a slot the CodeDirectory does not
       cover: slot 5 is filled but its component is missing. */
    memcpy(g_buf, k_macho_signed, n);
    for (off = 0; off < be32(g_buf + FX_MACHO_CODE_LIMIT + 8); off++) {
        uint8_t *t = g_buf + FX_MACHO_CODE_LIMIT + 12 + 8 * off;
        if (be32(t) == 5)
            t[3] = 6;
    }
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.bad_slots, 1u << 5);

    /* A team identifier other than the signer's. */
    memcpy(g_buf, k_macho_signed, n);
    off = blob_off(g_buf, n, 0x1000);
    if (off != 0) {
        g_buf[off + be32(g_buf + off + 48)] ^= 0x20;
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
        WGT_CHECK(cs.flags & WGT_CS_TEAM_DIFFERS);
        WGT_CHECK(cs.signer_team_len == sizeof FX_MACHO_TEAM - 1);
    }

    /* The SHA-256 CodeDirectory's identifier: its cdhash no longer matches
       the signed attributes, though the pages still match it. */
    memcpy(g_buf, k_macho_signed, n);
    off = blob_off(g_buf, n, 0x1000);
    WGT_CHECK(off != 0 && be32(g_buf + off) == 0xFADE0C02u);
    if (off != 0) {
        g_buf[off + be32(g_buf + off + 20)] ^= 0x20;
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
        WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
        WGT_CHECK(cs.flags & WGT_CS_AGILITY_V1);
        WGT_CHECK(!(cs.flags & WGT_CS_AGILITY_OK));
        WGT_CHECK(cs.sig.flags & WGT_AC_CONTENT_OK);
    }

    /* The SHA-1 CodeDirectory, which the CMS signs. */
    memcpy(g_buf, k_macho_signed, n);
    off = blob_off(g_buf, n, 0);
    WGT_CHECK(off != 0 && be32(g_buf + off) == 0xFADE0C02u);
    if (off != 0) {
        g_buf[off + be32(g_buf + off + 20)] ^= 0x20;
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
        WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
        WGT_CHECK(!(cs.sig.flags & WGT_AC_CONTENT_OK));
        WGT_CHECK(!(cs.flags & WGT_CS_AGILITY_OK));
    }

    /* A damaged SuperBlob and CodeDirectory. */
    memcpy(g_buf, k_macho_signed, n);
    g_buf[FX_MACHO_CODE_LIMIT] ^= 1;
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_E_MALFORMED);
    WGT_CHECK_EQ(cs.status, WGT_E_MALFORMED);
    WGT_CHECK(!(cs.flags & WGT_CS_SIGNED));
    memcpy(g_buf, k_macho_signed, n);
    off = blob_off(g_buf, n, 0x1000);
    if (off != 0) {
        g_buf[off + 7] ^= 4; /* length */
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_E_MALFORMED);
        memcpy(g_buf, k_macho_signed, n);
        /* An alternate of a hash type not known is passed over, as macOS
           passes it over, but the signed cdhashes no longer match. */
        g_buf[off + 37] = 9;
        WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
        WGT_CHECK_EQ(cs.cd_count, 2);
        WGT_CHECK_EQ(cs.cd_types[1], 9);
        WGT_CHECK_EQ(cs.cd_slot, 0);
        WGT_CHECK_EQ(cs.hash_type, WGT_CS_HASH_SHA1);
        WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
        WGT_CHECK(!(cs.flags & WGT_CS_AGILITY_OK));
    }

    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_agility_and_expiry(void)
{
    static wgt_codesign cs;
    wgt_mem_reader m;
    wgt_fat_slice s0, s1;
    cs_env e;

    env_init(&e, T_AFTER_TS);

    /* The SET attribute misstates the SHA-256 cdhash. */
    WGT_CHECK(check(&e, k_macho_agility_bad, sizeof k_macho_agility_bad, &cs) == WGT_OK);
    WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
    WGT_CHECK(cs.flags & WGT_CS_AGILITY_V2);
    WGT_CHECK(!(cs.flags & WGT_CS_AGILITY_OK));
    WGT_CHECK(cs.sig.flags & WGT_AC_CONTENT_OK);

    /* No timestamp, CS_FORCE_EXPIRATION: valid now, expired later. */
    WGT_CHECK(check(&e, k_macho_expires, sizeof k_macho_expires, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.cd_count, 1);
    WGT_CHECK_EQ(cs.cd_slot, 0);
    WGT_CHECK_EQ(cs.cd_flags, WGT_CS_CD_FORCE_EXPIRATION);
    WGT_CHECK_EQ(cs.flags & (WGT_CS_AGILITY_OK | WGT_CS_AGILITY_V1 | WGT_CS_AGILITY_V2),
                 WGT_CS_AGILITY_OK | WGT_CS_AGILITY_V1 | WGT_CS_AGILITY_V2);
    WGT_CHECK_EQ(cs.sig.ts.status, WGT_E_NOT_FOUND);
    WGT_CHECK(cs.sig.signer.flags & WGT_AC_S_VALID);
    e.p.now = T_EXPIRED;
    WGT_CHECK(check(&e, k_macho_expires, sizeof k_macho_expires, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.sig.signer.time_status, WGT_E_EXPIRED);
    WGT_CHECK(!(cs.flags & WGT_CS_EXPIRY_OK));

    /* The universal file's slices lack the flag, so macOS takes them. */
    wgt_mem_reader_init(&m, wgt_span_make(k_macho_fat, sizeof k_macho_fat));
    WGT_CHECK(wgt_fat_slice_get(&m.reader, 0, &s0) == WGT_OK);
    WGT_CHECK(wgt_fat_slice_get(&m.reader, 1, &s1) == WGT_OK);
    WGT_CHECK_EQ(s0.offset, FX_MACHO_FAT_OFF0);
    WGT_CHECK_EQ(s0.size, FX_MACHO_FAT_SIZE0);
    WGT_CHECK_EQ(s1.offset, FX_MACHO_FAT_OFF1);
    WGT_CHECK_EQ(s1.size, FX_MACHO_FAT_SIZE1);
    WGT_CHECK(wgt_codesign_check(&m.reader, s0.offset, s0.size, &wgt_test_heap, &e.p, &cs) ==
              WGT_OK);
    WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
    WGT_CHECK(cs.flags & WGT_CS_SLOTS_OK);
    WGT_CHECK_EQ(cs.sig.signer.time_status, WGT_E_EXPIRED);
    WGT_CHECK(cs.flags & WGT_CS_EXPIRY_OK);
    WGT_CHECK(wgt_codesign_check(&m.reader, s1.offset, s1.size, &wgt_test_heap, &e.p, &cs) ==
              WGT_OK);
    WGT_CHECK(cs.flags & WGT_CS_PAGES_OK);
    WGT_CHECK(cs.flags & WGT_CS_EXPIRY_OK);
    WGT_CHECK(cs.sig.flags & WGT_AC_CONTENT_OK);
    /* The whole file is not one image. */
    WGT_CHECK(wgt_codesign_check(&m.reader, 0, sizeof k_macho_fat, &wgt_test_heap, &e.p, &cs) ==
              WGT_E_INVALID_ARG);
    /* Within its validity period no allowance is needed. */
    e.p.now = T_AFTER_TS;
    WGT_CHECK(wgt_codesign_check(&m.reader, s1.offset, s1.size, &wgt_test_heap, &e.p, &cs) ==
              WGT_OK);
    WGT_CHECK(!(cs.flags & WGT_CS_EXPIRY_OK));
    WGT_CHECK(cs.sig.signer.flags & WGT_AC_S_TRUSTED);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_adhoc(void)
{
    static wgt_codesign cs;
    const size_t n = sizeof k_macho_adhoc;
    cs_env e;

    env_init(&e, T_AFTER_TS);
    WGT_CHECK(check(&e, k_macho_adhoc, n, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.flags, WGT_CS_SIGNED | WGT_CS_ADHOC | WGT_CS_PAGES_OK | WGT_CS_SLOTS_OK |
                               WGT_CS_INFO_EMBEDDED);
    WGT_CHECK_EQ(cs.cd_flags, WGT_CS_CD_ADHOC);
    WGT_CHECK_EQ(cs.team_len, 0);
    WGT_CHECK_EQ(cs.cdhash_len, 32);
    WGT_CHECK_EQ(cs.sig.status, WGT_E_NOT_FOUND);

    /* Ad hoc pages are still checked. */
    memcpy(g_buf, k_macho_adhoc, n);
    g_buf[0x80] ^= 1;
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.page_status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(cs.bad_page, 0);

    /* Unsigned: no LC_CODE_SIGNATURE (ncmds 2 drops it). */
    memcpy(g_buf, k_macho_adhoc, n);
    put_le32(g_buf + 16, 2);
    WGT_CHECK(check(&e, g_buf, n, &cs) == WGT_OK);
    WGT_CHECK_EQ(cs.flags, 0);
    WGT_CHECK_EQ(cs.sig.status, WGT_E_NOT_FOUND);

    /* Cut short of the code limit: the signature no longer fits. */
    WGT_CHECK(check(&e, k_macho_adhoc, FX_MACHO_CODE_LIMIT - 0x100, &cs) == WGT_E_MALFORMED);

    WGT_CHECK_EQ(wgt_codesign_hash_alg(WGT_CS_HASH_SHA1), WGT_HASH_SHA1);
    WGT_CHECK_EQ(wgt_codesign_hash_alg(WGT_CS_HASH_SHA256_TRUNCATED), WGT_HASH_SHA256);
    WGT_CHECK_EQ(wgt_codesign_hash_alg(WGT_CS_HASH_SHA384), WGT_HASH_SHA384);
    WGT_CHECK_EQ(wgt_codesign_hash_alg(5), WGT_HASH_NONE);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

void test_codesign(void)
{
    test_macho();
    test_signed();
    test_tampered();
    test_agility_and_expiry();
    test_adhoc();
}
