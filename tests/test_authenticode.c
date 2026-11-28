/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for PE layout and Authenticode over a hand-built PE32+ image with a
 * hand-built PKCS#7 SignedData. The signature value itself is a dummy:
 * only the image hash and messageDigest are checked at this stage.
 */
#include <string.h>

#include "wgt_test.h"

#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_soft_hash.h"

/* Image layout. */
#define IMG_PE       0x80u
#define IMG_OPT      (IMG_PE + 24u)
#define IMG_CHECKSUM (IMG_OPT + 64u)
#define IMG_SECDIR   (IMG_OPT + 112u + 4u * 8u)
#define IMG_SECTIONS (IMG_OPT + 0xF0u)
#define IMG_RAW      0x400u
#define IMG_RAW_SIZE 0x200u
#define IMG_CERT     (IMG_RAW + IMG_RAW_SIZE)
#define IMG_CAP      4096u

static const uint8_t oid_signed_data[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
static const uint8_t oid_spc_indirect[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04 };
static const uint8_t oid_spc_pe_image[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F };
static const uint8_t oid_nested[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01 };
static const uint8_t oid_content_type[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03 };
static const uint8_t oid_message_digest[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04 };
static const uint8_t oid_rsa[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const uint8_t oid_sha256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };

/* ---- Builders ---------------------------------------------------------- */

typedef struct dbuf {
    uint8_t b[1024];
    size_t n;
} dbuf;

static void put(dbuf *o, const void *p, size_t n)
{
    WGT_CHECK(o->n + n <= sizeof o->b);
    if (o->n + n > sizeof o->b)
        return;
    if (n != 0)
        memcpy(o->b + o->n, p, n);
    o->n += n;
}

static void tlv_raw(dbuf *o, uint8_t tag, const void *p, size_t n)
{
    uint8_t h[4];
    size_t k = 0;

    h[k++] = tag;
    if (n < 0x80) {
        h[k++] = (uint8_t)n;
    } else if (n < 0x100) {
        h[k++] = 0x81;
        h[k++] = (uint8_t)n;
    } else {
        h[k++] = 0x82;
        h[k++] = (uint8_t)(n >> 8);
        h[k++] = (uint8_t)n;
    }
    put(o, h, k);
    put(o, p, n);
}

static void tlv(dbuf *o, uint8_t tag, const dbuf *v)
{
    tlv_raw(o, tag, v->b, v->n);
}

static void alg_id(dbuf *o, const uint8_t *oid, size_t n)
{
    dbuf t;
    t.n = 0;
    tlv_raw(&t, 0x06, oid, n);
    tlv_raw(&t, 0x05, NULL, 0);
    tlv(o, 0x30, &t);
}

static void put16le(uint8_t *b, size_t off, uint32_t v)
{
    b[off] = (uint8_t)v;
    b[off + 1] = (uint8_t)(v >> 8);
}

static void put32le(uint8_t *b, size_t off, uint32_t v)
{
    put16le(b, off, v & 0xFFFFu);
    put16le(b, off + 2, v >> 16);
}

static void sha256(const void *p, size_t n, uint8_t out[32])
{
    WGT_CHECK(wgt_hash_span(wgt_soft_hash_provider(), &wgt_test_heap, WGT_HASH_SHA256,
                            wgt_span_make(p, n), out, 32) == WGT_OK);
}

/* PKCS#7 ContentInfo for an image hash, with a dummy signature value. */
static void build_pkcs7(dbuf *ci, const uint8_t digest[32])
{
    dbuf spc, t, u, attrs, signer, sd;
    uint8_t md[32];

    /* SpcIndirectDataContent; messageDigest covers its contents octets. */
    spc.n = 0;
    t.n = 0;
    tlv_raw(&t, 0x06, oid_spc_pe_image, sizeof oid_spc_pe_image);
    tlv_raw(&t, 0x30, NULL, 0);
    tlv(&spc, 0x30, &t);
    t.n = 0;
    alg_id(&t, oid_sha256, sizeof oid_sha256);
    tlv_raw(&t, 0x04, digest, 32);
    tlv(&spc, 0x30, &t);
    sha256(spc.b, spc.n, md);

    attrs.n = 0;
    t.n = 0;
    tlv_raw(&t, 0x06, oid_content_type, sizeof oid_content_type);
    u.n = 0;
    tlv_raw(&u, 0x06, oid_spc_indirect, sizeof oid_spc_indirect);
    tlv(&t, 0x31, &u);
    tlv(&attrs, 0x30, &t);
    t.n = 0;
    tlv_raw(&t, 0x06, oid_message_digest, sizeof oid_message_digest);
    u.n = 0;
    tlv_raw(&u, 0x04, md, sizeof md);
    tlv(&t, 0x31, &u);
    tlv(&attrs, 0x30, &t);

    signer.n = 0;
    tlv_raw(&signer, 0x02, "\x01", 1);
    t.n = 0;
    tlv_raw(&t, 0x30, NULL, 0);   /* issuer Name */
    tlv_raw(&t, 0x02, "\x01", 1); /* serialNumber */
    tlv(&signer, 0x30, &t);
    alg_id(&signer, oid_sha256, sizeof oid_sha256);
    tlv(&signer, 0xA0, &attrs);
    alg_id(&signer, oid_rsa, sizeof oid_rsa);
    tlv_raw(&signer, 0x04, "sig", 3);
    t.n = 0; /* unsignedAttrs: two nested signatures (empty ContentInfos) */
    tlv_raw(&t, 0x06, oid_nested, sizeof oid_nested);
    u.n = 0;
    tlv_raw(&u, 0x30, NULL, 0);
    tlv_raw(&u, 0x30, NULL, 0);
    tlv(&t, 0x31, &u);
    u.n = 0;
    tlv(&u, 0x30, &t);
    tlv(&signer, 0xA1, &u);

    sd.n = 0;
    tlv_raw(&sd, 0x02, "\x01", 1);
    t.n = 0;
    alg_id(&t, oid_sha256, sizeof oid_sha256);
    tlv(&sd, 0x31, &t);
    t.n = 0;
    tlv_raw(&t, 0x06, oid_spc_indirect, sizeof oid_spc_indirect);
    u.n = 0;
    tlv(&u, 0x30, &spc);
    tlv(&t, 0xA0, &u);
    tlv(&sd, 0x30, &t);
    t.n = 0;
    tlv_raw(&t, 0x30, NULL, 0); /* a placeholder certificate */
    tlv(&sd, 0xA0, &t);
    t.n = 0;
    tlv(&t, 0x30, &signer);
    tlv(&sd, 0x31, &t);

    t.n = 0;
    tlv_raw(&t, 0x06, oid_signed_data, sizeof oid_signed_data);
    u.n = 0;
    tlv(&u, 0x30, &sd);
    tlv(&t, 0xA0, &u);
    ci->n = 0;
    tlv(ci, 0x30, &t);
}

/*
 * Builds a PE32+ image with one section and, when signed, a certificate
 * table of one WIN_CERTIFICATE. Returns the image length.
 */
static size_t build_image(uint8_t *img, bool signed_image, uint16_t cert_type)
{
    uint8_t tmp[IMG_CERT], digest[32];
    size_t i, n = 0, cert_len, total;
    dbuf ci;

    memset(img, 0, IMG_CAP);
    img[0] = 'M';
    img[1] = 'Z';
    put32le(img, 0x3C, IMG_PE);
    memcpy(img + IMG_PE, "PE\0\0", 4);
    put16le(img, IMG_PE + 4, 0x8664);
    put16le(img, IMG_PE + 6, 1);       /* NumberOfSections */
    put16le(img, IMG_PE + 20, 0xF0);   /* SizeOfOptionalHeader */
    put16le(img, IMG_PE + 22, 0x0022); /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE */
    put16le(img, IMG_OPT, 0x20B);
    put32le(img, IMG_OPT + 60, IMG_RAW); /* SizeOfHeaders */
    put32le(img, IMG_CHECKSUM, 0x1234);
    put16le(img, IMG_OPT + 68, 3);       /* console */
    put32le(img, IMG_OPT + 108, 16);     /* NumberOfRvaAndSizes */
    memcpy(img + IMG_SECTIONS, ".text", 5);
    put32le(img, IMG_SECTIONS + 8, IMG_RAW_SIZE);  /* VirtualSize */
    put32le(img, IMG_SECTIONS + 12, 0x1000);       /* VirtualAddress */
    put32le(img, IMG_SECTIONS + 16, IMG_RAW_SIZE); /* SizeOfRawData */
    put32le(img, IMG_SECTIONS + 20, IMG_RAW);      /* PointerToRawData */
    for (i = 0; i < IMG_RAW_SIZE; i++)
        img[IMG_RAW + i] = (uint8_t)(i * 7 + 1);
    if (!signed_image)
        return IMG_CERT;

    /* The image hash leaves out CheckSum and the certificate directory entry. */
    memcpy(tmp + n, img, IMG_CHECKSUM);
    n += IMG_CHECKSUM;
    memcpy(tmp + n, img + IMG_CHECKSUM + 4, IMG_SECDIR - IMG_CHECKSUM - 4);
    n += IMG_SECDIR - IMG_CHECKSUM - 4;
    memcpy(tmp + n, img + IMG_SECDIR + 8, IMG_CERT - IMG_SECDIR - 8);
    n += IMG_CERT - IMG_SECDIR - 8;
    sha256(tmp, n, digest);

    build_pkcs7(&ci, digest);
    cert_len = 8 + ci.n;
    total = (cert_len + 7) & ~(size_t)7;
    WGT_CHECK(IMG_CERT + total <= IMG_CAP);
    put32le(img, IMG_CERT, (uint32_t)cert_len);
    put16le(img, IMG_CERT + 4, 0x0200);
    put16le(img, IMG_CERT + 6, cert_type);
    memcpy(img + IMG_CERT + 8, ci.b, ci.n);
    put32le(img, IMG_SECDIR, IMG_CERT);
    put32le(img, IMG_SECDIR + 4, (uint32_t)total);
    return IMG_CERT + total;
}

static wgt_status check(const uint8_t *img, size_t n, wgt_authenticode *ac)
{
    wgt_mem_reader m;
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    return wgt_authenticode_check(&m.reader, &wgt_test_heap, wgt_soft_hash_provider(), ac);
}

/* ---- Tests ------------------------------------------------------------- */

static void test_pe_layout(uint8_t *img)
{
    wgt_mem_reader m;
    wgt_pe_image pe;
    size_t n = build_image(img, true, 2);

    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    WGT_CHECK(wgt_pe_parse(&m.reader, &pe) == WGT_OK);
    WGT_CHECK_EQ(pe.lfanew, IMG_PE);
    WGT_CHECK_EQ(pe.machine, 0x8664);
    WGT_CHECK_EQ(pe.nsections, 1);
    WGT_CHECK_EQ(pe.opt_magic, 0x20B);
    WGT_CHECK_EQ(pe.size_of_headers, IMG_RAW);
    WGT_CHECK_EQ(pe.checksum, 0x1234);
    WGT_CHECK_EQ(pe.checksum_off, IMG_CHECKSUM);
    WGT_CHECK_EQ(pe.nrva, 16);
    WGT_CHECK_EQ(pe.secdir_off, IMG_SECDIR);
    WGT_CHECK_EQ(pe.cert_off, IMG_CERT);
    WGT_CHECK_EQ(pe.cert_size, n - IMG_CERT);
    WGT_CHECK_EQ(pe.sections_end, IMG_CERT);
    WGT_CHECK_EQ(pe.flags, 0);

    /* Not PE, or cut off. */
    wgt_mem_reader_init(&m, wgt_span_make(img + 1, n - 1));
    WGT_CHECK(wgt_pe_parse(&m.reader, &pe) == WGT_E_INVALID_ARG);
    wgt_mem_reader_init(&m, wgt_span_make(img, 0x40));
    WGT_CHECK(wgt_pe_parse(&m.reader, &pe) == WGT_E_INVALID_ARG);
    wgt_mem_reader_init(&m, wgt_span_make(img, IMG_PE + 100));
    WGT_CHECK(wgt_pe_parse(&m.reader, &pe) == WGT_E_TRUNCATED);
    put16le(img, IMG_OPT, 0x107); /* ROM image */
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    WGT_CHECK(wgt_pe_parse(&m.reader, &pe) == WGT_E_UNSUPPORTED);
    WGT_CHECK(wgt_pe_parse(&m.reader, NULL) == WGT_E_INVALID_ARG);

    /* A section running past the end of the file. */
    n = build_image(img, false, 2);
    put32le(img, IMG_SECTIONS + 16, IMG_RAW_SIZE * 2);
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    WGT_CHECK(wgt_pe_parse(&m.reader, &pe) == WGT_OK);
    WGT_CHECK(pe.flags & WGT_PE_F_SECT_PAST_END);
}

static void test_signed(uint8_t *img)
{
    wgt_authenticode ac;
    size_t n = build_image(img, true, 2);
    const uint32_t all = WGT_AC_SIGNED | WGT_AC_DIGEST_OK | WGT_AC_CONTENT_OK;

    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, all);
    WGT_CHECK_EQ(ac.pe_flags, 0);
    WGT_CHECK_EQ(ac.entries, 1);
    WGT_CHECK_EQ(ac.signers, 1);
    WGT_CHECK_EQ(ac.nested, 2);
    WGT_CHECK_EQ(ac.digest_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(ac.signer_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(ac.digest_len, 32);
    WGT_CHECK(memcmp(ac.file_digest, ac.signed_digest, 32) == 0);

    /* CheckSum is outside the hash. */
    put32le(img, IMG_CHECKSUM, 0xDEADBEEF);
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, all);

    /* A changed byte in a section or the headers breaks only the image hash. */
    img[IMG_RAW + 0x100] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED | WGT_AC_CONTENT_OK);
    WGT_CHECK(memcmp(ac.file_digest, ac.signed_digest, 32) != 0);
    img[IMG_RAW + 0x100] ^= 1;
    img[IMG_PE + 22] ^= 0x20; /* Characteristics */
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED | WGT_AC_CONTENT_OK);
    img[IMG_PE + 22] ^= 0x20;

    /* Changing the signed hash breaks both checks. */
    {
        size_t i, at = 0;
        for (i = IMG_CERT; i + 32 <= n; i++)
            if (memcmp(img + i, ac.signed_digest, 32) == 0)
                at = i;
        WGT_CHECK(at != 0);
        img[at] ^= 1;
        WGT_CHECK(check(img, n, &ac) == WGT_OK);
        WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED);
        img[at] ^= 1;
    }

    /* Data after the certificate table is reported but not hashed. */
    img[n] = 0xCC;
    WGT_CHECK(check(img, n + 1, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, all);
    WGT_CHECK(ac.pe_flags & WGT_PE_F_CERT_NOT_END);

    /* A certificate table cut off by the end of the file. */
    WGT_CHECK(check(img, n - 8, &ac) == WGT_E_MALFORMED);
    WGT_CHECK(ac.pe_flags & WGT_PE_F_CERT_RANGE);

    /* A bad WIN_CERTIFICATE length. */
    put32le(img, IMG_CERT, 4);
    WGT_CHECK(check(img, n, &ac) == WGT_E_MALFORMED);
    put32le(img, IMG_CERT, (uint32_t)(n - IMG_CERT + 1));
    WGT_CHECK(check(img, n, &ac) == WGT_E_MALFORMED);

    /* A damaged ContentInfo. */
    n = build_image(img, true, 2);
    img[IMG_CERT + 8] = 0x31;
    WGT_CHECK(check(img, n, &ac) == WGT_E_MALFORMED);
    WGT_CHECK_EQ(ac.flags, 0);

    /* Certificate types other than PKCS_SIGNED_DATA. */
    n = build_image(img, true, 1);
    WGT_CHECK(check(img, n, &ac) == WGT_E_UNSUPPORTED);
}

void test_authenticode(void)
{
    static uint8_t img[IMG_CAP];
    wgt_authenticode ac;
    size_t n;

    test_pe_layout(img);
    test_signed(img);

    /* Unsigned image: no error, no flags. */
    n = build_image(img, false, 2);
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, 0);
    WGT_CHECK_EQ(ac.entries, 0);

    /* Not a PE image, and bad arguments. */
    WGT_CHECK(check((const uint8_t *)"#!/bin/sh\n", 10, &ac) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_authenticode_check(NULL, &wgt_test_heap, wgt_soft_hash_provider(), &ac) ==
              WGT_E_INVALID_ARG);
    WGT_CHECK(check(img, n, NULL) == WGT_E_INVALID_ARG);

    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}
