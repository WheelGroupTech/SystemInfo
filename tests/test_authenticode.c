/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for PE layout and Authenticode. A hand-built PE32+ image with a
 * hand-built PKCS#7 SignedData (dummy signature, no certificates) covers
 * the image hash and the certificate table; images signed by signtool
 * (tests/data/make-fixtures.ps1) cover the signer and the chain.
 */
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"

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

#define T_2100 4102444800LL /* 2100-01-01, after every test certificate expires */

/* Checks img with both providers and trust (may be NULL); validity at now when have_now. */
static wgt_status check_trust(const uint8_t *img, size_t n, wgt_authenticode *ac, bool have_now,
                              int64_t now, const wgt_trust_store *trust)
{
    wgt_mem_reader m;
    wgt_ac_params p;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = have_now;
    p.now = now;
    p.trust = trust;
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    return wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, ac);
}

static wgt_status check_at(const uint8_t *img, size_t n, wgt_authenticode *ac, bool have_now,
                           int64_t now)
{
    return check_trust(img, n, ac, have_now, now, NULL);
}

static wgt_status check(const uint8_t *img, size_t n, wgt_authenticode *ac)
{
    return check_at(img, n, ac, false, 0);
}

/* Offset of the last occurrence of pat in p[0..n), or 0. */
static size_t find_last(const uint8_t *p, size_t n, const void *pat, size_t len)
{
    size_t i, at = 0;
    for (i = 0; i + len <= n; i++)
        if (memcmp(p + i, pat, len) == 0)
            at = i;
    return at;
}

/* Offset of the first occurrence of pat in p[0..n), or n. */
static size_t find_first(const uint8_t *p, size_t n, const void *pat, size_t len)
{
    size_t i;
    for (i = 0; i + len <= n; i++)
        if (memcmp(p + i, pat, len) == 0)
            return i;
    return n;
}

static bool name_is(const char *buf, size_t len, const char *want)
{
    return len == strlen(want) && memcmp(buf, want, len) == 0;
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
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0];
    size_t n = build_image(img, true, 2);
    const uint32_t all = WGT_AC_DIGEST_OK | WGT_AC_CONTENT_OK;

    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(ac.pe_flags, 0);
    WGT_CHECK_EQ(ac.entries, 1);
    WGT_CHECK_EQ(g->signers, 1);
    WGT_CHECK_EQ(g->certs, 1);                        /* a placeholder, not a certificate */
    WGT_CHECK_EQ(g->signer.status, WGT_E_NOT_FOUND); /* so the signer is not found */
    WGT_CHECK_EQ(g->signer.chain_status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(g->ts.kind, WGT_AC_TS_NONE);
    WGT_CHECK_EQ(g->ts.status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(g->digest_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(g->signer_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(g->digest_len, 32);
    WGT_CHECK(memcmp(g->file_digest, g->signed_digest, 32) == 0);

    /* Two nested signatures, both empty ContentInfos that do not parse. */
    WGT_CHECK_EQ(ac.nested, 2);
    WGT_CHECK_EQ(ac.count, 3);
    WGT_CHECK(WGT_FAILED(ac.sig[1].status) && WGT_FAILED(ac.sig[2].status));
    WGT_CHECK_EQ(ac.sig[1].signers, 0);
    WGT_CHECK_EQ(ac.sig[1].flags, 0);

    /* CheckSum is outside the hash. */
    put32le(img, IMG_CHECKSUM, 0xDEADBEEF);
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);

    /* A changed byte in a section or the headers breaks only the image hash. */
    img[IMG_RAW + 0x100] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, WGT_AC_CONTENT_OK);
    WGT_CHECK(memcmp(g->file_digest, g->signed_digest, 32) != 0);
    img[IMG_RAW + 0x100] ^= 1;
    img[IMG_PE + 22] ^= 0x20; /* Characteristics */
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, WGT_AC_CONTENT_OK);
    img[IMG_PE + 22] ^= 0x20;

    /* Changing the signed hash breaks both checks. */
    {
        size_t at = find_last(img, n, g->signed_digest, 32);
        WGT_CHECK(at > IMG_CERT);
        img[at] ^= 1;
        WGT_CHECK(check(img, n, &ac) == WGT_OK);
        WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED);
        WGT_CHECK_EQ(g->flags, 0);
        img[at] ^= 1;
    }

    /* Data after the certificate table is reported but not hashed. */
    img[n] = 0xCC;
    WGT_CHECK(check(img, n + 1, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK(ac.pe_flags & WGT_PE_F_CERT_NOT_END);

    /* A certificate table cut off by the end of the file. */
    WGT_CHECK(check(img, n - 8, &ac) == WGT_E_MALFORMED);
    WGT_CHECK(ac.pe_flags & WGT_PE_F_CERT_RANGE);
    WGT_CHECK_EQ(ac.count, 0);

    /* A bad WIN_CERTIFICATE length. */
    put32le(img, IMG_CERT, 4);
    WGT_CHECK(check(img, n, &ac) == WGT_E_MALFORMED);
    put32le(img, IMG_CERT, (uint32_t)(n - IMG_CERT + 1));
    WGT_CHECK(check(img, n, &ac) == WGT_E_MALFORMED);

    /* A damaged ContentInfo: counted, but not signed. */
    n = build_image(img, true, 2);
    img[IMG_CERT + 8] = 0x31;
    WGT_CHECK(check(img, n, &ac) == WGT_E_MALFORMED);
    WGT_CHECK_EQ(ac.flags, 0);
    WGT_CHECK_EQ(ac.count, 1);
    WGT_CHECK_EQ(g->status, WGT_E_MALFORMED);

    /* Certificate types other than PKCS_SIGNED_DATA. */
    n = build_image(img, true, 1);
    WGT_CHECK(check(img, n, &ac) == WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(ac.count, 0);
}

/* signtool: RSA-2048 leaf <- RSA-3072 intermediate <- RSA-4096 root (not embedded). */
static void test_rsa_chain(void)
{
    static uint8_t img[sizeof k_pe_rsa_chain];
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0];
    const wgt_ac_signer *r = &g->signer;
    const uint32_t all = WGT_AC_DIGEST_OK | WGT_AC_CONTENT_OK;
    const uint32_t s_all = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_EKU;
    wgt_mem_reader m;
    wgt_ac_params p;
    size_t n = sizeof img, at;

    memcpy(img, k_pe_rsa_chain, n);
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED);
    WGT_CHECK_EQ(ac.count, 1);
    WGT_CHECK_EQ(ac.nested, 0);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(g->digest_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(r->flags, s_all);
    WGT_CHECK_EQ(r->status, WGT_OK);
    WGT_CHECK_EQ(r->chain_status, WGT_OK);
    WGT_CHECK_EQ(r->time_status, WGT_E_UNSUPPORTED); /* no timestamp, no "now" */
    WGT_CHECK_EQ(g->certs, 2);
    WGT_CHECK_EQ(r->chain_len, 2);
    WGT_CHECK_EQ(r->key, WGT_KEY_RSA);
    WGT_CHECK_EQ(r->key_bits, 2048);
    WGT_CHECK(name_is(r->name, r->name_len, "SystemInfo T\xC3\xABst Signer"));
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test Root"));
    WGT_CHECK_EQ(g->ts.kind, WGT_AC_TS_NONE);

    /* Without a timestamp, validity is judged at "now". */
    WGT_CHECK(check_at(img, n, &ac, true, FX_TS_TIME) == WGT_OK);
    WGT_CHECK_EQ(r->flags, s_all | WGT_AC_S_VALID);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(r->flags, s_all);
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED);
    WGT_CHECK(check_at(img, n, &ac, true, 0) == WGT_OK); /* not yet valid */
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED);

    /* Without a public-key provider only the hashes are checked. */
    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(r->flags, 0);
    WGT_CHECK_EQ(r->status, WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(r->chain_status, WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(g->certs, 2);

    /* The signer's signature: the last 256-byte OCTET STRING in the file. */
    at = find_last(img, n, "\x04\x82\x01\x00", 4);
    WGT_CHECK(at > IMG_CERT);
    img[at + 100] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(r->flags, s_all & ~WGT_AC_S_SIG_OK);
    WGT_CHECK_EQ(r->status, WGT_E_BAD_SIGNATURE);
    img[at + 100] ^= 1;

    /*
     * The intermediate's signature (by the RSA-4096 root): 512 bytes plus
     * the unused-bits octet. The root is not embedded, so nothing here can
     * check it; that is left to whoever supplies the trusted root.
     */
    at = find_last(img, n, "\x03\x82\x02\x01\x00", 5);
    WGT_CHECK(at > IMG_CERT);
    img[at + 100] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->flags, s_all);
    WGT_CHECK_EQ(r->chain_len, 2);
    img[at + 100] ^= 1;

    /* The leaf's signature (by the RSA-3072 intermediate): the first link fails. */
    at = find_last(img, n, "\x03\x82\x01\x81\x00", 5);
    WGT_CHECK(at > IMG_CERT);
    img[at + 100] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->flags, s_all & ~WGT_AC_S_CHAIN_OK);
    WGT_CHECK_EQ(r->chain_status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(r->chain_len, 1);
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test Intermediate"));
    img[at + 100] ^= 1;

    /* The messageDigest attribute: signed content and signer signature both break. */
    at = find_last(img, n, "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x04\x31\x22\x04\x20", 13);
    WGT_CHECK(at > IMG_CERT);
    img[at + 13] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, WGT_AC_DIGEST_OK);
    WGT_CHECK_EQ(r->flags, s_all & ~WGT_AC_S_SIG_OK);
    img[at + 13] ^= 1;

    /* An image byte: only the image hash breaks. */
    img[0x410] ^= 1;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(r->flags, s_all);
    img[0x410] ^= 1;

    /* The signer's serial number: no certificate matches the signer. */
    at = find_last(img, n, "\x02\x03\x10\x00\x02", 5);
    WGT_CHECK(at > IMG_CERT);
    img[at + 4] = 9;
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(r->flags, 0);
    WGT_CHECK_EQ(r->status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(r->name_len, 0);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* signtool with a self-signed ECDSA P-256 leaf. */
static void test_ec_leaf(void)
{
    static uint8_t img[sizeof k_pe_ec_leaf];
    static wgt_authenticode ac;
    const wgt_ac_signer *r = &ac.sig[0].signer;
    const uint32_t ok = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_ROOT_INCLUDED | WGT_AC_S_EKU;
    size_t i;

    WGT_CHECK(check(k_pe_ec_leaf, sizeof k_pe_ec_leaf, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.sig[0].flags, WGT_AC_DIGEST_OK | WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(r->flags, ok);
    WGT_CHECK_EQ(r->status, WGT_OK);

    /* The signer's signature is the last thing in the certificate table. */
    memcpy(img, k_pe_ec_leaf, sizeof img);
    i = sizeof img;
    while (i != 0 && img[i - 1] == 0)
        i--; /* the table is padded to 8 bytes */
    WGT_CHECK(i > 10);
    img[i - 2] ^= 1;
    WGT_CHECK(check(img, sizeof img, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(r->flags, ok & ~WGT_AC_S_SIG_OK);
    WGT_CHECK(check(k_pe_ec_leaf, sizeof k_pe_ec_leaf, &ac) == WGT_OK);
    WGT_CHECK_EQ(r->key, WGT_KEY_EC);
    WGT_CHECK_EQ(r->key_bits, 256);
    WGT_CHECK_EQ(ac.sig[0].certs, 1);
    WGT_CHECK_EQ(r->chain_len, 1);
    WGT_CHECK(name_is(r->name, r->name_len, "SystemInfo Test EC Signer"));
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test EC Signer"));
}

/*
 * rsa_chain's signer with an RFC 3161 timestamp, plus a nested SHA-1
 * signature with a PKCS#9 countersignature; both timestamps are by
 * "SystemInfo Test TSA" (issued by the root, not embedded) at FX_TS_TIME.
 */
static void test_ts_nested(void)
{
    static uint8_t img[sizeof k_pe_ts_nested];
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0], *nst = &ac.sig[1];
    const uint32_t all = WGT_AC_DIGEST_OK | WGT_AC_CONTENT_OK | WGT_AC_TIME_FROM_TS;
    const uint32_t s_all = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID | WGT_AC_S_EKU;
    const uint32_t ts_all = WGT_AC_TS_IMPRINT_OK | WGT_AC_TS_CONTENT_OK | WGT_AC_TS_VERIFIED;
    size_t n = sizeof img, at;

    memcpy(img, k_pe_ts_nested, n);

    /* In 2100 the certificates have expired, but were valid when timestamped. */
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, WGT_AC_SIGNED);
    WGT_CHECK_EQ(ac.nested, 1);
    WGT_CHECK_EQ(ac.count, 2);

    WGT_CHECK_EQ(g->status, WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(g->digest_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(g->signer.flags, s_all);
    WGT_CHECK_EQ(g->signer.chain_len, 2);
    WGT_CHECK(name_is(g->signer.name, g->signer.name_len, "SystemInfo T\xC3\xABst Signer"));
    WGT_CHECK_EQ(g->ts.kind, WGT_AC_TS_RFC3161);
    WGT_CHECK_EQ(g->ts.status, WGT_OK);
    WGT_CHECK_EQ(g->ts.flags, ts_all);
    WGT_CHECK_EQ(g->ts.alg, WGT_HASH_SHA256);
    WGT_CHECK(g->ts.time == FX_TS_TIME);
    WGT_CHECK_EQ(g->ts.tsa.flags, s_all);
    WGT_CHECK_EQ(g->ts.tsa.chain_len, 1);
    WGT_CHECK_EQ(g->ts.tsa.key_bits, 2048);
    WGT_CHECK(name_is(g->ts.tsa.name, g->ts.tsa.name_len, "SystemInfo Test TSA"));
    WGT_CHECK(name_is(g->ts.tsa.root_name, g->ts.tsa.root_name_len, "SystemInfo Test Root"));

    WGT_CHECK_EQ(nst->status, WGT_OK);
    WGT_CHECK_EQ(nst->flags, all);
    WGT_CHECK_EQ(nst->digest_alg, WGT_HASH_SHA1);
    WGT_CHECK_EQ(nst->signer_alg, WGT_HASH_SHA1);
    WGT_CHECK_EQ(nst->signer.flags, s_all);
    WGT_CHECK(memcmp(nst->file_digest, nst->signed_digest, 20) == 0);
    WGT_CHECK_EQ(nst->ts.kind, WGT_AC_TS_PKCS9);
    WGT_CHECK_EQ(nst->ts.status, WGT_OK);
    WGT_CHECK_EQ(nst->ts.flags, ts_all);
    WGT_CHECK_EQ(nst->ts.alg, WGT_HASH_SHA1);
    WGT_CHECK(nst->ts.time == FX_TS_TIME);
    WGT_CHECK_EQ(nst->ts.tsa.flags, s_all);
    WGT_CHECK(name_is(nst->ts.tsa.name, nst->ts.tsa.name_len, "SystemInfo Test TSA"));

    /* "now" is not used when the timestamps verify. */
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(g->signer.flags, s_all);
    WGT_CHECK_EQ(nst->signer.flags, s_all);

    /* An image byte breaks both image hashes and nothing else. */
    img[0x410] ^= 1;
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all & ~WGT_AC_DIGEST_OK);
    WGT_CHECK_EQ(nst->flags, all & ~WGT_AC_DIGEST_OK);
    WGT_CHECK_EQ(g->ts.flags, ts_all);
    img[0x410] ^= 1;

    /*
     * The TSTInfo's genTime (the only GeneralizedTime: every certificate
     * here ends before 2050): the token's messageDigest no longer matches,
     * so the timestamp does not verify and validity falls back to "now".
     */
    at = find_last(img, n, "\x18\x0F", 2);
    WGT_CHECK(at > IMG_CERT);
    img[at + 2 + 13] ^= 1; /* the last digit of the seconds */
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(g->ts.status, WGT_OK);
    WGT_CHECK_EQ(g->ts.flags, WGT_AC_TS_IMPRINT_OK);
    WGT_CHECK(g->ts.time == FX_TS_TIME + 1);
    WGT_CHECK_EQ(g->ts.tsa.flags, s_all); /* its signature covers only the attributes */
    WGT_CHECK_EQ(g->flags, all & ~WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(g->signer.flags, s_all & ~WGT_AC_S_VALID);
    WGT_CHECK_EQ(g->signer.time_status, WGT_E_EXPIRED);
    WGT_CHECK(name_is(g->signer.expired_name, g->signer.expired_name_len,
                      "SystemInfo T\xC3\xABst Signer")); /* the lowest that expired */
    WGT_CHECK_EQ(nst->flags, all); /* the nested signature has its own timestamp */
    WGT_CHECK(check_at(img, n, &ac, true, FX_TS_TIME) == WGT_OK);
    WGT_CHECK_EQ(g->signer.flags, s_all); /* valid "now" */
    img[at + 2 + 13] ^= 1;

    /*
     * The countersignature's messageDigest (the last SHA-1 messageDigest:
     * the nested signer's own comes first): the imprint and the
     * authority's signature over its attributes both break.
     */
    at = find_last(img, n, "\x2A\x86\x48\x86\xF7\x0D\x01\x09\x04\x31\x16\x04\x14", 13);
    WGT_CHECK(at > IMG_CERT);
    img[at + 13] ^= 1;
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(nst->ts.flags, 0);
    WGT_CHECK_EQ(nst->ts.tsa.status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(nst->flags, all & ~WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(nst->signer.time_status, WGT_E_EXPIRED);
    img[at + 13] ^= 1;

    /*
     * The countersignature re-signed with the bare digest in place of a
     * DigestInfo, as old VeriSign and Symantec authorities signed:
     * accepted, and reported. One changed bit still fails.
     */
    WGT_CHECK(FX_TS_CS_SIG_OFF + sizeof k_ts_cs_bare_sig <= n);
    if (FX_TS_CS_SIG_OFF + sizeof k_ts_cs_bare_sig > n)
        return;
    WGT_CHECK_EQ(nst->ts.tsa.flags & WGT_AC_S_BARE_DIGEST, 0);
    memcpy(img + FX_TS_CS_SIG_OFF, k_ts_cs_bare_sig, sizeof k_ts_cs_bare_sig);
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(g->flags, all);
    WGT_CHECK_EQ(g->ts.flags, ts_all);
    WGT_CHECK_EQ(nst->flags, all);
    WGT_CHECK_EQ(nst->ts.flags, ts_all);
    WGT_CHECK_EQ(nst->ts.tsa.flags, s_all | WGT_AC_S_BARE_DIGEST);
    img[FX_TS_CS_SIG_OFF + 100] ^= 1;
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(nst->ts.tsa.status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(nst->ts.tsa.flags & (WGT_AC_S_SIG_OK | WGT_AC_S_BARE_DIGEST), 0);
    memcpy(img, k_pe_ts_nested, n);

    /*
     * The primary signer's signature, the first 256-byte OCTET STRING
     * (certificate signatures are BIT STRINGs; the nested signature and
     * the timestamps follow it): the imprint covers it too, so the
     * timestamp no longer applies.
     */
    at = find_first(img + IMG_CERT, n - IMG_CERT, "\x04\x82\x01\x00", 4) + IMG_CERT;
    WGT_CHECK(at + 100 < n);
    if (at + 100 >= n)
        return;
    img[at + 100] ^= 1;
    WGT_CHECK(check_at(img, n, &ac, true, T_2100) == WGT_OK);
    WGT_CHECK_EQ(g->signer.status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(g->ts.flags, WGT_AC_TS_CONTENT_OK);
    WGT_CHECK_EQ(g->flags, WGT_AC_DIGEST_OK | WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(nst->flags, all);
    img[at + 100] ^= 1;
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* A trust list over up to two certificates; NULL ones are left out. */
typedef struct anchors {
    wgt_span certs[2];
    wgt_span subjects[2];
    wgt_trust_list list;
    size_t bad;
} anchors;

static const wgt_trust_store *trust_of(anchors *t, const uint8_t *c0, size_t n0,
                                       const uint8_t *c1, size_t n1)
{
    size_t k = 0;

    if (c0 != NULL)
        t->certs[k++] = wgt_span_make(c0, n0);
    if (c1 != NULL)
        t->certs[k++] = wgt_span_make(c1, n1);
    wgt_trust_list_init(&t->list, t->certs, t->subjects, k, &t->bad);
    return &t->list.store;
}

/* A store that answers every name with the same certificate. */
static wgt_status any_find(void *ctx, wgt_span subject, size_t index, wgt_span *cert)
{
    WGT_UNUSED(subject);
    if (index != 0)
        return WGT_E_NOT_FOUND;
    *cert = *(const wgt_span *)ctx;
    return WGT_OK;
}

static void test_trust(void)
{
    static const uint8_t junk[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
    static uint8_t longer[sizeof k_cert_root + 1];
    static wgt_authenticode ac;
    const wgt_ac_sig *g = &ac.sig[0], *nst = &ac.sig[1];
    const wgt_ac_signer *r = &g->signer;
    const uint32_t s_all = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_EKU | WGT_AC_S_VALID;
    const uint32_t trusted = s_all | WGT_AC_S_TRUSTED;
    const wgt_trust_store *ts;
    wgt_trust_store bad_store, any;
    wgt_span ec = wgt_span_make(k_cert_ec, sizeof k_cert_ec);
    anchors t;

    /* Without a store, trust is not checked. */
    WGT_CHECK(check_at(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME) == WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(r->flags, s_all);

    /* The root is not carried; an anchor for it ends the chain. */
    ts = trust_of(&t, k_cert_root, sizeof k_cert_root, NULL, 0);
    WGT_CHECK_EQ(t.bad, 0);
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test Root"));

    /* An intermediate may be an anchor. */
    ts = trust_of(&t, k_cert_inter, sizeof k_cert_inter, NULL, 0);
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted);
    WGT_CHECK_EQ(r->chain_len, 2);
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test Intermediate"));

    /* Unrelated anchors, and ones that do not parse, are never reached. */
    ts = trust_of(&t, k_cert_old_root, sizeof k_cert_old_root, junk, sizeof junk);
    WGT_CHECK_EQ(t.bad, 1);
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, s_all);
    WGT_CHECK_EQ(r->trust_status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(r->chain_len, 2);
    memcpy(longer, k_cert_root, sizeof k_cert_root);
    ts = trust_of(&t, longer, sizeof longer, NULL, 0); /* a certificate and a stray byte */
    WGT_CHECK_EQ(t.bad, 1);
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_NOT_FOUND);

    /* A store that returns a certificate with another name is ignored. */
    memset(&any, 0, sizeof any);
    memset(&bad_store, 0, sizeof bad_store);
    any.ctx = &ec;
    any.find_fn = any_find;
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, &any) ==
              WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_E_NOT_FOUND);
    bad_store.ctx = NULL;
    bad_store.find_fn = NULL;
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME,
                          &bad_store) == WGT_E_INVALID_ARG);

    /*
     * The expired cross-certificate: without trust the chain runs through
     * it to the old root and is not valid. A trusted root for the same key
     * is preferred to it, as Windows does with its own roots.
     */
    WGT_CHECK(check_at(k_pe_cross, sizeof k_pe_cross, &ac, true, FX_TS_TIME) == WGT_OK);
    WGT_CHECK_EQ(g->certs, 3);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED);
    WGT_CHECK(name_is(r->expired_name, r->expired_name_len, "SystemInfo Test Root"));
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Old Root"));
    ts = trust_of(&t, k_cert_root, sizeof k_cert_root, NULL, 0);
    WGT_CHECK(check_trust(k_pe_cross, sizeof k_pe_cross, &ac, true, FX_TS_TIME, ts) == WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK_EQ(r->expired_name_len, 0);
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test Root"));

    /* Trusting only the old root keeps the cross-certificate, expired. */
    ts = trust_of(&t, k_cert_old_root, sizeof k_cert_old_root, NULL, 0);
    WGT_CHECK(check_trust(k_pe_cross, sizeof k_pe_cross, &ac, true, FX_TS_TIME, ts) == WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted & ~WGT_AC_S_VALID);
    WGT_CHECK_EQ(r->chain_len, 4);
    WGT_CHECK(name_is(r->expired_name, r->expired_name_len, "SystemInfo Test Root"));
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Old Root"));

    /* Of two anchors with the root's name and key, the valid one is used. */
    ts = trust_of(&t, k_cert_cross, sizeof k_cert_cross, k_cert_root, sizeof k_cert_root);
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted);
    ts = trust_of(&t, k_cert_cross, sizeof k_cert_cross, NULL, 0);
    WGT_CHECK(check_trust(k_pe_rsa_chain, sizeof k_pe_rsa_chain, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted & ~WGT_AC_S_VALID); /* the only one, so used */
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED);

    /*
     * An expired anchor for the root's key, and a valid cross-certificate
     * carried up to a trusted old root: the path that is valid throughout
     * wins, as in Windows. Without the old root the expired anchor is the
     * only trusted end, so it is kept.
     */
    ts = trust_of(&t, k_cert_cross, sizeof k_cert_cross, k_cert_old_root, sizeof k_cert_old_root);
    WGT_CHECK(check_trust(k_pe_cross_valid, sizeof k_pe_cross_valid, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted);
    WGT_CHECK_EQ(r->chain_len, 4);
    WGT_CHECK_EQ(r->expired_name_len, 0);
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Old Root"));
    ts = trust_of(&t, k_cert_cross, sizeof k_cert_cross, NULL, 0);
    WGT_CHECK(check_trust(k_pe_cross_valid, sizeof k_pe_cross_valid, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->flags, trusted & ~WGT_AC_S_VALID);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK(name_is(r->expired_name, r->expired_name_len, "SystemInfo Test Root"));
    WGT_CHECK(name_is(r->root_name, r->root_name_len, "SystemInfo Test Root"));
    /* Not judged at a time, the anchor is taken first, as before. */
    ts = trust_of(&t, k_cert_cross, sizeof k_cert_cross, k_cert_old_root, sizeof k_cert_old_root);
    WGT_CHECK(check_trust(k_pe_cross_valid, sizeof k_pe_cross_valid, &ac, false, 0, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->chain_len, 3);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);

    /* A self-signed signer that is itself an anchor. */
    ts = trust_of(&t, k_cert_ec, sizeof k_cert_ec, NULL, 0);
    WGT_CHECK(check_trust(k_pe_ec_leaf, sizeof k_pe_ec_leaf, &ac, true, FX_TS_TIME, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(r->trust_status, WGT_OK);
    WGT_CHECK(r->flags & WGT_AC_S_TRUSTED);
    WGT_CHECK(r->flags & WGT_AC_S_ROOT_INCLUDED);
    WGT_CHECK_EQ(r->chain_len, 1);

    /*
     * With a store, a timestamp counts only when its authority is trusted
     * too. Trusting the intermediate covers the signers but not the
     * authority, which the root issued.
     */
    ts = trust_of(&t, k_cert_root, sizeof k_cert_root, NULL, 0);
    WGT_CHECK(check_trust(k_pe_ts_nested, sizeof k_pe_ts_nested, &ac, true, T_2100, ts) ==
              WGT_OK);
    WGT_CHECK(g->ts.flags & WGT_AC_TS_VERIFIED);
    WGT_CHECK(g->ts.tsa.flags & WGT_AC_S_TRUSTED);
    WGT_CHECK(g->flags & WGT_AC_TIME_FROM_TS);
    WGT_CHECK_EQ(r->flags, trusted);
    WGT_CHECK(nst->ts.flags & WGT_AC_TS_VERIFIED);
    ts = trust_of(&t, k_cert_inter, sizeof k_cert_inter, NULL, 0);
    WGT_CHECK(check_trust(k_pe_ts_nested, sizeof k_pe_ts_nested, &ac, true, T_2100, ts) ==
              WGT_OK);
    WGT_CHECK_EQ(g->ts.tsa.trust_status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(g->ts.flags & WGT_AC_TS_VERIFIED, 0);
    WGT_CHECK_EQ(g->flags & WGT_AC_TIME_FROM_TS, 0);
    WGT_CHECK_EQ(r->flags, trusted & ~WGT_AC_S_VALID); /* judged in 2100 instead */
    WGT_CHECK_EQ(r->time_status, WGT_E_EXPIRED);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

void test_authenticode(void)
{
    static uint8_t img[IMG_CAP];
    static wgt_authenticode ac;
    wgt_mem_reader m;
    wgt_ac_params p;
    size_t n;

    test_pe_layout(img);
    test_signed(img);
    test_rsa_chain();
    test_ec_leaf();
    test_ts_nested();
    test_trust();

    /* Unsigned image: no error, no flags. */
    n = build_image(img, false, 2);
    WGT_CHECK(check(img, n, &ac) == WGT_OK);
    WGT_CHECK_EQ(ac.flags, 0);
    WGT_CHECK_EQ(ac.entries, 0);
    WGT_CHECK_EQ(ac.count, 0);

    /* Not a PE image, and bad arguments. */
    WGT_CHECK(check((const uint8_t *)"#!/bin/sh\n", 10, &ac) == WGT_E_INVALID_ARG);
    memset(&p, 0, sizeof p);
    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, &p, &ac) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_authenticode_check(&m.reader, &wgt_test_heap, NULL, &ac) == WGT_E_INVALID_ARG);
    p.hash = wgt_soft_hash_provider();
    WGT_CHECK(wgt_authenticode_check(NULL, &wgt_test_heap, &p, &ac) == WGT_E_INVALID_ARG);
    WGT_CHECK(check(img, n, NULL) == WGT_E_INVALID_ARG);

    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}
