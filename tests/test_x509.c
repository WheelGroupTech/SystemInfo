/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for the X.509 parser over the chain made by
 * tests/data/make-fixtures.ps1 (root RSA-4096 -> intermediate RSA-3072 ->
 * code-signing leaf RSA-2048), plus hand-built names.
 */
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_text.h"
#include "wgt/wgt_x509.h"

static bool parse(const uint8_t *p, size_t n, wgt_x509 *c)
{
    wgt_span s = wgt_span_make(p, n);
    return wgt_x509_parse(&s, c) == WGT_OK && s.len == 0;
}

static wgt_status issued(const wgt_x509 *c, const wgt_x509 *by)
{
    return wgt_x509_check_issued(c, by, wgt_soft_hash_provider(), wgt_soft_pubkey_provider(),
                                 &wgt_test_heap);
}

static bool name_is(wgt_span name, size_t cap, const char *want)
{
    char buf[200];
    size_t len = 99;

    if (cap > sizeof buf || wgt_x509_display_name(name, buf, cap, &len) != WGT_OK)
        return false;
    return len == strlen(want) && memcmp(buf, want, len) == 0;
}

static bool span_eq(wgt_span a, wgt_span b)
{
    return a.len == b.len && memcmp(a.p, b.p, a.len) == 0;
}

static void test_chain(void)
{
    static uint8_t copy[sizeof k_cert_leaf];
    wgt_x509 root, inter, leaf, c;
    wgt_sig_alg sa;
    const uint32_t ca = WGT_X509_F_CA | WGT_X509_F_KU | WGT_X509_F_KU_CERT_SIGN |
                        WGT_X509_F_KU_CRL_SIGN;

    WGT_CHECK(parse(k_cert_root, sizeof k_cert_root, &root));
    WGT_CHECK(parse(k_cert_inter, sizeof k_cert_inter, &inter));
    WGT_CHECK(parse(k_cert_leaf, sizeof k_cert_leaf, &leaf));

    WGT_CHECK_EQ(root.version, 3);
    WGT_CHECK_EQ(root.flags, ca | WGT_X509_F_SELF_ISSUED);
    WGT_CHECK_EQ(inter.flags, ca);
    WGT_CHECK_EQ(leaf.flags, WGT_X509_F_KU | WGT_X509_F_KU_SIGN | WGT_X509_F_EKU |
                                 WGT_X509_F_EKU_CODE_SIGN);
    WGT_CHECK_EQ(root.whole.len, sizeof k_cert_root);
    WGT_CHECK(root.tbs.p > root.whole.p && root.tbs.len < root.whole.len);

    /* Names and key identifiers link the chain. */
    WGT_CHECK(span_eq(leaf.issuer, inter.subject));
    WGT_CHECK(span_eq(inter.issuer, root.subject));
    WGT_CHECK(span_eq(root.issuer, root.subject));
    WGT_CHECK_EQ(leaf.ski.len, 20);
    WGT_CHECK(span_eq(leaf.aki, inter.ski));
    WGT_CHECK(span_eq(inter.aki, root.ski));
    WGT_CHECK_EQ(root.aki.len, 0);
    WGT_CHECK_EQ(leaf.serial.len, 3);
    WGT_CHECK(memcmp(leaf.serial.p, "\x10\x00\x02", 3) == 0);
    WGT_CHECK_EQ(leaf.not_before.p[0], WGT_DER_UTC_TIME);
    WGT_CHECK_EQ(leaf.sig.len, 384); /* signed by the RSA-3072 intermediate */

    /* Validity: the certificates start a day before FX_TS_TIME and last 20 years. */
    WGT_CHECK(wgt_x509_valid_at(&leaf, FX_TS_TIME) == WGT_OK);
    WGT_CHECK(wgt_x509_valid_at(&root, FX_TS_TIME) == WGT_OK);
    WGT_CHECK(wgt_x509_valid_at(&leaf, FX_TS_TIME - 3 * 86400) == WGT_E_EXPIRED);
    WGT_CHECK(wgt_x509_valid_at(&leaf, 4102444800LL) == WGT_E_EXPIRED); /* 2100 */
    WGT_CHECK(wgt_x509_valid_at(NULL, 0) == WGT_E_INVALID_ARG);
    memcpy(copy, k_cert_leaf, sizeof copy);
    copy[(size_t)(leaf.not_after.p - k_cert_leaf) + 2 + 12] = 'X'; /* not "Z" */
    WGT_CHECK(parse(copy, sizeof copy, &c));
    WGT_CHECK(wgt_x509_valid_at(&c, FX_TS_TIME) == WGT_E_MALFORMED);

    /* Extended key usage: the leaf lists code signing; the others list nothing. */
    {
        static const uint8_t cs[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03 };
        static const uint8_t tsp[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08 };

        WGT_CHECK(wgt_x509_eku_allows(&leaf, cs, sizeof cs));
        WGT_CHECK(!wgt_x509_eku_allows(&leaf, tsp, sizeof tsp));
        WGT_CHECK(!wgt_x509_eku_allows(&leaf, cs, sizeof cs - 1));
        WGT_CHECK(!wgt_x509_eku_allows(&leaf, NULL, 0));
        WGT_CHECK(wgt_x509_eku_allows(&inter, tsp, sizeof tsp));
        WGT_CHECK(wgt_x509_eku_allows(&root, NULL, 0));
        WGT_CHECK(wgt_x509_eku_allows(NULL, cs, sizeof cs));
        WGT_CHECK(leaf.eku.len == 10 && inter.eku.len == 0);
    }

    WGT_CHECK(wgt_x509_sig_alg(leaf.sig_alg, &sa) == WGT_OK);
    WGT_CHECK_EQ(sa.scheme, WGT_SIG_RSA_PKCS1);
    WGT_CHECK_EQ(sa.hash, WGT_HASH_SHA256);
    WGT_CHECK(wgt_x509_sig_alg(inter.sig_alg, &sa) == WGT_OK);
    WGT_CHECK_EQ(sa.hash, WGT_HASH_SHA384);

    /* Each link verifies, and only with the right issuer. */
    WGT_CHECK(issued(&leaf, &inter) == WGT_OK);
    WGT_CHECK(issued(&inter, &root) == WGT_OK);
    WGT_CHECK(issued(&root, &root) == WGT_OK);
    WGT_CHECK(issued(&leaf, &root) == WGT_E_BAD_SIGNATURE);
    WGT_CHECK(issued(&inter, &leaf) == WGT_E_BAD_SIGNATURE);

    /* A changed byte in the signed part breaks the link. */
    memcpy(copy, k_cert_leaf, sizeof copy);
    copy[(size_t)(leaf.subject.p - k_cert_leaf) + 10] ^= 1;
    WGT_CHECK(parse(copy, sizeof copy, &c));
    WGT_CHECK(issued(&c, &inter) == WGT_E_BAD_SIGNATURE);

    WGT_CHECK(name_is(root.subject, 128, "SystemInfo Test Root"));
    WGT_CHECK(name_is(leaf.issuer, 128, "SystemInfo Test Intermediate"));
    WGT_CHECK(name_is(leaf.subject, 128, "SystemInfo T\xC3\xABst Signer"));
    /* Cut at a character boundary: "SystemInfo T" is 12 bytes, then a 2-byte e-diaeresis. */
    WGT_CHECK(name_is(leaf.subject, 13, "SystemInfo T"));
    WGT_CHECK(name_is(leaf.subject, 14, "SystemInfo T\xC3\xAB"));
    WGT_CHECK(name_is(leaf.subject, 0, ""));

    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_bad_certs(void)
{
    static uint8_t two[sizeof k_cert_leaf + sizeof k_cert_inter], copy[sizeof k_cert_leaf];
    wgt_x509 c;
    wgt_span s;
    size_t i;

    /* Reading advances past one certificate. */
    memcpy(two, k_cert_leaf, sizeof k_cert_leaf);
    memcpy(two + sizeof k_cert_leaf, k_cert_inter, sizeof k_cert_inter);
    s = wgt_span_make(two, sizeof two);
    WGT_CHECK(wgt_x509_parse(&s, &c) == WGT_OK);
    WGT_CHECK_EQ(s.len, sizeof k_cert_inter);
    WGT_CHECK(wgt_x509_parse(&s, &c) == WGT_OK);
    WGT_CHECK_EQ(s.len, 0);
    WGT_CHECK(wgt_x509_parse(&s, &c) == WGT_E_TRUNCATED);

    /* Every truncation fails cleanly. */
    for (i = 0; i < sizeof k_cert_leaf; i++) {
        s = wgt_span_make(k_cert_leaf, i);
        WGT_CHECK(wgt_x509_parse(&s, &c) != WGT_OK);
    }

    /* Version 4 does not exist. The leaf starts SEQ, SEQ, then [0] { INTEGER 2 }. */
    memcpy(copy, k_cert_leaf, sizeof copy);
    for (i = 0; i + 5 < sizeof copy; i++) {
        if (memcmp(copy + i, "\xA0\x03\x02\x01\x02", 5) == 0) {
            copy[i + 4] = 3;
            break;
        }
    }
    s = wgt_span_make(copy, sizeof copy);
    WGT_CHECK(wgt_x509_parse(&s, &c) == WGT_E_UNSUPPORTED);

    WGT_CHECK(wgt_x509_parse(NULL, &c) == WGT_E_INVALID_ARG);
    {
        wgt_sig_alg sa;
        WGT_CHECK(wgt_x509_sig_alg(wgt_span_make("\x30\x03\x06\x01\x2A", 5), NULL) ==
                  WGT_E_INVALID_ARG);
        WGT_CHECK(wgt_x509_sig_alg(wgt_span_make("\x30\x03\x06\x01\x2A", 5), &sa) ==
                  WGT_E_UNSUPPORTED);
    }
}

/* id-RSASSA-PSS AlgorithmIdentifiers (RFC 4055 3.1), built from their parts. */
static wgt_status pss_alg(const char *params, size_t len, wgt_sig_alg *out)
{
    static const uint8_t oid[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    static uint8_t b[256];

    WGT_CHECK(len + sizeof oid + 2 <= sizeof b && len + sizeof oid < 0x80);
    b[0] = 0x30;
    b[1] = (uint8_t)(sizeof oid + len);
    memcpy(b + 2, oid, sizeof oid);
    memcpy(b + 2 + sizeof oid, params, len);
    return wgt_x509_sig_alg(wgt_span_make(b, 2 + sizeof oid + len), out);
}

#define PSS(s, out) pss_alg((s), sizeof(s) - 1, (out))

/* hashAlgorithm [0] sha256; maskGenAlgorithm [1] mgf1 sha256 (with NULL parameters) */
#define P_H256 "\xA0\x0F\x30\x0D\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00"
#define P_M256 "\xA1\x1C\x30\x1A\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x08" \
               "\x30\x0D\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00"

static void test_pss_params(void)
{
    wgt_sig_alg sa;

    /* No parameters, or an empty SEQUENCE: all the defaults. */
    WGT_CHECK(PSS("", &sa) == WGT_OK);
    WGT_CHECK_EQ(sa.scheme, WGT_SIG_RSA_PSS);
    WGT_CHECK_EQ(sa.hash, WGT_HASH_SHA1);
    WGT_CHECK_EQ(sa.mgf_hash, WGT_HASH_SHA1);
    WGT_CHECK_EQ(sa.salt_len, 20);
    WGT_CHECK(PSS("\x30\x00", &sa) == WGT_OK);
    WGT_CHECK_EQ(sa.hash, WGT_HASH_SHA1);

    /* What CNG and OpenSSL write for SHA-256. */
    WGT_CHECK(PSS("\x30\x34" P_H256 P_M256 "\xA2\x03\x02\x01\x20", &sa) == WGT_OK);
    WGT_CHECK_EQ(sa.hash, WGT_HASH_SHA256);
    WGT_CHECK_EQ(sa.mgf_hash, WGT_HASH_SHA256);
    WGT_CHECK_EQ(sa.salt_len, 32);

    /* The hash without its NULL, a long salt, and an explicit trailer of 1. */
    WGT_CHECK(PSS("\x30\x1A\xA0\x0D\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03"
                  "\xA2\x04\x02\x02\x01\x00\xA3\x03\x02\x01\x01", &sa) == WGT_OK);
    WGT_CHECK_EQ(sa.hash, WGT_HASH_SHA512);
    WGT_CHECK_EQ(sa.mgf_hash, WGT_HASH_SHA1);
    WGT_CHECK_EQ(sa.salt_len, 256);

    /* Another trailer, mask generator, or hash is not offered. */
    WGT_CHECK(PSS("\x30\x05\xA3\x03\x02\x01\x02", &sa) == WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(sa.scheme, WGT_SIG_NONE);
    WGT_CHECK(PSS("\x30\x0F\xA1\x0D\x30\x0B\x06\x09\x2A\x86\x48\x86\xF7\x0D\x01\x01\x09",
                  &sa) == WGT_E_UNSUPPORTED);
    WGT_CHECK(PSS("\x30\x10\xA0\x0E\x30\x0C\x06\x08\x2A\x86\x48\x86\xF7\x0D\x02\x05\x05\x00",
                  &sa) == WGT_E_UNSUPPORTED);

    /* Damaged: a negative or huge salt, fields out of order or repeated, trailing bytes. */
    WGT_CHECK(PSS("\x30\x05\xA2\x03\x02\x01\x80", &sa) == WGT_E_MALFORMED);
    WGT_CHECK(PSS("\x30\x08\xA2\x06\x02\x04\x01\x00\x00\x00", &sa) == WGT_E_MALFORMED);
    WGT_CHECK(PSS("\x30\x16\xA2\x03\x02\x01\x20" P_H256, &sa) == WGT_E_MALFORMED);
    WGT_CHECK(PSS("\x30\x0A\xA2\x03\x02\x01\x20\xA2\x03\x02\x01\x20", &sa) == WGT_E_MALFORMED);
    WGT_CHECK(PSS("\x30\x00\x05\x00", &sa) == WGT_E_MALFORMED);
    WGT_CHECK(PSS("\x05\x00", &sa) == WGT_E_MALFORMED);
    WGT_CHECK(PSS("\x30\x06\xA2\x04\x02\x01\x20\x00", &sa) == WGT_E_MALFORMED);
}

/* Name ::= SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.<type>, value } */
static size_t one_attr_name(uint8_t *o, uint8_t type, uint8_t tag, const void *v, size_t n)
{
    uint8_t atv[64];
    size_t k = 0;

    atv[k++] = 0x06;
    atv[k++] = 3;
    atv[k++] = 0x55;
    atv[k++] = 0x04;
    atv[k++] = type;
    atv[k++] = tag;
    atv[k++] = (uint8_t)n;
    memcpy(atv + k, v, n);
    k += n;
    o[0] = 0x30;
    o[1] = (uint8_t)(k + 4);
    o[2] = 0x31;
    o[3] = (uint8_t)(k + 2);
    o[4] = 0x30;
    o[5] = (uint8_t)k;
    memcpy(o + 6, atv, k);
    return k + 6;
}

static void test_names(void)
{
    uint8_t name[80];
    size_t n;

    /* BMPString with a surrogate pair (U+1F600) and a lone surrogate. */
    n = one_attr_name(name, 3, WGT_DER_BMP_STRING, "\x00\x41\x00\xE9\xD8\x3D\xDE\x00\xD8\x00", 10);
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, "A\xC3\xA9\xF0\x9F\x98\x80\xEF\xBF\xBD"));
    /* UniversalString, TeletexString as Latin-1, broken UTF-8. */
    n = one_attr_name(name, 3, WGT_DER_UNIVERSAL_STRING, "\x00\x00\x00\x5A\x00\x11\x00\x00", 8);
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, "Z\xEF\xBF\xBD"));
    n = one_attr_name(name, 3, WGT_DER_T61_STRING, "caf\xE9", 4);
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, "caf\xC3\xA9"));
    n = one_attr_name(name, 3, WGT_DER_UTF8_STRING, "a\xC0\x80" "b", 4);
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, "a\xEF\xBF\xBD\xEF\xBF\xBD" "b"));
    /* No commonName: organizationName, then organizationalUnitName, then nothing. */
    n = one_attr_name(name, 10, WGT_DER_PRINTABLE_STRING, "Org", 3);
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, "Org"));
    n = one_attr_name(name, 11, WGT_DER_PRINTABLE_STRING, "Unit", 4);
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, "Unit"));
    n = one_attr_name(name, 6, WGT_DER_PRINTABLE_STRING, "US", 2); /* countryName */
    WGT_CHECK(name_is(wgt_span_make(name, n), 64, ""));
    WGT_CHECK(name_is(wgt_span_make(name, n - 1), 64, ""));
    WGT_CHECK(wgt_x509_display_name(wgt_span_make(name, n), NULL, 4, &n) == WGT_E_INVALID_ARG);
}

void test_x509(void)
{
    test_chain();
    test_bad_certs();
    test_names();
    test_pss_params();
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}
