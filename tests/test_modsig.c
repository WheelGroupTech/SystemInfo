/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * Tests for signatures appended to Linux kernel modules, against modules
 * signed by tests/data/make-fixtures.ps1 the way scripts/sign-file signs
 * them.
 */
#include <string.h>

#include "wgt_test.h"

#include "data/fixtures.h"
#include "wgt/wgt_modsig.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_x509.h"

#define TRAILER (WGT_MODSIG_INFO_LEN + WGT_MODSIG_MARKER_LEN)
#define T_NOW   (FX_CERT_NOT_BEFORE + 7LL * 86400LL)
#define T_LATE  (FX_CERT_NOT_BEFORE + 100LL * 366LL * 86400LL) /* every key has expired */

static const uint32_t k_verified = WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK | WGT_MS_VERIFIED;
static const uint32_t k_trusted = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_TRUSTED;

static uint8_t g_buf[sizeof k_mod_chain + 64];

static wgt_ac_params params(int64_t now)
{
    wgt_ac_params p;

    memset(&p, 0, sizeof p);
    p.hash = wgt_soft_hash_provider();
    p.pubkey = wgt_soft_pubkey_provider();
    p.have_now = true;
    p.now = now;
    return p;
}

static wgt_status check_at(const wgt_ac_params *p, const uint8_t *img, size_t n,
                           const wgt_span *keys, size_t nkeys, wgt_modsig *out)
{
    wgt_mem_reader m;

    wgt_mem_reader_init(&m, wgt_span_make(img, n));
    return wgt_modsig_check(&m.reader, 0, n, &wgt_test_heap, p, keys, nkeys, out);
}

static wgt_status check(const uint8_t *img, size_t n, const wgt_span *keys, size_t nkeys,
                        wgt_modsig *out)
{
    wgt_ac_params p = params(T_NOW);
    return check_at(&p, img, n, keys, nkeys, out);
}

static bool name_is(const char *buf, size_t len, const char *want)
{
    return len == strlen(want) && memcmp(buf, want, len) == 0;
}

/* Copies a fixture into g_buf for tampering. */
static uint8_t *copy(const uint8_t *img, size_t n)
{
    memcpy(g_buf, img, n);
    return g_buf;
}

static void test_rsa(void)
{
    const wgt_span rsa = wgt_span_make(k_cert_mod_rsa, sizeof k_cert_mod_rsa);
    const wgt_span keys[3] = { wgt_span_make(k_cert_mod_ec, sizeof k_cert_mod_ec),
                               wgt_span_make(k_cert_mod_ca, sizeof k_cert_mod_ca), rsa };
    wgt_ac_params p;
    wgt_modsig ms;
    wgt_x509 cert;
    wgt_span c = rsa;

    WGT_CHECK_EQ(check(k_mod_rsa, sizeof k_mod_rsa, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(ms.id_type, WGT_MODSIG_ID_PKCS7);
    WGT_CHECK_EQ(ms.module_len, FX_MOD_LEN);
    WGT_CHECK_EQ(ms.sig_len, sizeof k_mod_rsa - FX_MOD_LEN - TRAILER);
    WGT_CHECK_EQ(ms.key_index, 0);
    WGT_CHECK_EQ(ms.sig.status, WGT_OK);
    WGT_CHECK_EQ(ms.sig.flags, WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(ms.sig.signers, 1);
    WGT_CHECK_EQ(ms.sig.certs, 0);
    WGT_CHECK_EQ(ms.sig.signer_alg, WGT_HASH_SHA512);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_OK);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_OK);
    WGT_CHECK_EQ(ms.sig.signer.chain_len, 1);
    WGT_CHECK_EQ(ms.sig.signer.key, WGT_KEY_RSA);
    WGT_CHECK_EQ(ms.sig.signer.key_bits, 2048);
    WGT_CHECK(name_is(ms.sig.signer.name, ms.sig.signer.name_len, "SystemInfo Test Module Key"));
    WGT_CHECK(name_is(ms.sig.signer.root_name, ms.sig.signer.root_name_len,
                      "SystemInfo Test Module Key"));
    WGT_CHECK(name_is(ms.issuer, ms.issuer_len, "SystemInfo Test Module Key"));
    /* key_id is the serial number, as modinfo's sig_key shows it. */
    WGT_CHECK_EQ(wgt_x509_parse(&c, &cert), WGT_OK);
    WGT_CHECK_EQ(ms.key_id_len, cert.serial.len);
    WGT_CHECK(memcmp(ms.key_id, cert.serial.p, cert.serial.len) == 0);

    /* The key is found wherever it is in the keyring. */
    WGT_CHECK_EQ(check(k_mod_rsa, sizeof k_mod_rsa, keys, 3, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(ms.key_index, 2);

    /* Without the key, or with others, nothing vouches for the signer. */
    WGT_CHECK_EQ(check(k_mod_rsa, sizeof k_mod_rsa, NULL, 0, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK);
    WGT_CHECK_EQ(ms.key_index, -1);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_NOT_FOUND);
    WGT_CHECK(name_is(ms.issuer, ms.issuer_len, "SystemInfo Test Module Key"));
    WGT_CHECK_EQ(check(k_mod_rsa, sizeof k_mod_rsa, keys, 2, &ms), WGT_OK);
    WGT_CHECK(!(ms.flags & WGT_MS_VERIFIED));
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_NOT_FOUND);

    /* The kernel ignores validity periods; they are only reported. */
    p = params(T_LATE);
    WGT_CHECK_EQ(check_at(&p, k_mod_rsa, sizeof k_mod_rsa, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted);
    WGT_CHECK_EQ(ms.sig.signer.time_status, WGT_E_EXPIRED);
    WGT_CHECK(name_is(ms.sig.signer.expired_name, ms.sig.signer.expired_name_len,
                      "SystemInfo Test Module Key"));
    p.have_now = false;
    WGT_CHECK_EQ(check_at(&p, k_mod_rsa, sizeof k_mod_rsa, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(ms.sig.signer.time_status, WGT_E_UNSUPPORTED);

    /* Without a public-key provider the signer is not checked. */
    p = params(T_NOW);
    p.pubkey = NULL;
    WGT_CHECK_EQ(check_at(&p, k_mod_rsa, sizeof k_mod_rsa, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK);
    WGT_CHECK_EQ(ms.sig.flags, WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_ec(void)
{
    const wgt_span ec = wgt_span_make(k_cert_mod_ec, sizeof k_cert_mod_ec);
    const wgt_span rsa = wgt_span_make(k_cert_mod_rsa, sizeof k_cert_mod_rsa);
    wgt_modsig ms;
    wgt_x509 cert;
    wgt_span c = ec;

    WGT_CHECK_EQ(check(k_mod_ec, sizeof k_mod_ec, &ec, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified | WGT_MS_SKID);
    WGT_CHECK_EQ(ms.sig.signer_alg, WGT_HASH_SHA384);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);
    WGT_CHECK_EQ(ms.sig.signer.key, WGT_KEY_EC);
    WGT_CHECK_EQ(ms.sig.signer.key_bits, 384);
    WGT_CHECK_EQ(ms.issuer_len, 0);
    WGT_CHECK_EQ(wgt_x509_parse(&c, &cert), WGT_OK);
    WGT_CHECK_EQ(ms.key_id_len, cert.ski.len);
    WGT_CHECK(memcmp(ms.key_id, cert.ski.p, cert.ski.len) == 0);

    /* A key with another identifier is not the one. */
    WGT_CHECK_EQ(check(k_mod_ec, sizeof k_mod_ec, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK | WGT_MS_SKID);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_chain(void)
{
    const wgt_span ca = wgt_span_make(k_cert_mod_ca, sizeof k_cert_mod_ca);
    const wgt_span leaf = wgt_span_make(k_cert_mod_leaf, sizeof k_cert_mod_leaf);
    const wgt_span rsa = wgt_span_make(k_cert_mod_rsa, sizeof k_cert_mod_rsa);
    wgt_modsig ms;

    /* The CA issued the carried signer certificate. */
    WGT_CHECK_EQ(check(k_mod_chain, sizeof k_mod_chain, &ca, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(ms.sig.certs, 1);
    WGT_CHECK_EQ(ms.sig.signer_alg, WGT_HASH_SHA256);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);
    WGT_CHECK_EQ(ms.sig.signer.chain_len, 2);
    WGT_CHECK(name_is(ms.sig.signer.name, ms.sig.signer.name_len, "SystemInfo Test Module Signer"));
    WGT_CHECK(name_is(ms.sig.signer.root_name, ms.sig.signer.root_name_len,
                      "SystemInfo Test Module CA"));
    WGT_CHECK(name_is(ms.issuer, ms.issuer_len, "SystemInfo Test Module CA"));

    /* The carried certificate is itself a key. */
    WGT_CHECK_EQ(check(k_mod_chain, sizeof k_mod_chain, &leaf, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(ms.sig.signer.chain_len, 1);
    WGT_CHECK(name_is(ms.sig.signer.root_name, ms.sig.signer.root_name_len,
                      "SystemInfo Test Module Signer"));

    /* No key: the carried certificate verifies, but nothing vouches for it. */
    WGT_CHECK_EQ(check(k_mod_chain, sizeof k_mod_chain, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK);
    WGT_CHECK_EQ(ms.sig.signer.flags, WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_OK);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_NOT_FOUND);
    WGT_CHECK(name_is(ms.sig.signer.root_name, ms.sig.signer.root_name_len,
                      "SystemInfo Test Module CA"));

    /* A changed module fails with the carried certificate already. */
    copy(k_mod_chain, sizeof k_mod_chain)[200] ^= 1;
    WGT_CHECK_EQ(check(g_buf, sizeof k_mod_chain, &ca, 1, &ms), WGT_OK);
    WGT_CHECK(!(ms.flags & WGT_MS_VERIFIED));
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

static void test_attrs(void)
{
    const wgt_span rsa = wgt_span_make(k_cert_mod_rsa, sizeof k_cert_mod_rsa);
    wgt_modsig ms;

    /* A sound signature, but the kernel refuses signed attributes. */
    WGT_CHECK_EQ(check(k_mod_attrs, sizeof k_mod_attrs, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK | WGT_MS_AUTHATTRS);
    WGT_CHECK_EQ(ms.sig.flags, WGT_AC_CONTENT_OK);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);

    /* The messageDigest no longer matches a changed module. */
    copy(k_mod_attrs, sizeof k_mod_attrs)[100] ^= 1;
    WGT_CHECK_EQ(check(g_buf, sizeof k_mod_attrs, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.sig.flags, 0);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

/* The offset of the first occurrence of pat in p[from, n), or 0. */
static size_t find(const uint8_t *p, size_t n, size_t from, const uint8_t *pat, size_t len)
{
    size_t i;

    for (i = from; i + len <= n; i++)
        if (memcmp(p + i, pat, len) == 0)
            return i;
    return 0;
}

static void test_tampered(void)
{
    static const uint8_t rsa_oid[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
                                       0x01, 0x01, 0x01 };
    const wgt_span rsa = wgt_span_make(k_cert_mod_rsa, sizeof k_cert_mod_rsa);
    const size_t n = sizeof k_mod_rsa, info = n - TRAILER;
    wgt_ac_params p = params(T_NOW);
    wgt_mem_reader m;
    wgt_modsig ms;
    uint8_t *b;
    size_t off;

    /* A changed module byte. */
    copy(k_mod_rsa, n)[100] ^= 1;
    WGT_CHECK_EQ(check(g_buf, n, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK | WGT_MS_ALG_OK);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_E_BAD_SIGNATURE);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_BAD_SIGNATURE);

    /* A nonzero field of module_signature: mod_check_sig refuses it. */
    copy(k_mod_rsa, n)[info + 5] = 1;
    WGT_CHECK_EQ(check(g_buf, n, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_ALG_OK);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);

    /* Another id_type (the pre-4.3 X.509 format). */
    copy(k_mod_rsa, n)[info + 2] = WGT_MODSIG_ID_X509;
    WGT_CHECK_EQ(check(g_buf, n, &rsa, 1, &ms), WGT_E_UNSUPPORTED);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED);
    WGT_CHECK_EQ(ms.id_type, WGT_MODSIG_ID_X509);

    /* sig_len must leave at least a byte of module. */
    b = copy(k_mod_rsa, n);
    b[info + 8] = (uint8_t)(info >> 24);
    b[info + 9] = (uint8_t)(info >> 16);
    b[info + 10] = (uint8_t)(info >> 8);
    b[info + 11] = (uint8_t)info;
    WGT_CHECK_EQ(check(b, n, &rsa, 1, &ms), WGT_E_MALFORMED);
    b[info + 11] = (uint8_t)(info - 1);
    WGT_CHECK(check(b, n, &rsa, 1, &ms) != WGT_OK);
    WGT_CHECK_EQ(ms.module_len, 1);
    b[info + 8] = 0xFF;
    WGT_CHECK_EQ(check(b, n, &rsa, 1, &ms), WGT_E_MALFORMED);

    /* One byte too short: the SignedData starts a byte late. */
    b = copy(k_mod_rsa, n);
    b[info + 11]--;
    WGT_CHECK_EQ(check(b, n, &rsa, 1, &ms), WGT_E_MALFORMED);
    WGT_CHECK_EQ(ms.sig.status, WGT_E_MALFORMED);

    /* sha256WithRSAEncryption verifies, but the kernel takes only rsaEncryption. */
    b = copy(k_mod_rsa, n);
    off = find(b, n, FX_MOD_LEN, rsa_oid, sizeof rsa_oid);
    WGT_CHECK(off != 0);
    b[off + sizeof rsa_oid - 1] = 0x0B;
    WGT_CHECK_EQ(check(b, n, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED | WGT_MS_INFO_OK);
    WGT_CHECK_EQ(ms.sig.signer.flags, k_trusted | WGT_AC_S_VALID);

    /* No marker, or too short for one: not signed. */
    copy(k_mod_rsa, n)[n - 2] ^= 1;
    WGT_CHECK_EQ(check(g_buf, n, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, 0);
    WGT_CHECK_EQ(ms.sig.status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(ms.sig.signer.status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(ms.sig.signer.trust_status, WGT_E_NOT_FOUND);
    WGT_CHECK_EQ(ms.key_index, -1);
    WGT_CHECK_EQ(check(k_mod_rsa + n - (TRAILER - 1), TRAILER - 1, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, 0);
    /* The marker alone, with nothing before the structure. */
    WGT_CHECK_EQ(check(k_mod_rsa + n - TRAILER, TRAILER, &rsa, 1, &ms), WGT_E_MALFORMED);
    WGT_CHECK_EQ(ms.flags, WGT_MS_SIGNED);

    /* A module inside a larger range. */
    memset(g_buf, 0xA5, sizeof g_buf);
    memcpy(g_buf + 16, k_mod_rsa, n);
    wgt_mem_reader_init(&m, wgt_span_make(g_buf, n + 32));
    WGT_CHECK_EQ(wgt_modsig_check(&m.reader, 16, n, &wgt_test_heap, &p, &rsa, 1, &ms), WGT_OK);
    WGT_CHECK_EQ(ms.flags, k_verified);
    WGT_CHECK_EQ(wgt_modsig_check(&m.reader, 16, n + 17, &wgt_test_heap, &p, &rsa, 1, &ms),
                 WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_modsig_check(&m.reader, 16, n, &wgt_test_heap, &p, NULL, 1, &ms),
                 WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_modsig_check(&m.reader, 16, n, &wgt_test_heap, &p, &rsa, 1, NULL),
                 WGT_E_INVALID_ARG);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}

void test_modsig(void)
{
    test_rsa();
    test_ec();
    test_chain();
    test_attrs();
    test_tampered();
}
