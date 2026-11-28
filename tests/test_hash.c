/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Tests for the portable hash provider against RFC 1321 and FIPS 180
 * test vectors. */
#include <stdio.h>
#include <string.h>

#include "wgt_test.h"

#include "wgt/wgt_soft_hash.h"

static const char k_two_block[] =
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
static const char k_two_block_512[] =
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopq"
    "klmnopqrlmnopqrsmnopqrstnopqrstu";

/* A provider that supports nothing, as a platform provider without some
 * algorithm would; wgt_hash_span must pass its refusal on. */
static wgt_status refuse_init(void *ctx, void *state, wgt_hash_alg alg)
{
    (void)ctx;
    (void)state;
    (void)alg;
    return WGT_E_UNSUPPORTED;
}

static wgt_status refuse_update(void *ctx, void *state, const void *data, size_t len)
{
    (void)ctx;
    (void)state;
    (void)data;
    (void)len;
    return WGT_E_INVALID_ARG;
}

static wgt_status refuse_final(void *ctx, void *state, uint8_t *digest, size_t len)
{
    (void)ctx;
    (void)state;
    (void)digest;
    (void)len;
    return WGT_E_INVALID_ARG;
}

static void refuse_abort(void *ctx, void *state)
{
    (void)ctx;
    (void)state;
}

static const wgt_hash_provider k_refusing = {
    NULL, 8, refuse_init, refuse_update, refuse_final, refuse_abort,
};

static void to_hex(const uint8_t *d, size_t n, char *out)
{
    size_t i;
    for (i = 0; i < n; i++)
        snprintf(out + 2 * i, 3, "%02x", (unsigned)d[i]);
    out[2 * n] = '\0';
}

/* One-shot digest of p[0..n) as lowercase hex. */
static void digest_hex(wgt_hash_alg alg, const void *p, size_t n, char *out)
{
    uint8_t d[WGT_HASH_MAX_SIZE];
    out[0] = '\0';
    WGT_CHECK(wgt_hash_span(wgt_soft_hash_provider(), &wgt_test_heap, alg,
                            wgt_span_make(p, n), d, sizeof d) == WGT_OK);
    to_hex(d, wgt_hash_size(alg), out);
}

static bool vector(wgt_hash_alg alg, const char *msg, const char *want)
{
    char h[2 * WGT_HASH_MAX_SIZE + 1];
    digest_hex(alg, msg, strlen(msg), h);
    if (strcmp(h, want) != 0) {
        fprintf(stderr, "  %s(\"%.16s...\") = %s\n", wgt_hash_name(alg), msg, h);
        return false;
    }
    return true;
}

/* Hashes one million 'a' in chunks of `chunk` bytes. */
static bool million_a(wgt_hash_alg alg, size_t chunk, const char *want)
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    uint64_t state[64]; /* aligned for the provider */
    uint8_t block[1000], d[WGT_HASH_MAX_SIZE];
    char h[2 * WGT_HASH_MAX_SIZE + 1];
    size_t left = 1000000;

    if (hp->state_size > sizeof state || chunk > sizeof block)
        return false;
    memset(block, 'a', sizeof block);
    if (hp->init_fn(hp->ctx, state, alg) != WGT_OK)
        return false;
    while (left != 0) {
        size_t n = left < chunk ? left : chunk;
        if (hp->update_fn(hp->ctx, state, block, n) != WGT_OK)
            return false;
        left -= n;
    }
    if (hp->final_fn(hp->ctx, state, d, sizeof d) != WGT_OK)
        return false;
    to_hex(d, wgt_hash_size(alg), h);
    return strcmp(h, want) == 0;
}

/* Every two-part split of msg must give the same digest as one update. */
static bool splits_agree(wgt_hash_alg alg, const char *msg)
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    uint64_t state[64];
    uint8_t whole[WGT_HASH_MAX_SIZE], part[WGT_HASH_MAX_SIZE];
    size_t n = strlen(msg), k;

    if (hp->state_size > sizeof state)
        return false;
    if (wgt_hash_span(hp, &wgt_test_heap, alg, wgt_span_make(msg, n), whole,
                      sizeof whole) != WGT_OK)
        return false;
    for (k = 0; k <= n; k++) {
        if (hp->init_fn(hp->ctx, state, alg) != WGT_OK ||
            hp->update_fn(hp->ctx, state, msg, k) != WGT_OK ||
            hp->update_fn(hp->ctx, state, msg + k, n - k) != WGT_OK ||
            hp->final_fn(hp->ctx, state, part, sizeof part) != WGT_OK ||
            memcmp(whole, part, wgt_hash_size(alg)) != 0)
            return false;
    }
    return true;
}

void test_hash(void)
{
    const wgt_hash_provider *hp = wgt_soft_hash_provider();
    uint64_t state[64];
    uint8_t d[WGT_HASH_MAX_SIZE];

    WGT_CHECK(hp->state_size <= sizeof state);

    /* RFC 1321 appendix A.5. */
    WGT_CHECK(vector(WGT_HASH_MD5, "", "d41d8cd98f00b204e9800998ecf8427e"));
    WGT_CHECK(vector(WGT_HASH_MD5, "abc", "900150983cd24fb0d6963f7d28e17f72"));
    WGT_CHECK(vector(WGT_HASH_MD5, "abcdefghijklmnopqrstuvwxyz",
                     "c3fcd3d76192e4007dfb496cca67e13b"));
    WGT_CHECK(vector(WGT_HASH_MD5,
                     "1234567890123456789012345678901234567890"
                     "1234567890123456789012345678901234567890",
                     "57edf4a22be3c955ac49da2e2107b67a"));
    WGT_CHECK(vector(WGT_HASH_MD5, k_two_block, "8215ef0796a20bcaaae116d3876c664a"));

    WGT_CHECK(vector(WGT_HASH_SHA1, "", "da39a3ee5e6b4b0d3255bfef95601890afd80709"));
    WGT_CHECK(vector(WGT_HASH_SHA1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"));
    WGT_CHECK(vector(WGT_HASH_SHA1, k_two_block, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"));

    WGT_CHECK(vector(WGT_HASH_SHA256, "",
                     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    WGT_CHECK(vector(WGT_HASH_SHA256, "abc",
                     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    WGT_CHECK(vector(WGT_HASH_SHA256, k_two_block,
                     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    WGT_CHECK(vector(WGT_HASH_SHA384, "",
                     "38b060a751ac96384cd9327eb1b1e36a21fdb71114be0743"
                     "4c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"));
    WGT_CHECK(vector(WGT_HASH_SHA384, "abc",
                     "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
                     "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"));
    WGT_CHECK(vector(WGT_HASH_SHA384, k_two_block_512,
                     "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2"
                     "2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"));

    WGT_CHECK(vector(WGT_HASH_SHA512, "",
                     "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
                     "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"));
    WGT_CHECK(vector(WGT_HASH_SHA512, "abc",
                     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                     "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
    WGT_CHECK(vector(WGT_HASH_SHA512, k_two_block_512,
                     "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
                     "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"));

    /* Odd chunk sizes exercise the partial-block buffer. */
    WGT_CHECK(million_a(WGT_HASH_MD5, 61, "7707d6ae4e027c70eea2a935c2296f21"));
    WGT_CHECK(million_a(WGT_HASH_SHA1, 997, "34aa973cd4c4daa4f61eeb2bdbad27316534016f"));
    WGT_CHECK(million_a(WGT_HASH_SHA256, 63,
                        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    WGT_CHECK(million_a(WGT_HASH_SHA384, 129,
                        "9d0e1809716474cb086e834e310a4a1ced149e9c00f24852"
                        "7972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985"));
    WGT_CHECK(million_a(WGT_HASH_SHA512, 1000,
                        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
                        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"));

    WGT_CHECK(splits_agree(WGT_HASH_MD5, k_two_block));
    WGT_CHECK(splits_agree(WGT_HASH_SHA1, k_two_block));
    WGT_CHECK(splits_agree(WGT_HASH_SHA256, k_two_block));
    WGT_CHECK(splits_agree(WGT_HASH_SHA384, k_two_block_512));
    WGT_CHECK(splits_agree(WGT_HASH_SHA512, k_two_block_512));

    /* Contract edges. */
    WGT_CHECK(hp->init_fn(hp->ctx, state, WGT_HASH_NONE) == WGT_E_UNSUPPORTED);
    WGT_CHECK(hp->init_fn(hp->ctx, state, (wgt_hash_alg)99) == WGT_E_UNSUPPORTED);
    WGT_CHECK(hp->init_fn(hp->ctx, state, WGT_HASH_SHA256) == WGT_OK);
    WGT_CHECK(hp->final_fn(hp->ctx, state, d, 31) == WGT_E_BUFFER_TOO_SMALL);
    WGT_CHECK(wgt_hash_span(hp, &wgt_test_heap, WGT_HASH_SHA256, wgt_span_make("", 0), d,
                            16) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_hash_span(hp, &wgt_test_heap, WGT_HASH_NONE, wgt_span_make("", 0), d,
                            sizeof d) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_hash_span(&k_refusing, &wgt_test_heap, WGT_HASH_SHA256,
                            wgt_span_make("", 0), d, sizeof d) == WGT_E_UNSUPPORTED);
    WGT_CHECK(hp->init_fn(hp->ctx, state, WGT_HASH_MD5) == WGT_OK);
    WGT_CHECK(hp->final_fn(hp->ctx, state, d, 15) == WGT_E_BUFFER_TOO_SMALL);
    WGT_CHECK_EQ(wgt_hash_size(WGT_HASH_SHA384), 48);
    WGT_CHECK(strcmp(wgt_hash_name(WGT_HASH_SHA512), "sha512") == 0);
    WGT_CHECK(strcmp(wgt_hash_name((wgt_hash_alg)99), "unknown") == 0);
    WGT_CHECK_EQ(wgt_test_live_allocs(), 0);
}
