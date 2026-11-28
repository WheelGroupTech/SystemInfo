/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_hash.c - portable MD5 (RFC 1321), SHA-1 and SHA-2 (FIPS 180-4).
 *
 * Message schedules are kept as rolling 16-word windows, so the largest
 * stack frame is SHA-512's 128-byte window plus locals.
 */
#include "wgt/wgt_soft_hash.h"

/* SHA-512 round constants. The first 64, truncated to their high 32 bits,
 * are the SHA-256 constants. */
static const uint64_t k512[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
    0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

static const uint64_t iv512[8] = {
    0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
    0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull,
};

static const uint64_t iv384[8] = {
    0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
    0x67332667ffc00b31ull, 0x8eb44a8768581511ull, 0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull,
};

/* SHA-1's initial value; its first four words are also MD5's. */
static const uint32_t iv1[5] = {
    0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u,
};

static const uint32_t k_md5[64] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u,
    0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u,
    0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du,
    0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u, 0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
    0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u,
    0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
    0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u, 0xf4292244u,
    0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu,
    0xeb86d391u,
};

/* MD5 rotation amounts: four per round, repeated four times in each. */
static const uint8_t r_md5[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };

typedef struct soft_state {
    wgt_hash_alg alg;
    uint64_t total;   /* bytes hashed so far */
    size_t used;      /* bytes waiting in buf */
    union {
        uint32_t w32[8];
        uint64_t w64[8];
    } h;
    uint8_t buf[128];
} soft_state;

/* ---- Helpers ----------------------------------------------------------- */

static uint32_t rotl32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }
static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }
static uint64_t rotr64(uint64_t x, unsigned n) { return (x >> n) | (x << (64u - n)); }

static uint32_t ld32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t ld64(const uint8_t *p)
{
    return ((uint64_t)ld32(p) << 32) | (uint64_t)ld32(p + 4);
}

static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void st64(uint8_t *p, uint64_t v)
{
    st32(p, (uint32_t)(v >> 32));
    st32(p + 4, (uint32_t)v);
}

/* MD5 is little-endian throughout. */
static uint32_t ld32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void st32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* ---- Compression functions --------------------------------------------- */

static void md5_block(uint32_t h[4], const uint8_t *p)
{
    uint32_t m[16], a, b, c, d, f, t;
    unsigned i, g;

    for (i = 0; i < 16; i++)
        m[i] = ld32le(p + 4 * i);
    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    for (i = 0; i < 64; i++) {
        if (i < 16) {
            f = (b & c) | (~b & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | (~d & c);
            g = (5u * i + 1u) & 15u;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3u * i + 5u) & 15u;
        } else {
            f = c ^ (b | ~d);
            g = (7u * i) & 15u;
        }
        t = d;
        d = c;
        c = b;
        b += rotl32(a + f + k_md5[i] + m[g], r_md5[((i >> 4) << 2) | (i & 3u)]);
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
}

static void sha1_block(uint32_t h[5], const uint8_t *p)
{
    uint32_t w[16], a, b, c, d, e, f, k, t;
    unsigned i;

    for (i = 0; i < 16; i++)
        w[i] = ld32(p + 4 * i);
    a = h[0];
    b = h[1];
    c = h[2];
    d = h[3];
    e = h[4];
    for (i = 0; i < 80; i++) {
        if (i >= 16) {
            t = w[(i - 3) & 15] ^ w[(i - 8) & 15] ^ w[(i - 14) & 15] ^ w[i & 15];
            w[i & 15] = rotl32(t, 1);
        }
        if (i < 20) {
            f = (b & c) | (~b & d);
            k = 0x5a827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        t = rotl32(a, 5) + f + e + k + w[i & 15];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

static void sha256_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[16], v[8], t1, t2;
    unsigned i, j;

    for (i = 0; i < 16; i++)
        w[i] = ld32(p + 4 * i);
    for (j = 0; j < 8; j++)
        v[j] = h[j];
    for (i = 0; i < 64; i++) {
        if (i >= 16) {
            uint32_t w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            uint32_t s0 = rotr32(w15, 7) ^ rotr32(w15, 18) ^ (w15 >> 3);
            uint32_t s1 = rotr32(w2, 17) ^ rotr32(w2, 19) ^ (w2 >> 10);
            w[i & 15] += s0 + w[(i - 7) & 15] + s1;
        }
        t1 = v[7] + (rotr32(v[4], 6) ^ rotr32(v[4], 11) ^ rotr32(v[4], 25)) +
             ((v[4] & v[5]) ^ (~v[4] & v[6])) + (uint32_t)(k512[i] >> 32) + w[i & 15];
        t2 = (rotr32(v[0], 2) ^ rotr32(v[0], 13) ^ rotr32(v[0], 22)) +
             ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        for (j = 7; j > 0; j--)
            v[j] = v[j - 1];
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (j = 0; j < 8; j++)
        h[j] += v[j];
}

static void sha512_block(uint64_t h[8], const uint8_t *p)
{
    uint64_t w[16], v[8], t1, t2;
    unsigned i, j;

    for (i = 0; i < 16; i++)
        w[i] = ld64(p + 8 * i);
    for (j = 0; j < 8; j++)
        v[j] = h[j];
    for (i = 0; i < 80; i++) {
        if (i >= 16) {
            uint64_t w15 = w[(i - 15) & 15], w2 = w[(i - 2) & 15];
            uint64_t s0 = rotr64(w15, 1) ^ rotr64(w15, 8) ^ (w15 >> 7);
            uint64_t s1 = rotr64(w2, 19) ^ rotr64(w2, 61) ^ (w2 >> 6);
            w[i & 15] += s0 + w[(i - 7) & 15] + s1;
        }
        t1 = v[7] + (rotr64(v[4], 14) ^ rotr64(v[4], 18) ^ rotr64(v[4], 41)) +
             ((v[4] & v[5]) ^ (~v[4] & v[6])) + k512[i] + w[i & 15];
        t2 = (rotr64(v[0], 28) ^ rotr64(v[0], 34) ^ rotr64(v[0], 39)) +
             ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        for (j = 7; j > 0; j--)
            v[j] = v[j - 1];
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (j = 0; j < 8; j++)
        h[j] += v[j];
}

static size_t block_size(wgt_hash_alg alg)
{
    return alg == WGT_HASH_SHA384 || alg == WGT_HASH_SHA512 ? 128u : 64u;
}

static void compress(soft_state *s, const uint8_t *p)
{
    switch (s->alg) {
    case WGT_HASH_MD5:
        md5_block(s->h.w32, p);
        break;
    case WGT_HASH_SHA1:
        sha1_block(s->h.w32, p);
        break;
    case WGT_HASH_SHA256:
        sha256_block(s->h.w32, p);
        break;
    default:
        sha512_block(s->h.w64, p);
        break;
    }
}

/* ---- Provider ---------------------------------------------------------- */

static wgt_status soft_init(void *ctx, void *state, wgt_hash_alg alg)
{
    soft_state *s = (soft_state *)state;
    unsigned i;

    WGT_UNUSED(ctx);
    if (s == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(s, 0, sizeof *s);
    s->alg = alg;
    switch (alg) {
    case WGT_HASH_MD5:
        for (i = 0; i < 4; i++)
            s->h.w32[i] = iv1[i];
        return WGT_OK;
    case WGT_HASH_SHA1:
        for (i = 0; i < 5; i++)
            s->h.w32[i] = iv1[i];
        return WGT_OK;
    case WGT_HASH_SHA256:
        for (i = 0; i < 8; i++)
            s->h.w32[i] = (uint32_t)(iv512[i] >> 32);
        return WGT_OK;
    case WGT_HASH_SHA384:
        for (i = 0; i < 8; i++)
            s->h.w64[i] = iv384[i];
        return WGT_OK;
    case WGT_HASH_SHA512:
        for (i = 0; i < 8; i++)
            s->h.w64[i] = iv512[i];
        return WGT_OK;
    case WGT_HASH_NONE:
    default:
        return WGT_E_UNSUPPORTED;
    }
}

static wgt_status soft_update(void *ctx, void *state, const void *data, size_t len)
{
    soft_state *s = (soft_state *)state;
    const uint8_t *p = (const uint8_t *)data;
    size_t bs, take;

    WGT_UNUSED(ctx);
    if (s == NULL || (p == NULL && len != 0))
        return WGT_E_INVALID_ARG;
    bs = block_size(s->alg);
    if ((uint64_t)len > WGT_U64_MAX - s->total)
        return WGT_E_OVERFLOW;
    s->total += (uint64_t)len;

    if (s->used != 0) {
        take = bs - s->used < len ? bs - s->used : len;
        wgt_memcpy(s->buf + s->used, p, take);
        s->used += take;
        p += take;
        len -= take;
        if (s->used < bs)
            return WGT_OK;
        compress(s, s->buf);
        s->used = 0;
    }
    while (len >= bs) {
        compress(s, p);
        p += bs;
        len -= bs;
    }
    if (len != 0) {
        wgt_memcpy(s->buf, p, len);
        s->used = len;
    }
    return WGT_OK;
}

static wgt_status soft_final(void *ctx, void *state, uint8_t *digest, size_t len)
{
    soft_state *s = (soft_state *)state;
    size_t bs, lenpos, n, i;

    WGT_UNUSED(ctx);
    if (s == NULL || digest == NULL)
        return WGT_E_INVALID_ARG;
    n = wgt_hash_size(s->alg);
    if (len < n) {
        wgt_memset(s, 0, sizeof *s);
        return WGT_E_BUFFER_TOO_SMALL;
    }
    bs = block_size(s->alg);
    lenpos = bs - (bs == 128u ? 16u : 8u);

    /* Padding: 0x80, zeros, then the bit length, big-endian for SHA and
     * little-endian for MD5 (the high 64 bits of SHA-512's 128-bit length
     * are total >> 61). */
    s->buf[s->used++] = 0x80;
    if (s->used > lenpos) {
        wgt_memset(s->buf + s->used, 0, bs - s->used);
        compress(s, s->buf);
        s->used = 0;
    }
    wgt_memset(s->buf + s->used, 0, lenpos - s->used);
    if (s->alg == WGT_HASH_MD5) {
        st32le(s->buf + 56, (uint32_t)(s->total << 3));
        st32le(s->buf + 60, (uint32_t)(s->total >> 29));
    } else {
        if (bs == 128u)
            st64(s->buf + lenpos, s->total >> 61);
        st64(s->buf + bs - 8, s->total << 3);
    }
    compress(s, s->buf);

    if (s->alg == WGT_HASH_MD5) {
        for (i = 0; i < 4; i++)
            st32le(digest + 4 * i, s->h.w32[i]);
    } else if (bs == 128u) {
        for (i = 0; i < n / 8; i++)
            st64(digest + 8 * i, s->h.w64[i]);
    } else {
        for (i = 0; i < n / 4; i++)
            st32(digest + 4 * i, s->h.w32[i]);
    }
    wgt_memset(s, 0, sizeof *s);
    return WGT_OK;
}

static void soft_abort(void *ctx, void *state)
{
    WGT_UNUSED(ctx);
    if (state != NULL)
        wgt_memset(state, 0, sizeof(soft_state));
}

static const wgt_hash_provider g_soft = {
    NULL, sizeof(soft_state), soft_init, soft_update, soft_final, soft_abort,
};

const wgt_hash_provider *wgt_soft_hash_provider(void)
{
    return &g_soft;
}
