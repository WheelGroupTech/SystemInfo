/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * decompress.c - compressed kernel modules, through the system's
 * liblzma, libzstd, and zlib where the build found them.
 */
#include <stdlib.h>
#include <string.h>

#include "decompress.h"

#if defined(WGTSCAN_HAVE_LZMA)
#  include <lzma.h>
#endif
#if defined(WGTSCAN_HAVE_ZSTD)
#  include <zstd.h>
#endif
#if defined(WGTSCAN_HAVE_ZLIB)
#  include <zlib.h>
#endif

static const struct {
    comp_kind kind;
    const char *suffix;
    const char *name;
    uint8_t magic_len;
    uint8_t magic[6];
} k_kinds[] = {
    { COMP_XZ, ".ko.xz", "xz", 6, { 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00 } },
    { COMP_ZSTD, ".ko.zst", "zstd", 4, { 0x28, 0xB5, 0x2F, 0xFD } },
    { COMP_GZIP, ".ko.gz", "gzip", 2, { 0x1F, 0x8B } },
};

static bool ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), k = strlen(suffix);
    return n >= k && strcmp(s + n - k, suffix) == 0;
}

comp_kind comp_detect(const char *path, const wgt_reader *rd)
{
    uint8_t head[6];
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k_kinds); i++) {
        if (!ends_with(path, k_kinds[i].suffix))
            continue;
        if (rd->size < k_kinds[i].magic_len ||
            WGT_FAILED(wgt_reader_read_exact(rd, 0, head, k_kinds[i].magic_len)) ||
            memcmp(head, k_kinds[i].magic, k_kinds[i].magic_len) != 0)
            return COMP_NONE;
        return k_kinds[i].kind;
    }
    return COMP_NONE;
}

const char *comp_name(comp_kind k)
{
    size_t i;

    for (i = 0; i < WGT_ARRAY_COUNT(k_kinds); i++)
        if (k_kinds[i].kind == k)
            return k_kinds[i].name;
    return "none";
}

#if defined(WGTSCAN_HAVE_LZMA) || defined(WGTSCAN_HAVE_ZSTD) || defined(WGTSCAN_HAVE_ZLIB)
/* An output buffer that doubles as it fills, up to COMP_MAX_OUT. */
typedef struct outbuf {
    uint8_t *p;
    size_t used, cap;
} outbuf;

static wgt_status out_grow(outbuf *o, size_t hint)
{
    size_t cap = o->cap == 0 ? (hint < 65536u ? 65536u : hint) : o->cap * 2u;
    uint8_t *p;

    if (o->cap >= COMP_MAX_OUT)
        return WGT_E_UNSUPPORTED;
    if (cap > COMP_MAX_OUT)
        cap = COMP_MAX_OUT;
    p = (uint8_t *)realloc(o->p, cap);
    if (p == NULL)
        return WGT_E_NO_MEMORY;
    o->p = p;
    o->cap = cap;
    return WGT_OK;
}
#endif

#if defined(WGTSCAN_HAVE_LZMA)
static wgt_status read_xz(const uint8_t *in, size_t n, outbuf *o)
{
    lzma_stream z = LZMA_STREAM_INIT;
    wgt_status st = WGT_OK;
    lzma_ret ret;

    if (lzma_stream_decoder(&z, UINT64_MAX, LZMA_CONCATENATED) != LZMA_OK)
        return WGT_E_NO_MEMORY;
    z.next_in = in;
    z.avail_in = n;
    for (;;) {
        if (o->used == o->cap && WGT_FAILED(st = out_grow(o, n * 4u)))
            break;
        z.next_out = o->p + o->used;
        z.avail_out = o->cap - o->used;
        ret = lzma_code(&z, LZMA_FINISH);
        o->used = o->cap - z.avail_out;
        if (ret == LZMA_STREAM_END)
            break;
        if (ret != LZMA_OK) {
            st = ret == LZMA_MEM_ERROR ? WGT_E_NO_MEMORY : WGT_E_MALFORMED;
            break;
        }
    }
    lzma_end(&z);
    return st;
}
#endif

#if defined(WGTSCAN_HAVE_ZSTD)
static wgt_status read_zstd(const uint8_t *in, size_t n, outbuf *o)
{
    ZSTD_DCtx *d = ZSTD_createDCtx();
    ZSTD_inBuffer src = { in, n, 0 };
    ZSTD_outBuffer dst;
    wgt_status st = WGT_OK;
    size_t r;

    if (d == NULL)
        return WGT_E_NO_MEMORY;
    for (;;) {
        if (o->used == o->cap && WGT_FAILED(st = out_grow(o, n * 4u)))
            break;
        dst.dst = o->p;
        dst.size = o->cap;
        dst.pos = o->used;
        r = ZSTD_decompressStream(d, &dst, &src);
        o->used = dst.pos;
        if (ZSTD_isError(r)) {
            st = WGT_E_MALFORMED;
            break;
        }
        if (src.pos == src.size && r == 0)
            break; /* every frame is complete */
        if (src.pos == src.size && dst.pos < dst.size) {
            st = WGT_E_MALFORMED; /* the input ends inside a frame */
            break;
        }
    }
    ZSTD_freeDCtx(d);
    return st;
}
#endif

#if defined(WGTSCAN_HAVE_ZLIB)
static wgt_status read_gzip(const uint8_t *in, size_t n, outbuf *o)
{
    z_stream z;
    wgt_status st = WGT_OK;
    int ret;

    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK)
        return WGT_E_NO_MEMORY;
    z.next_in = (Bytef *)(uintptr_t)in;
    z.avail_in = (uInt)n; /* n is at most COMP_MAX_IN */
    for (;;) {
        if (o->used == o->cap && WGT_FAILED(st = out_grow(o, n * 4u)))
            break;
        z.next_out = o->p + o->used;
        z.avail_out = (uInt)(o->cap - o->used);
        ret = inflate(&z, Z_NO_FLUSH);
        o->used = o->cap - z.avail_out;
        if (ret == Z_STREAM_END)
            break;
        if (ret == Z_BUF_ERROR && z.avail_in == 0 && z.avail_out != 0) {
            st = WGT_E_MALFORMED; /* the input ends inside the stream */
            break;
        }
        if (ret != Z_OK && ret != Z_BUF_ERROR) {
            st = ret == Z_MEM_ERROR ? WGT_E_NO_MEMORY : WGT_E_MALFORMED;
            break;
        }
    }
    inflateEnd(&z);
    return st;
}
#endif

wgt_status comp_read(comp_kind k, const wgt_reader *rd, uint8_t **out, size_t *len)
{
#if defined(WGTSCAN_HAVE_LZMA) || defined(WGTSCAN_HAVE_ZSTD) || defined(WGTSCAN_HAVE_ZLIB)
    outbuf o = { NULL, 0, 0 };
    uint8_t *in;
    size_t n;
    wgt_status st;

    *out = NULL;
    *len = 0;
    if (rd->size > COMP_MAX_IN)
        return WGT_E_UNSUPPORTED;
    n = (size_t)rd->size;
    in = (uint8_t *)malloc(n ? n : 1u);
    if (in == NULL)
        return WGT_E_NO_MEMORY;
    st = wgt_reader_read_exact(rd, 0, in, n);
    if (WGT_SUCCEEDED(st)) {
        switch (k) {
#  if defined(WGTSCAN_HAVE_LZMA)
        case COMP_XZ:   st = read_xz(in, n, &o); break;
#  endif
#  if defined(WGTSCAN_HAVE_ZSTD)
        case COMP_ZSTD: st = read_zstd(in, n, &o); break;
#  endif
#  if defined(WGTSCAN_HAVE_ZLIB)
        case COMP_GZIP: st = read_gzip(in, n, &o); break;
#  endif
        default:        st = WGT_E_UNSUPPORTED; break;
        }
    }
    free(in);
    if (WGT_FAILED(st)) {
        free(o.p);
        return st;
    }
    *out = o.p != NULL ? o.p : (uint8_t *)malloc(1);
    *len = o.used;
    return *out != NULL ? WGT_OK : WGT_E_NO_MEMORY;
#else
    (void)k;
    (void)rd;
    *out = NULL;
    *len = 0;
    return WGT_E_UNSUPPORTED;
#endif
}
