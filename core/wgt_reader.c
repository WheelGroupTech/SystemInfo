/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#include "wgt/wgt_reader.h"
#include "wgt/wgt_checked.h"

wgt_status wgt_reader_read(const wgt_reader *r, uint64_t offset, void *buf,
                         size_t len, size_t *got)
{
    uint8_t *out = (uint8_t *)buf;
    size_t done = 0;
    uint64_t avail;

    if (got == NULL)
        return WGT_E_INVALID_ARG;
    *got = 0;
    if (r == NULL || r->read_at == NULL || (buf == NULL && len != 0))
        return WGT_E_INVALID_ARG;
    if (offset >= r->size || len == 0)
        return WGT_OK;

    avail = r->size - offset;
    if ((uint64_t)len > avail)
        len = (size_t)avail; /* avail < len, so it fits in size_t */

    while (done < len) {
        size_t n = 0;
        wgt_status st = r->read_at(r->ctx, offset + done, out + done, len - done, &n);
        if (WGT_FAILED(st))
            return st;
        if (n > len - done)
            return WGT_E_IO; /* backend broke its contract */
        if (n == 0)
            break; /* data shrank under us; report what we have */
        done += n;
    }
    *got = done;
    return WGT_OK;
}

wgt_status wgt_reader_read_exact(const wgt_reader *r, uint64_t offset, void *buf,
                               size_t len)
{
    size_t got;
    wgt_status st = wgt_reader_read(r, offset, buf, len, &got);
    if (WGT_FAILED(st))
        return st;
    return got == len ? WGT_OK : WGT_E_TRUNCATED;
}

static wgt_status mem_read_at(void *ctx, uint64_t offset, void *buf, size_t len,
                             size_t *got)
{
    const wgt_span *data = (const wgt_span *)ctx;
    size_t off, n;

    *got = 0;
    if (!wgt_u64_to_size(offset, &off) || off >= data->len)
        return WGT_OK;
    n = data->len - off;
    if (n > len)
        n = len;
    wgt_memcpy(buf, data->p + off, n);
    *got = n;
    return WGT_OK;
}

void wgt_mem_reader_init(wgt_mem_reader *m, wgt_span data)
{
    m->data = data;
    m->reader.ctx = &m->data;
    m->reader.size = (uint64_t)data.len;
    m->reader.read_at = mem_read_at;
}
