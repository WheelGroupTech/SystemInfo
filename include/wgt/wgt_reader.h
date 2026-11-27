/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_reader.h - positional, read-only access to a file or buffer.
 *
 * Parsers see a file only through an wgt_reader. The PAL supplies one backed
 * by a Win32 HANDLE, a POSIX fd, a kernel FILE_OBJECT or vnode, or memory.
 * Files may be far larger than memory, so parsers read windows of a file
 * rather than mapping all of it.
 */
#ifndef WGT_READER_H
#define WGT_READER_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/*
 * Reads up to len bytes at offset into buf and stores the count in *got.
 * May return fewer bytes than asked; *got == 0 with WGT_OK means end of data.
 * Must never report more than len.
 */
typedef wgt_status (*wgt_read_at_fn)(void *ctx, uint64_t offset, void *buf,
                                   size_t len, size_t *got);

typedef struct wgt_reader {
    void *ctx;
    uint64_t size;          /* size of the data in bytes */
    wgt_read_at_fn read_at;
} wgt_reader;

/*
 * Reads up to len bytes at offset, retrying short reads, and stops at
 * r->size. *got receives the count, which is less than len only at the end
 * of the data.
 */
wgt_status wgt_reader_read(const wgt_reader *r, uint64_t offset, void *buf,
                         size_t len, size_t *got);

/* As wgt_reader_read, but fails with WGT_E_TRUNCATED unless all len bytes are read. */
wgt_status wgt_reader_read_exact(const wgt_reader *r, uint64_t offset, void *buf,
                               size_t len);

/* A reader over memory. The bytes must outlive the reader. */
typedef struct wgt_mem_reader {
    wgt_reader reader;
    wgt_span data;
} wgt_mem_reader;

void wgt_mem_reader_init(wgt_mem_reader *m, wgt_span data);

WGT_END_DECLS

#endif /* WGT_READER_H */
