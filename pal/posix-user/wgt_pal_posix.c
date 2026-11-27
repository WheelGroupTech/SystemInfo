/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pal_posix.c - user-space PAL for Linux, macOS, the BSDs, and Solaris.
 */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#if defined(__APPLE__)
/* macOS hides O_NOFOLLOW and other flags once _POSIX_C_SOURCE is set. */
#  define _DARWIN_C_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "wgt/wgt_pal.h"

/* ---- Heap -------------------------------------------------------------- */

static void *heap_alloc(void *ctx, size_t size)
{
    WGT_UNUSED(ctx);
    return malloc(size);
}

static void heap_free(void *ctx, void *ptr, size_t size)
{
    WGT_UNUSED(ctx);
    WGT_UNUSED(size);
    free(ptr);
}

static const wgt_alloc g_heap = { NULL, heap_alloc, heap_free };

const wgt_alloc *wgt_pal_heap(void)
{
    return &g_heap;
}

/* ---- Errors ------------------------------------------------------------ */

wgt_status wgt_posix_status(int err)
{
    switch (err) {
    case 0:
        return WGT_OK;
    case ENOENT:
    case ENOTDIR:
    case ENAMETOOLONG:
        return WGT_E_NOT_FOUND;
    case EACCES:
    case EPERM:
        return WGT_E_ACCESS;
    case ENOMEM:
        return WGT_E_NO_MEMORY;
    case ELOOP: /* O_NOFOLLOW on a symbolic link */
        return WGT_E_NOT_REGULAR;
    default:
        return WGT_E_IO;
    }
}

/* ---- Files ------------------------------------------------------------- */

struct wgt_file {
    wgt_reader reader;
    int fd;
};

static wgt_status file_read_at(void *ctx, uint64_t offset, void *buf, size_t len,
                              size_t *got)
{
    wgt_file *f = (wgt_file *)ctx;
    ssize_t n;

    *got = 0;
    if (offset > (uint64_t)INT64_MAX)
        return WGT_OK; /* beyond any off_t: treat as end of file */
    if (len > 0x40000000u)
        len = 0x40000000u;
    do {
        n = pread(f->fd, buf, len, (off_t)offset);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return wgt_posix_status(errno);
    *got = (size_t)n;
    return WGT_OK;
}

wgt_status wgt_file_open(const char *path, wgt_file **out)
{
    struct stat st;
    wgt_file *f;
    int fd, err;

    if (path == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    *out = NULL;

    /* O_NONBLOCK keeps a FIFO swapped in after the walk from blocking us;
     * it has no effect on regular files. */
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return wgt_posix_status(errno);

    if (fstat(fd, &st) != 0) {
        err = errno;
        close(fd);
        return wgt_posix_status(err);
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return WGT_E_NOT_REGULAR;
    }

    f = (wgt_file *)malloc(sizeof *f);
    if (f == NULL) {
        close(fd);
        return WGT_E_NO_MEMORY;
    }
    f->fd = fd;
    f->reader.ctx = f;
    f->reader.size = (uint64_t)st.st_size;
    f->reader.read_at = file_read_at;
    *out = f;
    return WGT_OK;
}

const wgt_reader *wgt_file_reader(const wgt_file *f)
{
    return &f->reader;
}

void wgt_file_close(wgt_file *f)
{
    if (f == NULL)
        return;
    close(f->fd);
    free(f);
}
