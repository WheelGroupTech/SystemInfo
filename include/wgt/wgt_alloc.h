/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_alloc.h - the allocator contract for common code.
 *
 * Core code never calls malloc, ExAllocatePool2, kmalloc, or kmem_alloc.
 * Any function that needs memory takes a const wgt_alloc * supplied by the
 * caller's PAL.
 *
 * free_fn receives the original size because some kernels need it
 * (NetBSD and Solaris kmem_free take a size argument).
 */
#ifndef WGT_ALLOC_H
#define WGT_ALLOC_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_checked.h"

typedef struct wgt_alloc {
    void *ctx;
    /* Returns NULL on failure. Memory is not required to be zeroed. */
    void *(*alloc_fn)(void *ctx, size_t size);
    /* 'size' must equal the size passed to alloc_fn. ptr may be NULL. */
    void (*free_fn)(void *ctx, void *ptr, size_t size);
} wgt_alloc;

WGT_INLINE void *wgt_alloc_bytes(const wgt_alloc *a, size_t size)
{
    if (a == NULL || size == 0)
        return NULL;
    return a->alloc_fn(a->ctx, size);
}

/* Allocates count * elem bytes; fails cleanly on overflow. */
WGT_INLINE void *wgt_alloc_array(const wgt_alloc *a, size_t count, size_t elem)
{
    size_t total;
    if (!wgt_mul_size(count, elem, &total))
        return NULL;
    return wgt_alloc_bytes(a, total);
}

WGT_INLINE void wgt_free_bytes(const wgt_alloc *a, void *ptr, size_t size)
{
    if (a != NULL && ptr != NULL)
        a->free_fn(a->ctx, ptr, size);
}

#endif /* WGT_ALLOC_H */
