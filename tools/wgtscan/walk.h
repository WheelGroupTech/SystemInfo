/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * walk.h - recursive filesystem enumeration for the scanner.
 *
 * Symbolic links, junctions, and other reparse points are never followed,
 * so the walk cannot loop.
 */
#ifndef WGTSCAN_WALK_H
#define WGTSCAN_WALK_H

#include "wgt/wgt_status.h"

typedef struct walk_entry {
    wgt_status status;   /* != WGT_OK: the path could not be examined or listed */
    uint64_t size;
    bool has_mode;      /* POSIX: mode is valid */
    uint32_t mode;      /* POSIX st_mode */
} walk_entry;

/* Called for each regular file, and for each path that failed. */
typedef void (*walk_fn)(void *ctx, const char *path, const walk_entry *e);

typedef struct walk_opts {
    bool one_filesystem; /* POSIX: do not descend into other mounts */
} walk_opts;

/* Walks root (a file or directory). Returns the status of examining root itself. */
wgt_status walk_path(const char *root, const walk_opts *opts, walk_fn fn, void *ctx);

#endif /* WGTSCAN_WALK_H */
