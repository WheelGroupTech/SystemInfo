/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * walk_posix.c - directory walk with opendir/fstatat for Unix systems.
 */
#define _XOPEN_SOURCE 700 /* POSIX.1-2008 + XSI, for realpath */
#define _FILE_OFFSET_BITS 64

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "wgt/wgt_pal.h"
#include "walk.h"

typedef struct pbuf {
    char *p;
    size_t len, cap; /* excluding the NUL */
} pbuf;

typedef struct walker {
    walk_fn fn;
    void *ctx;
    bool one_fs;
    dev_t root_dev;
} walker;

static bool pbuf_append(pbuf *b, const char *s, size_t n)
{
    if (b->cap - b->len < n + 1) {
        size_t cap = b->cap ? b->cap : 512;
        char *p;
        while (cap - b->len < n + 1)
            cap *= 2;
        p = (char *)realloc(b->p, cap + 1);
        if (p == NULL)
            return false;
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
    return true;
}

static void report_error(walker *w, const char *path, int err)
{
    walk_entry e;
    memset(&e, 0, sizeof e);
    e.status = wgt_posix_status(err);
    w->fn(w->ctx, path, &e);
}

static void report_file(walker *w, const char *path, const struct stat *st)
{
    walk_entry e;
    memset(&e, 0, sizeof e);
    e.status = WGT_OK;
    e.size = st->st_size > 0 ? (uint64_t)st->st_size : 0;
    e.has_mode = true;
    e.mode = (uint32_t)st->st_mode;
    w->fn(w->ctx, path, &e);
}

/* Sets dir to "<first base chars>/<name>". base is never 0. */
static bool join(pbuf *dir, size_t base, const char *name)
{
    dir->len = base;
    dir->p[base] = '\0';
    if (dir->p[base - 1] != '/' && !pbuf_append(dir, "/", 1))
        return false;
    return pbuf_append(dir, name, strlen(name));
}

static void walk_dir(walker *w, pbuf *dir)
{
    size_t base = dir->len;
    struct dirent *de;
    DIR *d = opendir(dir->p);

    if (d == NULL) {
        report_error(w, dir->p, errno);
        return;
    }
    for (;;) {
        struct stat st;
        const char *name;
        int rc, err;

        errno = 0;
        de = readdir(d);
        if (de == NULL) {
            if (errno != 0)
                report_error(w, dir->p, errno);
            break;
        }
        name = de->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))
            continue;
        rc = fstatat(dirfd(d), name, &st, AT_SYMLINK_NOFOLLOW);
        err = errno;
        if (!join(dir, base, name))
            break;
        if (rc != 0)
            report_error(w, dir->p, err);
        else if (S_ISDIR(st.st_mode)) {
            if (!w->one_fs || st.st_dev == w->root_dev)
                walk_dir(w, dir);
        } else if (S_ISREG(st.st_mode))
            report_file(w, dir->p, &st);
        /* symbolic links, devices, FIFOs, and sockets are skipped */
    }
    dir->len = base;
    dir->p[base] = '\0';
    closedir(d);
}

wgt_status walk_path(const char *root, const walk_opts *opts, walk_fn fn, void *ctx)
{
    struct stat st;
    walker w;

    if (stat(root, &st) != 0) /* follow a symlink given explicitly as root */
        return wgt_posix_status(errno);

    w.fn = fn;
    w.ctx = ctx;
    w.one_fs = opts != NULL && opts->one_filesystem;
    w.root_dev = st.st_dev;

    if (S_ISDIR(st.st_mode)) {
        pbuf dir = { NULL, 0, 0 };
        size_t len = strlen(root);
        while (len > 1 && root[len - 1] == '/')
            len--;
        if (pbuf_append(&dir, root, len))
            walk_dir(&w, &dir);
        free(dir.p);
        return WGT_OK;
    }
    if (S_ISREG(st.st_mode)) {
        /* wgt_file_open refuses symlinks, so report the link's target. */
        struct stat lst;
        char *real = NULL;
        if (lstat(root, &lst) == 0 && S_ISLNK(lst.st_mode))
            real = realpath(root, NULL);
        report_file(&w, real != NULL ? real : root, &st);
        free(real);
        return WGT_OK;
    }
    return WGT_E_NOT_REGULAR;
}
