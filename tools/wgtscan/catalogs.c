/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * catalogs.c - loading Windows catalog files and indexing their members.
 */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_catalog.h"
#include "wgt/wgt_pal.h"
#include "catalogs.h"
#include "walk.h"

#define MAX_FILE (64u * 1024u * 1024u) /* the largest in Windows 11 is under 10 MiB */

typedef struct load_ctx {
    catalogs *c;
    const wgt_ac_params *p;
    size_t added;
    wgt_status st; /* the first failure that stops the load (no memory) */
} load_ctx;

static wgt_status read_file(const char *path, uint8_t **buf, size_t *len)
{
    wgt_file *f;
    wgt_status st;

    st = wgt_file_open(path, &f);
    if (WGT_FAILED(st))
        return st;
    if (wgt_file_reader(f)->size > MAX_FILE) {
        wgt_file_close(f);
        return WGT_E_UNSUPPORTED;
    }
    *len = (size_t)wgt_file_reader(f)->size;
    *buf = (uint8_t *)malloc(*len ? *len : 1);
    if (*buf == NULL) {
        wgt_file_close(f);
        return WGT_E_NO_MEMORY;
    }
    st = wgt_reader_read_exact(wgt_file_reader(f), 0, *buf, *len);
    wgt_file_close(f);
    if (WGT_FAILED(st)) {
        free(*buf);
        *buf = NULL;
    }
    return st;
}

static wgt_status add_entry(catalogs *c, const wgt_cat_member *m, uint32_t file)
{
    cat_entry *e;

    if (c->n == c->ncap) {
        size_t cap = c->ncap ? c->ncap * 2 : 4096;
        e = (cat_entry *)realloc(c->entries, cap * sizeof *e);
        if (e == NULL)
            return WGT_E_NO_MEMORY;
        c->entries = e;
        c->ncap = cap;
    }
    e = &c->entries[c->n++];
    memset(e, 0, sizeof *e);
    memcpy(e->digest, m->digest.p, m->digest.len);
    e->alg = (uint8_t)m->alg;
    e->len = (uint8_t)m->digest.len;
    e->file = file;
    if (m->alg == WGT_HASH_SHA1)
        c->sha1 = true;
    return WGT_OK;
}

/*
 * Loads one catalog. WGT_E_MALFORMED and the like mean it is not one (the
 * caller counts it); WGT_E_NO_MEMORY stops the load.
 */
static wgt_status load_one(load_ctx *x, const char *path)
{
    catalogs *c = x->c;
    wgt_catalog cat;
    wgt_cat_member m;
    wgt_span der, list;
    cat_file *f;
    uint8_t *buf = NULL;
    size_t len = 0;
    wgt_status st;

    st = read_file(path, &buf, &len);
    if (WGT_FAILED(st))
        return st;
    der = wgt_span_make(buf, len);
    st = wgt_catalog_parse(der, &cat);
    if (WGT_SUCCEEDED(st) && c->count == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 256;
        cat_file *nf = (cat_file *)realloc(c->files, cap * sizeof *nf);
        if (nf == NULL)
            st = WGT_E_NO_MEMORY;
        else {
            c->files = nf;
            c->cap = cap;
        }
    }
    if (WGT_SUCCEEDED(st) && c->count >= 0xFFFFFFFFu)
        st = WGT_E_UNSUPPORTED;
    if (WGT_FAILED(st)) {
        free(buf);
        return st;
    }
    f = &c->files[c->count];
    memset(f, 0, sizeof *f);
    f->path = (char *)malloc(strlen(path) + 1);
    if (f->path == NULL) {
        free(buf);
        return WGT_E_NO_MEMORY;
    }
    strcpy(f->path, path);
    f->version = cat.version;
    f->members = cat.members;
    (void)wgt_catalog_verify(der, wgt_pal_heap(), x->p, &f->sig);

    /* Only PE image hashes are indexed: the scanner checks PE files. */
    list = cat.list;
    while (WGT_SUCCEEDED(st) && wgt_catalog_next(&list, &m) == WGT_OK)
        if (m.kind == WGT_CAT_M_PE && (m.alg == WGT_HASH_SHA1 || m.alg == WGT_HASH_SHA256))
            st = add_entry(c, &m, (uint32_t)c->count);
    c->count++;
    c->members += cat.members;
    free(buf);
    return st;
}

static bool has_cat_suffix(const char *path)
{
    size_t n = strlen(path);
    const char *s;

    if (n < 4)
        return false;
    s = path + n - 4;
    return s[0] == '.' && (s[1] | 0x20) == 'c' && (s[2] | 0x20) == 'a' && (s[3] | 0x20) == 't';
}

static void on_file(void *ctx, const char *path, const walk_entry *e)
{
    load_ctx *x = (load_ctx *)ctx;
    wgt_status st;

    if (WGT_FAILED(x->st) || !has_cat_suffix(path))
        return;
    if (WGT_FAILED(e->status)) {
        x->c->bad++;
        return;
    }
    st = load_one(x, path);
    if (st == WGT_E_NO_MEMORY)
        x->st = st;
    else if (WGT_FAILED(st))
        x->c->bad++;
    else
        x->added++;
}

wgt_status catalogs_load(catalogs *c, const char *path, const wgt_ac_params *p, size_t *added)
{
    load_ctx x;
    wgt_file *f;
    wgt_status st;
    walk_opts opts;

    memset(&x, 0, sizeof x);
    x.c = c;
    x.p = p;
    *added = 0;
    st = wgt_file_open(path, &f);
    if (WGT_SUCCEEDED(st)) {
        /* One file, named on purpose: it must be a catalog. */
        wgt_file_close(f);
        st = load_one(&x, path);
        if (WGT_SUCCEEDED(st))
            *added = 1;
        return st;
    }
    if (st != WGT_E_NOT_REGULAR)
        return st;
    memset(&opts, 0, sizeof opts);
    st = walk_path(path, &opts, on_file, &x);
    *added = x.added;
    return WGT_FAILED(x.st) ? x.st : st;
}

wgt_status catalogs_load_system(catalogs *c, const wgt_ac_params *p, size_t *added)
{
    char *dir = catalogs_system_dir();
    wgt_status st;

    *added = 0;
    if (dir == NULL)
        return WGT_E_UNSUPPORTED;
    st = catalogs_load(c, dir, p, added);
    free(dir);
    return st;
}

static int cmp_key(uint8_t alg, uint8_t len, const uint8_t *digest, const cat_entry *e)
{
    if (alg != e->alg)
        return alg < e->alg ? -1 : 1;
    if (len != e->len)
        return len < e->len ? -1 : 1;
    return memcmp(digest, e->digest, len);
}

static int cmp_entry(const void *a, const void *b)
{
    const cat_entry *x = (const cat_entry *)a, *y = (const cat_entry *)b;
    int r = cmp_key(x->alg, x->len, x->digest, y);

    if (r != 0)
        return r;
    return x->file < y->file ? -1 : x->file > y->file ? 1 : 0;
}

void catalogs_finish(catalogs *c)
{
    if (c->n > 1)
        qsort(c->entries, c->n, sizeof *c->entries, cmp_entry);
}

size_t catalogs_find(const catalogs *c, wgt_hash_alg alg, const uint8_t *digest,
                     const cat_entry **first)
{
    size_t lo = 0, hi = c->n, end;
    size_t len = wgt_hash_size(alg);

    *first = NULL;
    if (len == 0 || len > sizeof c->entries[0].digest)
        return 0;
    while (lo < hi) { /* the first entry not below the key */
        size_t mid = lo + (hi - lo) / 2;
        if (cmp_key((uint8_t)alg, (uint8_t)len, digest, &c->entries[mid]) > 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    for (end = lo; end < c->n && cmp_key((uint8_t)alg, (uint8_t)len, digest, &c->entries[end]) == 0;
         end++)
        ;
    if (end != lo)
        *first = &c->entries[lo];
    return end - lo;
}

void catalogs_free(catalogs *c)
{
    size_t i;

    for (i = 0; i < c->count; i++)
        free(c->files[i].path);
    free(c->files);
    free(c->entries);
    memset(c, 0, sizeof *c);
}
