/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * catalogs.h - Windows catalog files for the scanner: each one's signature
 * is checked once as it is loaded, and the PE image hashes it lists go in
 * a sorted index.
 */
#ifndef WGTSCAN_CATALOGS_H
#define WGTSCAN_CATALOGS_H

#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_status.h"

typedef struct cat_file {
    char *path;
    uint32_t version; /* WGT_CAT_V1 or WGT_CAT_V2 */
    uint32_t members;
    wgt_ac_sig sig;   /* wgt_catalog_verify */
} cat_file;

typedef struct cat_entry {
    uint8_t digest[32];
    uint8_t alg;   /* wgt_hash_alg */
    uint8_t len;
    uint32_t file; /* index into catalogs.files */
} cat_entry;

typedef struct catalogs {
    cat_file *files;
    size_t count, cap;
    cat_entry *entries;
    size_t n, ncap;
    size_t bad;     /* .cat files that could not be read or are not catalogs */
    size_t members; /* in all catalogs, of every kind */
    bool sha1;      /* some entry is a SHA-1 image hash */
} catalogs;

/*
 * Loads the catalog file path, or every *.cat file under the directory
 * path, checking each signature with p. *added gets how many loaded; files
 * that are not catalogs are counted in c->bad. Fails only when path itself
 * cannot be read, or for a lack of memory.
 */
wgt_status catalogs_load(catalogs *c, const char *path, const wgt_ac_params *p, size_t *added);

/*
 * Loads the operating system's catalogs (Windows: System32\CatRoot).
 * WGT_E_UNSUPPORTED where there are none.
 */
wgt_status catalogs_load_system(catalogs *c, const wgt_ac_params *p, size_t *added);

/* Sorts the index; call once, after loading and before catalogs_find. */
void catalogs_finish(catalogs *c);

/*
 * The entries for the image hash digest of alg: *first gets the first of
 * the returned number of entries, which are adjacent.
 */
size_t catalogs_find(const catalogs *c, wgt_hash_alg alg, const uint8_t *digest,
                     const cat_entry **first);

void catalogs_free(catalogs *c);

/* The directory that holds the system's catalogs, malloc'd; NULL if none (roots_*.c). */
char *catalogs_system_dir(void);

#endif /* WGTSCAN_CATALOGS_H */
