/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * decompress.h - compressed kernel modules (.ko.xz, .ko.zst, .ko.gz). A
 * module is signed before it is compressed, so its signature is inside the
 * compressed data. These are read whole into memory with the system's
 * liblzma, libzstd, or zlib, where the build found them
 * (WGTSCAN_HAVE_LZMA, WGTSCAN_HAVE_ZSTD, WGTSCAN_HAVE_ZLIB).
 */
#ifndef WGTSCAN_DECOMPRESS_H
#define WGTSCAN_DECOMPRESS_H

#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"

/* Largest compressed file read, and largest output. */
#define COMP_MAX_IN  (64u * 1024u * 1024u)
#define COMP_MAX_OUT (512u * 1024u * 1024u)

typedef enum comp_kind { COMP_NONE = 0, COMP_XZ, COMP_ZSTD, COMP_GZIP } comp_kind;

/*
 * The compression of a kernel module: path names a module (it ends with
 * .ko.xz, .ko.zst, or .ko.gz) and rd starts with that format's magic
 * number. COMP_NONE otherwise.
 */
comp_kind comp_detect(const char *path, const wgt_reader *rd);

/* "xz", "zstd", or "gzip". */
const char *comp_name(comp_kind k);

/*
 * Decompresses the whole of rd into a malloc'd buffer (*out, *len), which
 * the caller frees. WGT_E_UNSUPPORTED when the build lacks the library or
 * the data is over the limits, WGT_E_MALFORMED when it does not decode,
 * WGT_E_NO_MEMORY, WGT_E_IO.
 */
wgt_status comp_read(comp_kind k, const wgt_reader *rd, uint8_t **out, size_t *len);

#endif /* WGTSCAN_DECOMPRESS_H */
