/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_macho.h - the load commands of a single-architecture Mach-O image,
 * as far as its code signature needs them.
 *
 * The image is a range of a file: the whole file for a thin Mach-O, or one
 * slice of a universal one (see wgt_fat_slice_get). Offsets reported here
 * are relative to the start of the image, as Mach-O offsets are.
 */
#ifndef WGT_MACHO_H
#define WGT_MACHO_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* Largest load command area read (sizeofcmds). */
#define WGT_MACHO_MAX_CMDS (4u * 1024u * 1024u)

/* wgt_macho.flags */
#define WGT_MACHO_F_SIGNED     0x01u /* LC_CODE_SIGNATURE is present */
#define WGT_MACHO_F_INFO_PLIST 0x02u /* a __TEXT,__info_plist section is present */
#define WGT_MACHO_F_TEXT       0x04u /* a __TEXT segment is present */
#define WGT_MACHO_F_LINKEDIT   0x08u /* a __LINKEDIT segment is present */
#define WGT_MACHO_F_SIG_OUTSIDE_LINKEDIT 0x10u /* the signature is not inside __LINKEDIT */

typedef struct wgt_macho {
    uint8_t bits;          /* 32 or 64 */
    wgt_endian endian;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t filetype;     /* MH_EXECUTE (2), MH_DYLIB (6), MH_BUNDLE (8), ... */
    uint32_t mh_flags;     /* the header's flags */
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t flags;        /* WGT_MACHO_F_* */
    uint32_t sig_off;      /* LC_CODE_SIGNATURE dataoff */
    uint32_t sig_size;     /* LC_CODE_SIGNATURE datasize */
    uint64_t text_off;     /* __TEXT fileoff */
    uint64_t text_size;    /* __TEXT filesize */
    uint64_t linkedit_off; /* __LINKEDIT fileoff */
    uint64_t linkedit_size;
    uint64_t info_off;     /* __TEXT,__info_plist file offset */
    uint64_t info_size;    /* and size */
} wgt_macho;

/*
 * Reads the header and load commands of the Mach-O image that occupies
 * size bytes of r from base. Fails with WGT_E_INVALID_ARG when the image
 * does not start with a Mach-O magic number, WGT_E_TRUNCATED when the
 * header or load commands run past the image, WGT_E_MALFORMED for a load
 * command that does not fit its area or is not aligned, a second
 * LC_CODE_SIGNATURE, or a signature or section outside the image, and
 * WGT_E_UNSUPPORTED for a load command area over WGT_MACHO_MAX_CMDS.
 * The load commands are read into memory from a.
 */
wgt_status wgt_macho_parse(const wgt_reader *r, uint64_t base, uint64_t size,
                           const wgt_alloc *a, wgt_macho *out);

WGT_END_DECLS

#endif /* WGT_MACHO_H */
