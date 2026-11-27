/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_detect.h - identify executable file formats from their content.
 *
 * Detection reads at most a few hundred bytes, allocates nothing, and uses
 * well under 1 KB of stack, so it is safe to call from kernel code.
 * It recognises a format and its basic identity (architecture, word size,
 * byte order, image kind); full parsing belongs to the per-format parsers.
 */
#ifndef WGT_DETECT_H
#define WGT_DETECT_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

typedef enum wgt_format {
    WGT_FMT_UNKNOWN = 0,
    WGT_FMT_PE,         /* Windows PE/COFF image (MZ stub + "PE\0\0") */
    WGT_FMT_MZ,         /* DOS MZ with no PE header (DOS, NE, LE, LX) */
    WGT_FMT_ELF,
    WGT_FMT_MACHO,      /* single-architecture Mach-O */
    WGT_FMT_MACHO_FAT,  /* universal (fat) Mach-O */
    WGT_FMT_SCRIPT,     /* starts with "#!" */
    WGT_FMT_JAVA_CLASS,
    WGT_FMT_WASM
} wgt_format;

/* Result flags. */
#define WGT_DF_TRUNCATED   0x0001u /* headers extend past the end of the file */
#define WGT_DF_MALFORMED   0x0002u /* magic matched but header fields are invalid */
#define WGT_DF_DLL         0x0004u /* PE: IMAGE_FILE_DLL */
#define WGT_DF_DOTNET      0x0008u /* PE: has a CLR (.NET) header */
#define WGT_DF_INTERP_CUT  0x0010u /* script: #! line longer than interp[] */

#define WGT_DETECT_INTERP_MAX 128

typedef struct wgt_detect_result {
    wgt_format format;
    wgt_endian endian;
    uint8_t bits;     /* 32 or 64; 0 when not applicable or unknown */
    uint32_t machine; /* PE Machine, ELF e_machine, Mach-O cputype (fat: first slice;
                         wgt_fat_slice_get() reads every slice) */
    uint32_t subtype; /* PE Subsystem, ELF e_type, Mach-O filetype, fat nfat_arch,
                         Java major version, Wasm version */
    uint32_t flags;   /* WGT_DF_* */
    char interp[WGT_DETECT_INTERP_MAX]; /* script: text after "#!", NUL-terminated */
} wgt_detect_result;

/*
 * Identifies the format of the data behind r. Returns WGT_OK with
 * format == WGT_FMT_UNKNOWN when nothing matches; fails only when reading
 * fails or an argument is invalid.
 */
wgt_status wgt_detect(const wgt_reader *r, wgt_detect_result *out);

/* Convenience wrapper over a memory buffer. */
wgt_status wgt_detect_span(wgt_span data, wgt_detect_result *out);

/* One architecture slice of a universal (fat) Mach-O. */
typedef struct wgt_fat_slice {
    uint32_t cputype;    /* Mach-O cputype; name it with wgt_macho_arch_name() */
    uint32_t cpusubtype; /* as stored, including the capability bits (top byte) */
    uint64_t offset;     /* start of the slice in the file */
    uint64_t size;       /* length of the slice */
    uint32_t flags;      /* WGT_DF_TRUNCATED: the slice extends past the end of the file */
} wgt_fat_slice;

/*
 * Reads entry `index` of a universal Mach-O's architecture table (fat or
 * fat64 header). Use it after wgt_detect reports WGT_FMT_MACHO_FAT; index
 * runs from 0 to result.subtype - 1. Reads at most 40 bytes.
 * Fails with WGT_E_INVALID_ARG when the data is not a universal header or
 * index is out of range, and WGT_E_TRUNCATED when the entry is cut off.
 */
wgt_status wgt_fat_slice_get(const wgt_reader *r, uint32_t index, wgt_fat_slice *out);

/* Stable lowercase names, never NULL. */
const char *wgt_format_name(wgt_format f);
const char *wgt_machine_name(wgt_format f, uint32_t machine); /* "unknown" if unmapped */
const char *wgt_detect_kind(const wgt_detect_result *r);        /* "exe", "dll", "shared", ... */

/*
 * Mach-O architecture name as lipo(1) shows it: "arm64e", "x86_64h",
 * "armv7s", "i386", ...; otherwise the same name as wgt_machine_name().
 */
const char *wgt_macho_arch_name(uint32_t cputype, uint32_t cpusubtype);

WGT_END_DECLS

#endif /* WGT_DETECT_H */
