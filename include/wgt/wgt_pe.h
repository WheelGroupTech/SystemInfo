/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pe.h - PE/COFF image layout needed for signature checks.
 *
 * Reads only the headers and the section table, through a wgt_reader.
 */
#ifndef WGT_PE_H
#define WGT_PE_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* wgt_pe_image.flags */
#define WGT_PE_F_CERT_RANGE   0x01u /* certificate table lies outside the file */
#define WGT_PE_F_CERT_NOT_END 0x02u /* data follows the certificate table */
#define WGT_PE_F_CERT_OVERLAP 0x04u /* certificate table overlaps headers or section data */
#define WGT_PE_F_SECT_PAST_END 0x08u /* a section's raw data runs past the end of the file */

typedef struct wgt_pe_image {
    uint32_t lfanew;          /* file offset of the "PE\0\0" signature */
    uint16_t machine;         /* COFF Machine */
    uint16_t nsections;       /* COFF NumberOfSections */
    uint16_t opt_magic;       /* 0x10B (PE32) or 0x20B (PE32+) */
    uint32_t size_of_headers; /* OptionalHeader.SizeOfHeaders */
    uint32_t checksum;        /* OptionalHeader.CheckSum */
    uint64_t checksum_off;    /* file offset of CheckSum */
    uint32_t nrva;            /* NumberOfRvaAndSizes */
    uint64_t secdir_off;      /* file offset of data directory 4 (certificates); 0 if absent */
    uint32_t cert_off;        /* certificate table file offset (0 when there is none) */
    uint32_t cert_size;       /* certificate table size in bytes */
    uint64_t sections_end;    /* end of the furthest section raw data */
    uint32_t flags;           /* WGT_PE_F_* */
} wgt_pe_image;

/*
 * Parses the image headers. Fails with WGT_E_INVALID_ARG when the data is
 * not a PE image, WGT_E_TRUNCATED when the headers are cut off, and
 * WGT_E_UNSUPPORTED for images without a PE32/PE32+ optional header.
 */
wgt_status wgt_pe_parse(const wgt_reader *r, wgt_pe_image *out);

WGT_END_DECLS

#endif /* WGT_PE_H */
