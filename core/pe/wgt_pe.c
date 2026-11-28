/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pe.c - PE/COFF header and section table parsing.
 *
 * Stack use: one 256-byte header window. No allocation, no recursion.
 */
#include "wgt/wgt_pe.h"
#include "wgt/wgt_checked.h"

#define PE_PROBE    256u /* signature + COFF + optional header through data directory 4 */
#define PE_OPT_OFF  24u  /* optional header offset from the signature */
#define SECTION_HDR 40u
#define DD_SECURITY 4u   /* IMAGE_DIRECTORY_ENTRY_SECURITY */

wgt_status wgt_pe_parse(const wgt_reader *r, wgt_pe_image *out)
{
    uint8_t buf[PE_PROBE];
    uint16_t opt_size;
    uint32_t v, dd_off, nrva_off, raw_size, raw_ptr, i;
    uint64_t sect_off, end;
    size_t got;
    wgt_span s;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    if (r == NULL)
        return WGT_E_INVALID_ARG;

    st = wgt_reader_read(r, 0, buf, 64, &got);
    if (WGT_FAILED(st))
        return st;
    s = wgt_span_make(buf, got);
    if (got < 2 || buf[0] != 'M' || buf[1] != 'Z')
        return WGT_E_INVALID_ARG;
    if (!wgt_rd_le32(s, 0x3C, &out->lfanew))
        return WGT_E_TRUNCATED;

    st = wgt_reader_read(r, out->lfanew, buf, sizeof buf, &got);
    if (WGT_FAILED(st))
        return st;
    s = wgt_span_make(buf, got);
    if (got < 4 || wgt_memcmp(buf, "PE\0\0", 4) != 0)
        return WGT_E_INVALID_ARG;
    if (!wgt_rd_le16(s, 4, &out->machine) || !wgt_rd_le16(s, 6, &out->nsections) ||
        !wgt_rd_le16(s, 20, &opt_size) || !wgt_rd_le16(s, PE_OPT_OFF, &out->opt_magic))
        return WGT_E_TRUNCATED;

    if (out->opt_magic == 0x10Bu) {
        nrva_off = 92;
        dd_off = 96;
    } else if (out->opt_magic == 0x20Bu) {
        nrva_off = 108;
        dd_off = 112;
    } else {
        return WGT_E_UNSUPPORTED;
    }
    if (opt_size < nrva_off + 4)
        return WGT_E_MALFORMED;
    if (!wgt_rd_le32(s, PE_OPT_OFF + 60, &out->size_of_headers) ||
        !wgt_rd_le32(s, PE_OPT_OFF + 64, &out->checksum) ||
        !wgt_rd_le32(s, PE_OPT_OFF + nrva_off, &out->nrva))
        return WGT_E_TRUNCATED;
    out->checksum_off = (uint64_t)out->lfanew + PE_OPT_OFF + 64;

    /* The certificate entry exists only if the directory count and the
     * optional header size both cover it. Its "RVA" is a file offset. */
    if (out->nrva > DD_SECURITY && opt_size >= dd_off + (DD_SECURITY + 1) * 8) {
        uint32_t ent = PE_OPT_OFF + dd_off + DD_SECURITY * 8;
        if (!wgt_rd_le32(s, ent, &out->cert_off) || !wgt_rd_le32(s, ent + 4, &out->cert_size))
            return WGT_E_TRUNCATED;
        out->secdir_off = (uint64_t)out->lfanew + ent;
        if (out->cert_size == 0)
            out->cert_off = 0;
        else if (out->cert_off == 0)
            out->cert_size = 0;
    }

    /* Section table: only raw extents matter here. */
    sect_off = (uint64_t)out->lfanew + PE_OPT_OFF + opt_size;
    for (i = 0; i < out->nsections; i++) {
        uint64_t at = sect_off + (uint64_t)i * SECTION_HDR + 16;
        st = wgt_reader_read(r, at, buf, 8, &got);
        if (WGT_FAILED(st))
            return st;
        s = wgt_span_make(buf, got);
        if (!wgt_rd_le32(s, 0, &raw_size) || !wgt_rd_le32(s, 4, &raw_ptr))
            return WGT_E_TRUNCATED;
        if (raw_size == 0 || raw_ptr == 0)
            continue;
        end = (uint64_t)raw_ptr + raw_size; /* both 32-bit: no overflow */
        if (end > out->sections_end)
            out->sections_end = end;
    }
    if (out->sections_end > r->size)
        out->flags |= WGT_PE_F_SECT_PAST_END;

    if (out->cert_size != 0) {
        v = out->cert_off;
        if (!wgt_range_ok(v, out->cert_size, r->size)) {
            out->flags |= WGT_PE_F_CERT_RANGE;
        } else {
            if ((uint64_t)v + out->cert_size < r->size)
                out->flags |= WGT_PE_F_CERT_NOT_END;
            if (v < out->size_of_headers || v < out->sections_end ||
                v < out->secdir_off + 8)
                out->flags |= WGT_PE_F_CERT_OVERLAP;
        }
    }
    return WGT_OK;
}
