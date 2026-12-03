/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_macho.c - Mach-O header and load commands.
 *
 * Reference: <mach-o/loader.h> (mach_header, segment_command,
 * segment_command_64, section, section_64, linkedit_data_command).
 */
#include "wgt/wgt_macho.h"
#include "wgt/wgt_checked.h"

#define LC_SEGMENT        0x01u
#define LC_SEGMENT_64     0x19u
#define LC_CODE_SIGNATURE 0x1Du

#define SEG32_SIZE  56u /* segment_command */
#define SEG64_SIZE  72u /* segment_command_64 */
#define SECT32_SIZE 68u /* section */
#define SECT64_SIZE 80u /* section_64 */

/* True when the 16-byte name field at off holds name, NUL-padded. */
static bool name_is(wgt_span s, size_t off, const char *name)
{
    size_t i;
    uint8_t c;

    for (i = 0; i < 16; i++) {
        if (!wgt_rd_u8(s, off + i, &c))
            return false;
        if (c != (uint8_t)name[i])
            return false;
        if (c == 0)
            return true;
    }
    return name[16] == '\0';
}

/* A segment command at off (cmdsize bytes) of the load command area. */
static wgt_status read_segment(wgt_span cmds, size_t off, uint32_t cmdsize, uint64_t size,
                               wgt_macho *m)
{
    const bool is64 = m->bits == 64;
    const size_t head = is64 ? SEG64_SIZE : SEG32_SIZE;
    const size_t sect = is64 ? SECT64_SIZE : SECT32_SIZE;
    uint64_t fileoff, filesize, soff64, ssize64;
    uint32_t nsects, v32, s32;
    size_t need, i, so;
    bool text;

    if (cmdsize < head)
        return WGT_E_MALFORMED;
    if (is64) {
        if (!wgt_rd_u64e(cmds, off + 40, m->endian, &fileoff) ||
            !wgt_rd_u64e(cmds, off + 48, m->endian, &filesize) ||
            !wgt_rd_u32e(cmds, off + 64, m->endian, &nsects))
            return WGT_E_TRUNCATED;
    } else {
        if (!wgt_rd_u32e(cmds, off + 32, m->endian, &v32) ||
            !wgt_rd_u32e(cmds, off + 36, m->endian, &s32) ||
            !wgt_rd_u32e(cmds, off + 48, m->endian, &nsects))
            return WGT_E_TRUNCATED;
        fileoff = v32;
        filesize = s32;
    }
    if (!wgt_mul_size(nsects, sect, &need) || !wgt_add_size(need, head, &need) ||
        need > cmdsize)
        return WGT_E_MALFORMED;

    text = name_is(cmds, off + 8, "__TEXT");
    if (text && !(m->flags & WGT_MACHO_F_TEXT)) {
        m->flags |= WGT_MACHO_F_TEXT;
        m->text_off = fileoff;
        m->text_size = filesize;
    } else if (name_is(cmds, off + 8, "__LINKEDIT") && !(m->flags & WGT_MACHO_F_LINKEDIT)) {
        m->flags |= WGT_MACHO_F_LINKEDIT;
        m->linkedit_off = fileoff;
        m->linkedit_size = filesize;
    }
    if (!text)
        return WGT_OK;
    for (i = 0; i < nsects; i++) {
        so = off + head + i * sect;
        if (!name_is(cmds, so, "__info_plist") || (m->flags & WGT_MACHO_F_INFO_PLIST))
            continue;
        if (is64) {
            if (!wgt_rd_u64e(cmds, so + 40, m->endian, &ssize64) ||
                !wgt_rd_u32e(cmds, so + 48, m->endian, &v32))
                return WGT_E_TRUNCATED;
        } else {
            if (!wgt_rd_u32e(cmds, so + 36, m->endian, &s32) ||
                !wgt_rd_u32e(cmds, so + 40, m->endian, &v32))
                return WGT_E_TRUNCATED;
            ssize64 = s32;
        }
        soff64 = v32;
        if (!wgt_range_ok(soff64, ssize64, size))
            return WGT_E_MALFORMED;
        m->flags |= WGT_MACHO_F_INFO_PLIST;
        m->info_off = soff64;
        m->info_size = ssize64;
    }
    return WGT_OK;
}

static wgt_status walk_commands(wgt_span cmds, uint64_t size, wgt_macho *m)
{
    uint32_t i, cmd, cmdsize;
    size_t off = 0;
    wgt_status st;

    for (i = 0; i < m->ncmds; i++) {
        if (!wgt_rd_u32e(cmds, off, m->endian, &cmd) ||
            !wgt_rd_u32e(cmds, off + 4, m->endian, &cmdsize))
            return WGT_E_MALFORMED; /* fewer commands than ncmds says */
        /* 4-byte multiples: old tools did not pad 64-bit commands to 8. */
        if (cmdsize < 8 || cmdsize % 4 != 0 || cmdsize > cmds.len - off)
            return WGT_E_MALFORMED;
        if (cmd == LC_SEGMENT || cmd == LC_SEGMENT_64) {
            if ((cmd == LC_SEGMENT_64) != (m->bits == 64))
                return WGT_E_MALFORMED;
            st = read_segment(cmds, off, cmdsize, size, m);
            if (WGT_FAILED(st))
                return st;
        } else if (cmd == LC_CODE_SIGNATURE) {
            if (m->flags & WGT_MACHO_F_SIGNED)
                return WGT_E_MALFORMED;
            if (cmdsize < 16 || !wgt_rd_u32e(cmds, off + 8, m->endian, &m->sig_off) ||
                !wgt_rd_u32e(cmds, off + 12, m->endian, &m->sig_size))
                return WGT_E_MALFORMED;
            if (!wgt_range_ok(m->sig_off, m->sig_size, size))
                return WGT_E_MALFORMED;
            m->flags |= WGT_MACHO_F_SIGNED;
        }
        off += cmdsize;
    }
    if ((m->flags & WGT_MACHO_F_SIGNED) && (m->flags & WGT_MACHO_F_LINKEDIT)) {
        uint64_t end = (uint64_t)m->sig_off + m->sig_size, lend;
        if (!wgt_add_u64(m->linkedit_off, m->linkedit_size, &lend) || m->sig_off < m->linkedit_off ||
            end > lend)
            m->flags |= WGT_MACHO_F_SIG_OUTSIDE_LINKEDIT;
    }
    return WGT_OK;
}

wgt_status wgt_macho_parse(const wgt_reader *r, uint64_t base, uint64_t size,
                           const wgt_alloc *a, wgt_macho *out)
{
    uint8_t h[32];
    wgt_span hs;
    uint32_t magic;
    size_t head, len;
    uint8_t *cmds;
    wgt_status st;

    if (r == NULL || a == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    if (size < 28 || !wgt_range_ok(base, size, r->size))
        return size < 28 ? WGT_E_INVALID_ARG : WGT_E_TRUNCATED;
    st = wgt_reader_read_exact(r, base, h, size < 32 ? 28 : 32);
    if (WGT_FAILED(st))
        return st;
    hs = wgt_span_make(h, size < 32 ? 28u : 32u);
    (void)wgt_rd_le32(hs, 0, &magic);
    switch (magic) {
    case 0xFEEDFACEu: out->bits = 32; out->endian = WGT_ENDIAN_LITTLE; break;
    case 0xFEEDFACFu: out->bits = 64; out->endian = WGT_ENDIAN_LITTLE; break;
    case 0xCEFAEDFEu: out->bits = 32; out->endian = WGT_ENDIAN_BIG; break;
    case 0xCFFAEDFEu: out->bits = 64; out->endian = WGT_ENDIAN_BIG; break;
    default: return WGT_E_INVALID_ARG;
    }
    head = out->bits == 64 ? 32u : 28u;
    if (size < head)
        return WGT_E_TRUNCATED;
    (void)wgt_rd_u32e(hs, 4, out->endian, &out->cputype);
    (void)wgt_rd_u32e(hs, 8, out->endian, &out->cpusubtype);
    (void)wgt_rd_u32e(hs, 12, out->endian, &out->filetype);
    (void)wgt_rd_u32e(hs, 16, out->endian, &out->ncmds);
    (void)wgt_rd_u32e(hs, 20, out->endian, &out->sizeofcmds);
    (void)wgt_rd_u32e(hs, 24, out->endian, &out->mh_flags);
    if (out->sizeofcmds > WGT_MACHO_MAX_CMDS)
        return WGT_E_UNSUPPORTED;
    if (!wgt_range_ok(head, out->sizeofcmds, size))
        return WGT_E_TRUNCATED;
    len = out->sizeofcmds;
    if (len == 0)
        return out->ncmds == 0 ? WGT_OK : WGT_E_MALFORMED;
    cmds = (uint8_t *)wgt_alloc_bytes(a, len);
    if (cmds == NULL)
        return WGT_E_NO_MEMORY;
    st = wgt_reader_read_exact(r, base + head, cmds, len);
    if (WGT_SUCCEEDED(st))
        st = walk_commands(wgt_span_make(cmds, len), size, out);
    wgt_free_bytes(a, cmds, len);
    return st;
}
