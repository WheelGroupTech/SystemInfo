/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_detect.c - content-based executable format detection.
 *
 * Stack use: two 256-byte buffers. No allocation, no recursion.
 */
#include "wgt/wgt_detect.h"
#include "wgt/wgt_checked.h"

#define HEAD_PROBE 256 /* bytes read from offset 0 */
#define PE_PROBE   256 /* bytes read at e_lfanew: signature + COFF + optional
                          header up to and including the CLR data directory */

/* ---- PE ---------------------------------------------------------------- */

#define PE_COFF_OFF 4u   /* COFF header follows the 4-byte signature */
#define PE_OPT_OFF  24u  /* optional header follows the 20-byte COFF header */

static bool pe_opt16(wgt_span pe, uint16_t opt_size, size_t off, uint16_t *v)
{
    return off + 2 <= opt_size && wgt_rd_le16(pe, PE_OPT_OFF + off, v);
}

static bool pe_opt32(wgt_span pe, uint16_t opt_size, size_t off, uint32_t *v)
{
    return off + 4 <= opt_size && wgt_rd_le32(pe, PE_OPT_OFF + off, v);
}

static wgt_status detect_pe(const wgt_reader *r, wgt_span head, wgt_detect_result *out)
{
    uint8_t buf[PE_PROBE];
    uint32_t lfanew, nrva, clr_rva, clr_size;
    uint16_t machine, opt_size, characteristics, magic, subsystem;
    size_t got, dd_off, nrva_off;
    wgt_span pe;
    wgt_status st;

    out->format = WGT_FMT_MZ;
    out->endian = WGT_ENDIAN_LITTLE;
    if (!wgt_rd_le32(head, 0x3C, &lfanew)) {
        out->flags |= WGT_DF_TRUNCATED; /* shorter than the 64-byte DOS header */
        return WGT_OK;
    }
    if (!wgt_range_ok(lfanew, 4, r->size))
        return WGT_OK; /* plain DOS program, or e_lfanew points nowhere */

    st = wgt_reader_read(r, lfanew, buf, sizeof buf, &got);
    if (WGT_FAILED(st))
        return st;
    pe = wgt_span_make(buf, got);
    if (got < 4 || wgt_memcmp(buf, "PE\0\0", 4) != 0)
        return WGT_OK; /* NE / LE / LX or junk: still an MZ program */

    out->format = WGT_FMT_PE;
    if (!wgt_rd_le16(pe, PE_COFF_OFF + 0, &machine) ||
        !wgt_rd_le16(pe, PE_COFF_OFF + 16, &opt_size) ||
        !wgt_rd_le16(pe, PE_COFF_OFF + 18, &characteristics)) {
        out->flags |= WGT_DF_TRUNCATED;
        return WGT_OK;
    }
    out->machine = machine;
    if (characteristics & 0x2000u)
        out->flags |= WGT_DF_DLL;
    if (!wgt_range_ok((uint64_t)lfanew + PE_OPT_OFF, opt_size, r->size))
        out->flags |= WGT_DF_TRUNCATED;

    if (!pe_opt16(pe, opt_size, 0, &magic))
        return WGT_OK; /* no optional header: an object-like image */
    if (magic == 0x10Bu) {
        out->bits = 32;
        nrva_off = 92;
        dd_off = 96;
    } else if (magic == 0x20Bu) {
        out->bits = 64;
        nrva_off = 108;
        dd_off = 112;
    } else {
        return WGT_OK; /* ROM image (0x107) or unknown */
    }

    if (pe_opt16(pe, opt_size, 68, &subsystem))
        out->subtype = subsystem;

    /* Data directory 14 is IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR (CLR). */
    if (pe_opt32(pe, opt_size, nrva_off, &nrva) && nrva > 14 &&
        pe_opt32(pe, opt_size, dd_off + 14 * 8, &clr_rva) &&
        pe_opt32(pe, opt_size, dd_off + 14 * 8 + 4, &clr_size) &&
        clr_rva != 0 && clr_size != 0)
        out->flags |= WGT_DF_DOTNET;
    return WGT_OK;
}

/* ---- ELF --------------------------------------------------------------- */

static void detect_elf(wgt_span h, uint64_t size, wgt_detect_result *out)
{
    uint8_t cls, data, version;
    uint16_t type, machine;

    out->format = WGT_FMT_ELF;
    if (!wgt_rd_u8(h, 4, &cls) || !wgt_rd_u8(h, 5, &data) || !wgt_rd_u8(h, 6, &version)) {
        out->flags |= WGT_DF_TRUNCATED;
        return;
    }
    if (cls == 1)
        out->bits = 32;
    else if (cls == 2)
        out->bits = 64;
    if (data == 1)
        out->endian = WGT_ENDIAN_LITTLE;
    else if (data == 2)
        out->endian = WGT_ENDIAN_BIG;
    if (out->bits == 0 || out->endian == WGT_ENDIAN_NONE || version != 1) {
        out->flags |= WGT_DF_MALFORMED;
        if (out->endian == WGT_ENDIAN_NONE)
            return;
    }
    if (!wgt_rd_u16e(h, 16, out->endian, &type) ||
        !wgt_rd_u16e(h, 18, out->endian, &machine)) {
        out->flags |= WGT_DF_TRUNCATED;
        return;
    }
    out->subtype = type;
    out->machine = machine;
    if (size < (out->bits == 64 ? 64u : 52u))
        out->flags |= WGT_DF_TRUNCATED;
}

/* ---- Mach-O ------------------------------------------------------------ */

static void detect_macho(wgt_span h, uint64_t size, wgt_endian e, uint8_t bits,
                         wgt_detect_result *out)
{
    uint32_t cputype, filetype;

    out->format = WGT_FMT_MACHO;
    out->endian = e;
    out->bits = bits;
    if (!wgt_rd_u32e(h, 4, e, &cputype) || !wgt_rd_u32e(h, 12, e, &filetype)) {
        out->flags |= WGT_DF_TRUNCATED;
        return;
    }
    out->machine = cputype;
    out->subtype = filetype;
    if (size < (bits == 64 ? 32u : 28u))
        out->flags |= WGT_DF_TRUNCATED;
}

/*
 * 0xCAFEBABE is both FAT_MAGIC and the Java class file magic. As in file(1),
 * the next 32 bits decide: a fat header holds a small architecture count,
 * while a class file holds minor/major version, and major is >= 45.
 */
static void detect_cafebabe(wgt_span h, uint64_t size, uint32_t magic,
                            wgt_detect_result *out)
{
    uint32_t n, cputype;
    uint16_t major;

    if (!wgt_rd_be32(h, 4, &n))
        return;
    if (n >= 1 && n < 45) {
        uint64_t arch_size = magic == 0xCAFEBABFu ? 32u : 20u;
        out->format = WGT_FMT_MACHO_FAT;
        out->endian = WGT_ENDIAN_BIG;
        out->subtype = n;
        if (wgt_rd_be32(h, 8, &cputype))
            out->machine = cputype;
        if (size < 8u + (uint64_t)n * arch_size) /* n < 45: no overflow */
            out->flags |= WGT_DF_TRUNCATED;
        return;
    }
    if (magic == 0xCAFEBABEu && wgt_rd_be16(h, 6, &major) && major >= 45) {
        out->format = WGT_FMT_JAVA_CLASS;
        out->endian = WGT_ENDIAN_BIG;
        out->subtype = major;
    }
}

#define FAT_ARCH_SIZE   20u /* fat_arch: cputype, cpusubtype, offset, size, align */
#define FAT_ARCH64_SIZE 32u /* fat_arch_64: 64-bit offset and size, plus reserved */

wgt_status wgt_fat_slice_get(const wgt_reader *r, uint32_t index, wgt_fat_slice *out)
{
    uint8_t buf[8 + FAT_ARCH64_SIZE];
    uint32_t magic, n, v32;
    uint64_t entry;
    size_t got, arch_size;
    wgt_span h, e;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    if (r == NULL)
        return WGT_E_INVALID_ARG;

    st = wgt_reader_read(r, 0, buf, 8, &got);
    if (WGT_FAILED(st))
        return st;
    h = wgt_span_make(buf, got);
    /* Same test as detect_cafebabe, so every slice it counts can be read here. */
    if (!wgt_rd_be32(h, 0, &magic) || !wgt_rd_be32(h, 4, &n) ||
        (magic != 0xCAFEBABEu && magic != 0xCAFEBABFu) || n < 1 || n >= 45)
        return WGT_E_INVALID_ARG;
    if (index >= n)
        return WGT_E_INVALID_ARG;

    arch_size = magic == 0xCAFEBABFu ? FAT_ARCH64_SIZE : FAT_ARCH_SIZE;
    entry = 8u + (uint64_t)index * arch_size; /* index < 45: no overflow */
    st = wgt_reader_read(r, entry, buf, arch_size, &got);
    if (WGT_FAILED(st))
        return st;
    if (got < arch_size)
        return WGT_E_TRUNCATED;
    e = wgt_span_make(buf, got);

    (void)wgt_rd_be32(e, 0, &out->cputype);
    (void)wgt_rd_be32(e, 4, &out->cpusubtype);
    if (arch_size == FAT_ARCH64_SIZE) {
        (void)wgt_rd_be64(e, 8, &out->offset);
        (void)wgt_rd_be64(e, 16, &out->size);
    } else {
        (void)wgt_rd_be32(e, 8, &v32);
        out->offset = v32;
        (void)wgt_rd_be32(e, 12, &v32);
        out->size = v32;
    }
    if (!wgt_range_ok(out->offset, out->size, r->size))
        out->flags |= WGT_DF_TRUNCATED;
    return WGT_OK;
}

/* ---- Scripts and WebAssembly ------------------------------------------- */

static void detect_script(wgt_span h, wgt_detect_result *out)
{
    size_t i = 2, o = 0;

    out->format = WGT_FMT_SCRIPT;
    while (i < h.len && (h.p[i] == ' ' || h.p[i] == '\t'))
        i++;
    while (i < h.len && h.p[i] != '\n' && h.p[i] != '\0') {
        if (o + 1 >= sizeof out->interp) {
            out->flags |= WGT_DF_INTERP_CUT;
            break;
        }
        out->interp[o++] = (char)h.p[i++];
    }
    if (i == h.len && h.len == HEAD_PROBE)
        out->flags |= WGT_DF_INTERP_CUT; /* line continues past the probe */
    while (o > 0 && (out->interp[o - 1] == '\r' || out->interp[o - 1] == ' ' ||
                     out->interp[o - 1] == '\t'))
        o--;
    out->interp[o] = '\0';
}

static void detect_wasm(wgt_span h, wgt_detect_result *out)
{
    uint32_t version;

    out->format = WGT_FMT_WASM;
    out->endian = WGT_ENDIAN_LITTLE;
    if (!wgt_rd_le32(h, 4, &version)) {
        out->flags |= WGT_DF_TRUNCATED;
        return;
    }
    out->subtype = version;
    if (version != 1)
        out->flags |= WGT_DF_MALFORMED;
}

/* ---- Entry points ------------------------------------------------------ */

wgt_status wgt_detect(const wgt_reader *r, wgt_detect_result *out)
{
    uint8_t buf[HEAD_PROBE];
    uint32_t magic;
    size_t got;
    wgt_span h;
    wgt_status st;

    if (out == NULL)
        return WGT_E_INVALID_ARG;
    wgt_memset(out, 0, sizeof *out);
    if (r == NULL)
        return WGT_E_INVALID_ARG;

    st = wgt_reader_read(r, 0, buf, sizeof buf, &got);
    if (WGT_FAILED(st))
        return st;
    h = wgt_span_make(buf, got);

    if (got >= 4 && buf[0] == 0x7F && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') {
        detect_elf(h, r->size, out);
        return WGT_OK;
    }
    if (got >= 2 && buf[0] == 'M' && buf[1] == 'Z')
        return detect_pe(r, h, out);
    if (got >= 2 && buf[0] == '#' && buf[1] == '!') {
        detect_script(h, out);
        return WGT_OK;
    }
    if (!wgt_rd_be32(h, 0, &magic))
        return WGT_OK;

    switch (magic) {
    case 0xFEEDFACEu: detect_macho(h, r->size, WGT_ENDIAN_BIG, 32, out); break;
    case 0xCEFAEDFEu: detect_macho(h, r->size, WGT_ENDIAN_LITTLE, 32, out); break;
    case 0xFEEDFACFu: detect_macho(h, r->size, WGT_ENDIAN_BIG, 64, out); break;
    case 0xCFFAEDFEu: detect_macho(h, r->size, WGT_ENDIAN_LITTLE, 64, out); break;
    case 0xCAFEBABEu:
    case 0xCAFEBABFu: detect_cafebabe(h, r->size, magic, out); break;
    case 0x0061736Du: detect_wasm(h, out); break;
    default: break;
    }
    return WGT_OK;
}

wgt_status wgt_detect_span(wgt_span data, wgt_detect_result *out)
{
    wgt_mem_reader m;
    wgt_mem_reader_init(&m, data);
    return wgt_detect(&m.reader, out);
}

/* ---- Names ------------------------------------------------------------- */

const char *wgt_format_name(wgt_format f)
{
    switch (f) {
    case WGT_FMT_PE:         return "pe";
    case WGT_FMT_MZ:         return "mz";
    case WGT_FMT_ELF:        return "elf";
    case WGT_FMT_MACHO:      return "macho";
    case WGT_FMT_MACHO_FAT:  return "macho-fat";
    case WGT_FMT_SCRIPT:     return "script";
    case WGT_FMT_JAVA_CLASS: return "java-class";
    case WGT_FMT_WASM:       return "wasm";
    case WGT_FMT_UNKNOWN:
    default:                return "unknown";
    }
}

static const char *pe_machine(uint32_t m)
{
    switch (m) {
    case 0x014Cu: return "x86";
    case 0x8664u: return "x64";
    case 0xAA64u: return "arm64";
    case 0xA641u: return "arm64ec";
    case 0xA64Eu: return "arm64x";
    case 0x01C0u: return "arm";
    case 0x01C4u: return "armnt";
    case 0x0200u: return "ia64";
    case 0x5032u: return "riscv32";
    case 0x5064u: return "riscv64";
    case 0x6264u: return "loongarch64";
    case 0x0EBCu: return "ebc";
    default:      return "unknown";
    }
}

static const char *elf_machine(uint32_t m)
{
    switch (m) {
    case 2:   return "sparc";
    case 3:   return "x86";
    case 8:   return "mips";
    case 20:  return "ppc";
    case 21:  return "ppc64";
    case 22:  return "s390";
    case 40:  return "arm";
    case 43:  return "sparcv9";
    case 50:  return "ia64";
    case 62:  return "x86_64";
    case 183: return "aarch64";
    case 243: return "riscv";
    case 258: return "loongarch";
    default:  return "unknown";
    }
}

static const char *macho_machine(uint32_t m)
{
    switch (m) {
    case 7u:           return "x86";
    case 0x01000007u:  return "x86_64";
    case 12u:          return "arm";
    case 0x0100000Cu:  return "arm64";
    case 0x0200000Cu:  return "arm64_32";
    case 18u:          return "ppc";
    case 0x01000012u:  return "ppc64";
    default:           return "unknown";
    }
}

const char *wgt_machine_name(wgt_format f, uint32_t machine)
{
    switch (f) {
    case WGT_FMT_PE:        return pe_machine(machine);
    case WGT_FMT_ELF:       return elf_machine(machine);
    case WGT_FMT_MACHO:
    case WGT_FMT_MACHO_FAT: return macho_machine(machine);
    default:               return "unknown";
    }
}

const char *wgt_macho_arch_name(uint32_t cputype, uint32_t cpusubtype)
{
    uint32_t sub = cpusubtype & 0x00FFFFFFu; /* drop CPU_SUBTYPE_MASK capability bits */

    switch (cputype) {
    case 7u: /* CPU_TYPE_X86: lipo says i386 where wgt_machine_name says x86 */
        return "i386";
    case 0x01000007u: /* CPU_TYPE_X86_64 */
        if (sub == 8u)
            return "x86_64h";
        break;
    case 0x0100000Cu: /* CPU_TYPE_ARM64 */
        if (sub == 2u)
            return "arm64e";
        break;
    case 12u: /* CPU_TYPE_ARM */
        switch (sub) {
        case 6u:  return "armv6";
        case 9u:  return "armv7";
        case 11u: return "armv7s";
        case 12u: return "armv7k";
        case 14u: return "armv6m";
        case 15u: return "armv7m";
        case 16u: return "armv7em";
        default:  break;
        }
        break;
    default:
        break;
    }
    return macho_machine(cputype);
}

const char *wgt_detect_kind(const wgt_detect_result *r)
{
    if (r == NULL)
        return "unknown";
    switch (r->format) {
    case WGT_FMT_PE:
        if (r->subtype == 1)
            return "native"; /* drivers and native NT programs */
        if (r->subtype >= 10 && r->subtype <= 13)
            return "efi";
        return (r->flags & WGT_DF_DLL) ? "dll" : "exe";
    case WGT_FMT_MZ:
        return "dos";
    case WGT_FMT_ELF:
        switch (r->subtype) {
        case 1:  return "object";
        case 2:  return "exe";
        case 3:  return "shared"; /* shared library or PIE executable */
        case 4:  return "core";
        default: return "other";
        }
    case WGT_FMT_MACHO:
        switch (r->subtype) {
        case 1:  return "object";
        case 2:  return "exe";
        case 4:  return "core";
        case 6:  return "dylib";
        case 7:  return "dylinker";
        case 8:  return "bundle";
        case 9:  return "dylib-stub";
        case 10: return "dsym";
        case 11: return "kext";
        default: return "other";
        }
    case WGT_FMT_MACHO_FAT:  return "universal";
    case WGT_FMT_SCRIPT:     return "script";
    case WGT_FMT_JAVA_CLASS: return "class";
    case WGT_FMT_WASM:       return "module";
    case WGT_FMT_UNKNOWN:
    default:                return "unknown";
    }
}
