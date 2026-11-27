/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* Tests for format detection over hand-built headers. */
#include <string.h>

#include "wgt_test.h"

#include "wgt/wgt_detect.h"

static void put16le(uint8_t *b, size_t off, uint32_t v)
{
    b[off] = (uint8_t)v;
    b[off + 1] = (uint8_t)(v >> 8);
}

static void put32le(uint8_t *b, size_t off, uint32_t v)
{
    put16le(b, off, v & 0xFFFFu);
    put16le(b, off + 2, v >> 16);
}

static void put16be(uint8_t *b, size_t off, uint32_t v)
{
    b[off] = (uint8_t)(v >> 8);
    b[off + 1] = (uint8_t)v;
}

static void put32be(uint8_t *b, size_t off, uint32_t v)
{
    put16be(b, off, v >> 16);
    put16be(b, off + 2, v & 0xFFFFu);
}

static wgt_detect_result detect(const uint8_t *b, size_t n)
{
    wgt_detect_result r;
    WGT_CHECK(wgt_detect_span(wgt_span_make(b, n), &r) == WGT_OK);
    return r;
}

/* Builds a PE image header. pe32plus selects PE32+; e_lfanew is 0x80. */
static size_t build_pe(uint8_t *b, size_t cap, bool pe32plus, uint32_t machine,
                       uint32_t characteristics, uint32_t subsystem, bool clr)
{
    const size_t pe = 0x80, opt = pe + 24;
    const size_t dd = opt + (pe32plus ? 112 : 96);

    memset(b, 0, cap);
    b[0] = 'M';
    b[1] = 'Z';
    put32le(b, 0x3C, (uint32_t)pe);
    memcpy(b + pe, "PE\0\0", 4);
    put16le(b, pe + 4, machine);
    put16le(b, pe + 6, 1);                       /* NumberOfSections */
    put16le(b, pe + 20, pe32plus ? 0xF0 : 0xE0); /* SizeOfOptionalHeader */
    put16le(b, pe + 22, characteristics);
    put16le(b, opt, pe32plus ? 0x20B : 0x10B);
    put16le(b, opt + 68, subsystem);
    put32le(b, opt + (pe32plus ? 108 : 92), 16); /* NumberOfRvaAndSizes */
    if (clr) {
        put32le(b, dd + 14 * 8, 0x2000);
        put32le(b, dd + 14 * 8 + 4, 0x48);
    }
    return 0x200;
}

static void test_pe(void)
{
    uint8_t b[0x200];
    wgt_detect_result r;
    size_t n;

    n = build_pe(b, sizeof b, true, 0x8664, 0x2022, 3, true);
    r = detect(b, n);
    WGT_CHECK_EQ(r.format, WGT_FMT_PE);
    WGT_CHECK_EQ(r.bits, 64);
    WGT_CHECK_EQ(r.machine, 0x8664);
    WGT_CHECK_EQ(r.subtype, 3);
    WGT_CHECK_EQ(r.flags, WGT_DF_DLL | WGT_DF_DOTNET);
    WGT_CHECK(strcmp(wgt_detect_kind(&r), "dll") == 0);
    WGT_CHECK(strcmp(wgt_machine_name(r.format, r.machine), "x64") == 0);

    n = build_pe(b, sizeof b, false, 0x14C, 0x0102, 2, false);
    r = detect(b, n);
    WGT_CHECK_EQ(r.format, WGT_FMT_PE);
    WGT_CHECK_EQ(r.bits, 32);
    WGT_CHECK_EQ(r.flags, 0);
    WGT_CHECK(strcmp(wgt_detect_kind(&r), "exe") == 0);

    n = build_pe(b, sizeof b, true, 0xAA64, 0x0022, 1, false);
    r = detect(b, n);
    WGT_CHECK(strcmp(wgt_detect_kind(&r), "native") == 0);

    /* Optional header claims more bytes than the file has. */
    build_pe(b, sizeof b, true, 0x8664, 0x0022, 3, false);
    r = detect(b, 0x80 + 24 + 100);
    WGT_CHECK_EQ(r.format, WGT_FMT_PE);
    WGT_CHECK(r.flags & WGT_DF_TRUNCATED);

    /* e_lfanew past end of file: a plain DOS program. */
    build_pe(b, sizeof b, true, 0x8664, 0, 3, false);
    put32le(b, 0x3C, 0x10000);
    r = detect(b, 0x200);
    WGT_CHECK_EQ(r.format, WGT_FMT_MZ);

    /* NE header: still MZ. */
    build_pe(b, sizeof b, false, 0, 0, 0, false);
    memcpy(b + 0x80, "NE", 2);
    r = detect(b, 0x200);
    WGT_CHECK_EQ(r.format, WGT_FMT_MZ);

    /* Too short for the DOS header. */
    r = detect((const uint8_t *)"MZ\x90\x00", 4);
    WGT_CHECK_EQ(r.format, WGT_FMT_MZ);
    WGT_CHECK(r.flags & WGT_DF_TRUNCATED);
}

static void test_elf(void)
{
    uint8_t b[64];
    wgt_detect_result r;

    memset(b, 0, sizeof b);
    memcpy(b, "\x7F" "ELF", 4);
    b[4] = 2; /* ELFCLASS64 */
    b[5] = 1; /* ELFDATA2LSB */
    b[6] = 1;
    put16le(b, 16, 3);  /* ET_DYN */
    put16le(b, 18, 62); /* EM_X86_64 */
    r = detect(b, 64);
    WGT_CHECK_EQ(r.format, WGT_FMT_ELF);
    WGT_CHECK_EQ(r.bits, 64);
    WGT_CHECK_EQ(r.endian, WGT_ENDIAN_LITTLE);
    WGT_CHECK_EQ(r.machine, 62);
    WGT_CHECK_EQ(r.flags, 0);
    WGT_CHECK(strcmp(wgt_detect_kind(&r), "shared") == 0);
    WGT_CHECK(strcmp(wgt_machine_name(r.format, r.machine), "x86_64") == 0);

    b[4] = 1; /* ELFCLASS32 */
    b[5] = 2; /* ELFDATA2MSB */
    put16be(b, 16, 2);  /* ET_EXEC */
    put16be(b, 18, 20); /* EM_PPC */
    r = detect(b, 52);
    WGT_CHECK_EQ(r.bits, 32);
    WGT_CHECK_EQ(r.endian, WGT_ENDIAN_BIG);
    WGT_CHECK_EQ(r.machine, 20);
    WGT_CHECK_EQ(r.flags, 0);

    r = detect(b, 40);
    WGT_CHECK(r.flags & WGT_DF_TRUNCATED);

    b[5] = 9; /* invalid data encoding */
    r = detect(b, 52);
    WGT_CHECK_EQ(r.format, WGT_FMT_ELF);
    WGT_CHECK(r.flags & WGT_DF_MALFORMED);
}

static void test_macho(void)
{
    uint8_t b[64];
    wgt_detect_result r;

    memset(b, 0, sizeof b);
    put32le(b, 0, 0xFEEDFACF); /* little-endian 64-bit: bytes CF FA ED FE */
    put32le(b, 4, 0x0100000C); /* CPU_TYPE_ARM64 */
    put32le(b, 12, 2);         /* MH_EXECUTE */
    r = detect(b, 32);
    WGT_CHECK_EQ(r.format, WGT_FMT_MACHO);
    WGT_CHECK_EQ(r.bits, 64);
    WGT_CHECK_EQ(r.endian, WGT_ENDIAN_LITTLE);
    WGT_CHECK(strcmp(wgt_machine_name(r.format, r.machine), "arm64") == 0);
    WGT_CHECK(strcmp(wgt_detect_kind(&r), "exe") == 0);

    /* Universal binary with two slices. */
    memset(b, 0, sizeof b);
    put32be(b, 0, 0xCAFEBABE);
    put32be(b, 4, 2);
    put32be(b, 8, 0x01000007); /* CPU_TYPE_X86_64 */
    put32be(b, 28, 0x0100000C);
    r = detect(b, 48);
    WGT_CHECK_EQ(r.format, WGT_FMT_MACHO_FAT);
    WGT_CHECK_EQ(r.subtype, 2);
    WGT_CHECK(strcmp(wgt_machine_name(r.format, r.machine), "x86_64") == 0);
    WGT_CHECK_EQ(r.flags, 0);
    r = detect(b, 30);
    WGT_CHECK_EQ(r.format, WGT_FMT_MACHO_FAT);
    WGT_CHECK(r.flags & WGT_DF_TRUNCATED);

    /* Same magic, but a Java class file (major version 65). */
    memset(b, 0, sizeof b);
    put32be(b, 0, 0xCAFEBABE);
    put16be(b, 6, 65);
    r = detect(b, 16);
    WGT_CHECK_EQ(r.format, WGT_FMT_JAVA_CLASS);
    WGT_CHECK_EQ(r.subtype, 65);
}

static void test_other(void)
{
    static const char script[] = "#! /usr/bin/env python3 \r\nprint('hi')\n";
    static const uint8_t wasm[] = { 0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00 };
    uint8_t longline[300];
    wgt_detect_result r;

    r = detect((const uint8_t *)script, sizeof script - 1);
    WGT_CHECK_EQ(r.format, WGT_FMT_SCRIPT);
    WGT_CHECK(strcmp(r.interp, "/usr/bin/env python3") == 0);
    WGT_CHECK_EQ(r.flags, 0);

    memset(longline, 'x', sizeof longline);
    longline[0] = '#';
    longline[1] = '!';
    r = detect(longline, sizeof longline);
    WGT_CHECK_EQ(r.format, WGT_FMT_SCRIPT);
    WGT_CHECK(r.flags & WGT_DF_INTERP_CUT);
    WGT_CHECK(strlen(r.interp) < WGT_DETECT_INTERP_MAX);

    r = detect(wasm, sizeof wasm);
    WGT_CHECK_EQ(r.format, WGT_FMT_WASM);
    WGT_CHECK_EQ(r.subtype, 1);

    r = detect((const uint8_t *)"", 0);
    WGT_CHECK_EQ(r.format, WGT_FMT_UNKNOWN);
    r = detect((const uint8_t *)"hello, world", 12);
    WGT_CHECK_EQ(r.format, WGT_FMT_UNKNOWN);
    r = detect((const uint8_t *)"\x7F" "EL", 3);
    WGT_CHECK_EQ(r.format, WGT_FMT_UNKNOWN);
}

static wgt_status fat_slice(const uint8_t *b, size_t n, uint32_t index, wgt_fat_slice *sl)
{
    wgt_mem_reader m;
    wgt_mem_reader_init(&m, wgt_span_make(b, n));
    return wgt_fat_slice_get(&m.reader, index, sl);
}

static void test_fat_slices(void)
{
    uint8_t b[160];
    wgt_fat_slice sl;
    wgt_detect_result r;

    /* fat_arch table: x86_64 at 64, arm64e (with PTR_AUTH capability bit) at 96. */
    memset(b, 0, sizeof b);
    put32be(b, 0, 0xCAFEBABE);
    put32be(b, 4, 2);
    put32be(b, 8, 0x01000007);
    put32be(b, 12, 3);
    put32be(b, 16, 64);
    put32be(b, 20, 32);
    put32be(b, 28, 0x0100000C);
    put32be(b, 32, 0x80000002u);
    put32be(b, 36, 96);
    put32be(b, 40, 64);
    r = detect(b, 128);
    WGT_CHECK_EQ(r.format, WGT_FMT_MACHO_FAT);
    WGT_CHECK_EQ(r.subtype, 2);

    WGT_CHECK(fat_slice(b, 128, 0, &sl) == WGT_OK);
    WGT_CHECK_EQ(sl.cputype, 0x01000007);
    WGT_CHECK_EQ(sl.cpusubtype, 3);
    WGT_CHECK_EQ(sl.offset, 64);
    WGT_CHECK_EQ(sl.size, 32);
    WGT_CHECK_EQ(sl.flags, 0);
    WGT_CHECK(strcmp(wgt_macho_arch_name(sl.cputype, sl.cpusubtype), "x86_64") == 0);

    WGT_CHECK(fat_slice(b, 128, 1, &sl) == WGT_OK);
    WGT_CHECK_EQ(sl.cputype, 0x0100000C);
    WGT_CHECK_EQ(sl.cpusubtype, 0x80000002u);
    WGT_CHECK_EQ(sl.offset, 96);
    WGT_CHECK_EQ(sl.size, 64);
    WGT_CHECK(sl.flags & WGT_DF_TRUNCATED); /* 96 + 64 > 128 */
    WGT_CHECK(strcmp(wgt_macho_arch_name(sl.cputype, sl.cpusubtype), "arm64e") == 0);
    WGT_CHECK(fat_slice(b, 160, 1, &sl) == WGT_OK);
    WGT_CHECK_EQ(sl.flags, 0);

    WGT_CHECK(fat_slice(b, 128, 2, &sl) == WGT_E_INVALID_ARG); /* past nfat_arch */
    WGT_CHECK(fat_slice(b, 40, 1, &sl) == WGT_E_TRUNCATED);    /* entry cut off */

    /* fat64 header: 64-bit offset and size. */
    memset(b, 0, sizeof b);
    put32be(b, 0, 0xCAFEBABF);
    put32be(b, 4, 1);
    put32be(b, 8, 0x01000007);
    put32be(b, 12, 8); /* CPU_SUBTYPE_X86_64_H */
    put32be(b, 16, 1);
    put32be(b, 20, 0); /* offset 0x1_0000_0000 */
    put32be(b, 28, 0x10);
    r = detect(b, 64);
    WGT_CHECK_EQ(r.format, WGT_FMT_MACHO_FAT);
    WGT_CHECK(fat_slice(b, 64, 0, &sl) == WGT_OK);
    WGT_CHECK_EQ(sl.offset, 0x100000000ull);
    WGT_CHECK_EQ(sl.size, 0x10);
    WGT_CHECK(sl.flags & WGT_DF_TRUNCATED);
    WGT_CHECK(strcmp(wgt_macho_arch_name(sl.cputype, sl.cpusubtype), "x86_64h") == 0);

    /* Not a universal header: a thin Mach-O, and a Java class file. */
    memset(b, 0, sizeof b);
    put32le(b, 0, 0xFEEDFACF);
    WGT_CHECK(fat_slice(b, 64, 0, &sl) == WGT_E_INVALID_ARG);
    put32be(b, 0, 0xCAFEBABE);
    put16be(b, 6, 65);
    WGT_CHECK(fat_slice(b, 64, 0, &sl) == WGT_E_INVALID_ARG);
    WGT_CHECK(fat_slice(b, 3, 0, &sl) == WGT_E_INVALID_ARG);
    WGT_CHECK(wgt_fat_slice_get(NULL, 0, &sl) == WGT_E_INVALID_ARG);

    WGT_CHECK(strcmp(wgt_macho_arch_name(12, 11), "armv7s") == 0);
    WGT_CHECK(strcmp(wgt_macho_arch_name(0x0100000C, 0), "arm64") == 0);
    WGT_CHECK(strcmp(wgt_macho_arch_name(7, 3), "i386") == 0);
    WGT_CHECK(strcmp(wgt_macho_arch_name(0x12345678, 0), "unknown") == 0);
}

void test_detect(void)
{
    test_pe();
    test_elf();
    test_macho();
    test_fat_slices();
    test_other();
}
