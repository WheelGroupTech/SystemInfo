/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgtscan - find executable files and report their formats as JSON lines.
 *
 *   wgtscan [-a] [-x] PATH...
 */
#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <shellapi.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_detect.h"
#include "wgt/wgt_pal.h"
#include "wgt/wgt_text.h"
#include "walk.h"

typedef struct scan {
    bool all;
    uint64_t files, matched, errors;
} scan;

/* Writes s as a JSON string. Bytes that are not UTF-8 become U+FFFD;
 * returns true when that happened so the caller can add an exact copy. */
static bool json_str(FILE *o, const char *s, size_t n)
{
    const uint8_t *p = (const uint8_t *)s;
    bool lossy = false;
    size_t i = 0;

    fputc('"', o);
    while (i < n) {
        uint32_t cp;
        size_t k = wgt_utf8_decode(p + i, n - i, &cp);
        if (k == 0) {
            fputs("\\ufffd", o);
            lossy = true;
            i++;
            continue;
        }
        if (cp == '"' || cp == '\\')
            fprintf(o, "\\%c", (char)cp);
        else if (cp == '\n')
            fputs("\\n", o);
        else if (cp == '\r')
            fputs("\\r", o);
        else if (cp == '\t')
            fputs("\\t", o);
        else if (cp < 0x20u)
            fprintf(o, "\\u%04x", (unsigned)cp);
        else
            fwrite(p + i, 1, k, o);
        i += k;
    }
    fputc('"', o);
    return lossy;
}

static void json_path(FILE *o, const char *path)
{
    size_t n = strlen(path), i;

    fputs("{\"path\":", o);
    if (json_str(o, path, n)) {
        fputs(",\"path_hex\":\"", o);
        for (i = 0; i < n; i++)
            fprintf(o, "%02x", (unsigned)(uint8_t)path[i]);
        fputc('"', o);
    }
}

static void print_flags(FILE *o, uint32_t flags)
{
    static const struct { uint32_t bit; const char *name; } k[] = {
        { WGT_DF_TRUNCATED, "truncated" }, { WGT_DF_MALFORMED, "malformed" },
        { WGT_DF_DLL, "dll" },             { WGT_DF_DOTNET, "dotnet" },
        { WGT_DF_INTERP_CUT, "interp_cut" },
    };
    size_t i;
    bool first = true;

    if (flags == 0)
        return;
    fputs(",\"flags\":[", o);
    for (i = 0; i < WGT_ARRAY_COUNT(k); i++) {
        if (flags & k[i].bit) {
            fprintf(o, "%s\"%s\"", first ? "" : ",", k[i].name);
            first = false;
        }
    }
    fputc(']', o);
}

/* Prints the architecture table of a universal Mach-O as "slices":[...].
 * Stops at the first unreadable entry and names it in "slices_error". */
static void print_fat_slices(FILE *o, const wgt_reader *rd, uint32_t count)
{
    uint32_t i;

    fputs(",\"slices\":[", o);
    for (i = 0; i < count; i++) {
        wgt_fat_slice sl;
        wgt_status st = wgt_fat_slice_get(rd, i, &sl);
        if (WGT_FAILED(st)) {
            fprintf(o, "],\"slices_error\":\"%s\"", wgt_status_name(st));
            return;
        }
        fprintf(o, "%s{\"arch\":\"%s\",\"machine\":\"%s\",\"machine_id\":%lu,"
                   "\"cpusubtype\":%lu,\"offset\":%llu,\"size\":%llu",
                i ? "," : "", wgt_macho_arch_name(sl.cputype, sl.cpusubtype),
                wgt_machine_name(WGT_FMT_MACHO_FAT, sl.cputype),
                (unsigned long)sl.cputype, (unsigned long)sl.cpusubtype,
                (unsigned long long)sl.offset, (unsigned long long)sl.size);
        print_flags(o, sl.flags);
        fputc('}', o);
    }
    fputc(']', o);
}

static void print_error(scan *s, const char *path, wgt_status st)
{
    s->errors++;
    json_path(stdout, path);
    printf(",\"error\":\"%s\"}\n", wgt_status_name(st));
}

static void on_entry(void *ctx, const char *path, const walk_entry *e)
{
    scan *s = (scan *)ctx;
    wgt_detect_result r;
    wgt_file *f;
    wgt_status st;
    uint64_t size;

    if (WGT_FAILED(e->status)) {
        print_error(s, path, e->status);
        return;
    }
    s->files++;
    st = wgt_file_open(path, &f);
    if (st == WGT_E_NOT_REGULAR)
        return; /* replaced by a link or device since the walk saw it */
    if (WGT_FAILED(st)) {
        print_error(s, path, st);
        return;
    }
    size = wgt_file_reader(f)->size;
    st = wgt_detect(wgt_file_reader(f), &r);
    if (WGT_FAILED(st)) {
        wgt_file_close(f);
        print_error(s, path, st);
        return;
    }
    if (r.format == WGT_FMT_UNKNOWN && !s->all) {
        wgt_file_close(f);
        return;
    }
    if (r.format != WGT_FMT_UNKNOWN)
        s->matched++;

    json_path(stdout, path);
    printf(",\"size\":%llu,\"format\":\"%s\",\"kind\":\"%s\"", (unsigned long long)size,
           wgt_format_name(r.format), wgt_detect_kind(&r));
    if (r.bits)
        printf(",\"bits\":%u", (unsigned)r.bits);
    if (r.endian != WGT_ENDIAN_NONE)
        printf(",\"endian\":\"%s\"", r.endian == WGT_ENDIAN_LITTLE ? "le" : "be");
    if (r.format == WGT_FMT_PE || r.format == WGT_FMT_ELF || r.format == WGT_FMT_MACHO ||
        r.format == WGT_FMT_MACHO_FAT)
        printf(",\"machine\":\"%s\",\"machine_id\":%lu",
               wgt_machine_name(r.format, r.machine), (unsigned long)r.machine);
    if (r.format != WGT_FMT_UNKNOWN && r.format != WGT_FMT_SCRIPT && r.format != WGT_FMT_MZ)
        printf(",\"subtype\":%lu", (unsigned long)r.subtype);
    print_flags(stdout, r.flags);
    if (r.format == WGT_FMT_MACHO_FAT)
        print_fat_slices(stdout, wgt_file_reader(f), r.subtype);
    wgt_file_close(f);
    if (e->has_mode)
        printf(",\"exec_perm\":%s", (e->mode & 0111u) ? "true" : "false");
    if (r.format == WGT_FMT_SCRIPT) {
        fputs(",\"interp\":", stdout);
        (void)json_str(stdout, r.interp, strlen(r.interp));
    }
    fputs("}\n", stdout);
}

static void usage(void)
{
    fputs("usage: wgtscan [-a] [-x] PATH...\n"
          "  Walks each PATH and prints one JSON object per executable file.\n"
          "  -a  also report files whose format is not recognised\n"
          "  -x  stay on the filesystem of each PATH (Unix)\n",
          stderr);
}

static int run(int argc, char **argv)
{
    scan s;
    walk_opts opts;
    int i, npaths = 0;

    memset(&s, 0, sizeof s);
    memset(&opts, 0, sizeof opts);
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-a") == 0)
            s.all = true;
        else if (strcmp(argv[i], "-x") == 0)
            opts.one_filesystem = true;
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        } else if (argv[i][0] == '-' && argv[i][1] != '\0') {
            usage();
            return 2;
        }
    }
    for (i = 1; i < argc; i++) {
        wgt_status st;
        if (argv[i][0] == '-' && argv[i][1] != '\0')
            continue;
        npaths++;
        st = walk_path(argv[i], &opts, on_entry, &s);
        if (WGT_FAILED(st))
            print_error(&s, argv[i], st);
    }
    if (npaths == 0) {
        usage();
        return 2;
    }
    fflush(stdout);
    fprintf(stderr, "wgtscan: %llu files, %llu recognised, %llu errors\n",
            (unsigned long long)s.files, (unsigned long long)s.matched,
            (unsigned long long)s.errors);
    return s.errors ? 1 : 0;
}

#if defined(_WIN32)
/* Use the UTF-16 command line so non-ANSI paths survive, as WTF-8. */
int main(void)
{
    int argc = 0, i, rc;
    wchar_t **wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    char **argv;

    if (wargv == NULL)
        return 2;
    argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    if (argv == NULL)
        return 2;
    for (i = 0; i < argc; i++) {
        size_t n = wcslen(wargv[i]), len;
        if (WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)wargv[i], n, NULL, 0, &len)) ||
            (argv[i] = (char *)malloc(len + 1)) == NULL ||
            WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)wargv[i], n, argv[i], len, &len)))
            return 2;
        argv[i][len] = '\0';
    }
    LocalFree(wargv);
    rc = run(argc, argv);
    for (i = 0; i < argc; i++)
        free(argv[i]);
    free(argv);
    return rc;
}
#else
int main(int argc, char **argv)
{
    return run(argc, argv);
}
#endif
