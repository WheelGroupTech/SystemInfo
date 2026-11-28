/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgtscan - find executable files and report their formats as JSON lines.
 *
 *   wgtscan [-a] [-s] [-x] PATH...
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

#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_detect.h"
#include "wgt/wgt_pal.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "wgt/wgt_text.h"
#include "walk.h"

typedef struct scan {
    bool all;
    bool sigs;
    uint64_t files, matched, errors;
    uint64_t sig_checked, sig_signed, sig_ok, sig_bad, sig_errors;
    uint64_t signer_ok, signer_bad, signer_unchecked, chain_ok;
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

static void print_hex(FILE *o, const char *key, const uint8_t *p, size_t n)
{
    size_t i;
    fprintf(o, ",\"%s\":\"", key);
    for (i = 0; i < n; i++)
        fprintf(o, "%02x", (unsigned)p[i]);
    fputc('"', o);
}

static void print_bool(FILE *o, const char *key, bool v)
{
    fprintf(o, ",\"%s\":%s", key, v ? "true" : "false");
}

/* "key":true/false when the check ran to a verdict, else "key_error":"why". */
static void print_verdict(FILE *o, const char *key, wgt_status st)
{
    if (st == WGT_OK || st == WGT_E_BAD_SIGNATURE)
        print_bool(o, key, st == WGT_OK);
    else
        fprintf(o, ",\"%s_error\":\"%s\"", key, wgt_status_name(st));
}

static void print_name(FILE *o, const char *key, const char *name, size_t len)
{
    if (len == 0)
        return;
    fprintf(o, ",\"%s\":", key);
    (void)json_str(o, name, len);
}

/* Signer and chain results, for a signed file. */
static void print_signer(scan *s, FILE *o, const wgt_authenticode *ac)
{
    if (ac->signer_status == WGT_OK)
        s->signer_ok++;
    else if (ac->signer_status == WGT_E_BAD_SIGNATURE)
        s->signer_bad++;
    else
        s->signer_unchecked++;
    if (ac->flags & WGT_AC_CHAIN_OK)
        s->chain_ok++;

    print_verdict(o, "signer_ok", ac->signer_status);
    if (ac->signer_status == WGT_E_NOT_FOUND)
        return; /* no signer certificate, so nothing more to say */
    print_name(o, "signer", ac->signer_name, ac->signer_name_len);
    if (ac->signer_key == WGT_KEY_RSA || ac->signer_key == WGT_KEY_EC)
        fprintf(o, ",\"signer_key\":\"%s-%lu\"", wgt_key_type_name(ac->signer_key),
                (unsigned long)ac->signer_key_bits);
    print_bool(o, "code_signing", (ac->flags & WGT_AC_CODE_SIGNING) != 0);
    print_verdict(o, "chain_ok", ac->chain_status);
    fprintf(o, ",\"chain\":%lu,\"certs\":%lu", (unsigned long)ac->chain_len,
            (unsigned long)ac->certs);
    print_name(o, "root", ac->root_name, ac->root_name_len);
    print_bool(o, "root_included", (ac->flags & WGT_AC_ROOT_INCLUDED) != 0);
}

/* Checks the embedded Authenticode signature and prints "authenticode":{...}. */
static void print_authenticode(scan *s, FILE *o, const wgt_reader *rd)
{
    static const struct { uint32_t bit; const char *name; } k[] = {
        { WGT_PE_F_CERT_RANGE, "cert_out_of_file" },
        { WGT_PE_F_CERT_NOT_END, "data_after_cert_table" },
        { WGT_PE_F_CERT_OVERLAP, "cert_table_overlaps_image" },
        { WGT_PE_F_SECT_PAST_END, "section_past_eof" },
    };
    wgt_authenticode ac;
    wgt_status st;
    size_t i;
    bool first = true;

    st = wgt_authenticode_check(rd, wgt_pal_heap(), wgt_soft_hash_provider(),
                                wgt_soft_pubkey_provider(), &ac);
    s->sig_checked++;
    fputs(",\"authenticode\":{", o);
    fprintf(o, "\"signed\":%s", (ac.flags & WGT_AC_SIGNED) ? "true" : "false");
    if (ac.flags & WGT_AC_SIGNED) {
        s->sig_signed++;
        fprintf(o, ",\"digest_alg\":\"%s\"", wgt_hash_name(ac.digest_alg));
        if (ac.signer_alg != ac.digest_alg)
            fprintf(o, ",\"signer_alg\":\"%s\"", wgt_hash_name(ac.signer_alg));
        if (ac.digest_len != 0) {
            bool ok = (ac.flags & WGT_AC_DIGEST_OK) != 0;
            /* After an error the checks did not run: leave the verdicts
             * out rather than report them as false. */
            if (WGT_SUCCEEDED(st))
                fprintf(o, ",\"digest_ok\":%s,\"content_ok\":%s", ok ? "true" : "false",
                        (ac.flags & WGT_AC_CONTENT_OK) ? "true" : "false");
            print_hex(o, "digest", ac.signed_digest, ac.digest_len);
            if (!ok && WGT_SUCCEEDED(st))
                print_hex(o, "file_digest", ac.file_digest, ac.digest_len);
            if (ok && (ac.flags & WGT_AC_CONTENT_OK))
                s->sig_ok++;
            else if (WGT_SUCCEEDED(st))
                s->sig_bad++;
        }
        print_signer(s, o, &ac);
        fprintf(o, ",\"signers\":%lu,\"nested\":%lu", (unsigned long)ac.signers,
                (unsigned long)ac.nested);
        if (ac.entries > 1)
            fprintf(o, ",\"entries\":%lu", (unsigned long)ac.entries);
    }
    if (ac.pe_flags != 0) {
        fputs(",\"pe_flags\":[", o);
        for (i = 0; i < WGT_ARRAY_COUNT(k); i++) {
            if (ac.pe_flags & k[i].bit) {
                fprintf(o, "%s\"%s\"", first ? "" : ",", k[i].name);
                first = false;
            }
        }
        fputc(']', o);
    }
    if (WGT_FAILED(st)) {
        s->sig_errors++;
        fprintf(o, ",\"error\":\"%s\"", wgt_status_name(st));
    }
    fputc('}', o);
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
    if (s->sigs && r.format == WGT_FMT_PE)
        print_authenticode(s, stdout, wgt_file_reader(f));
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
    fputs("usage: wgtscan [-a] [-s] [-x] PATH...\n"
          "  Walks each PATH and prints one JSON object per executable file.\n"
          "  -a  also report files whose format is not recognised\n"
          "  -s  check embedded Authenticode signatures of PE files (reads whole files)\n"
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
        else if (strcmp(argv[i], "-s") == 0)
            s.sigs = true;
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
    if (s.sigs) {
        fprintf(stderr,
                "wgtscan: %llu PE files checked, %llu signed: %llu hash ok, %llu mismatch, "
                "%llu errors\n",
                (unsigned long long)s.sig_checked, (unsigned long long)s.sig_signed,
                (unsigned long long)s.sig_ok, (unsigned long long)s.sig_bad,
                (unsigned long long)s.sig_errors);
        fprintf(stderr,
                "wgtscan: signers: %llu verified, %llu bad signature, %llu not checked; "
                "%llu chains ok\n",
                (unsigned long long)s.signer_ok, (unsigned long long)s.signer_bad,
                (unsigned long long)s.signer_unchecked, (unsigned long long)s.chain_ok);
    }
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
