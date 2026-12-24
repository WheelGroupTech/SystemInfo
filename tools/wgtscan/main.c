/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgtscan - find executable files and report their formats as JSON lines.
 *
 *   wgtscan [-a] [-s [-T] [-t FILE]... [-A FILE]... [-R PATH]... [-C] [-c PATH]...
 *           [-K FILE]... [-P soft|os|both]] [-x] PATH...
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
#include <time.h>

#include "wgt/wgt_authenticode.h"
#include "wgt/wgt_codesign.h"
#include "wgt/wgt_ctl.h"
#include "wgt/wgt_detect.h"
#include "wgt/wgt_modsig.h"
#include "wgt/wgt_pal.h"
#include "wgt/wgt_pe.h"
#include "wgt/wgt_text.h"
#include "catalogs.h"
#include "cryptocheck.h"
#include "decompress.h"
#include "distrust.h"
#include "links.h"
#include "revocation.h"
#include "roots.h"
#include "walk.h"

typedef struct scan {
    bool all;
    bool sigs;
    uint64_t files, matched, errors;
    uint64_t sig_checked, sig_signed, sig_ok, sig_bad, sig_errors;
    uint64_t signer_ok, signer_bad, signer_unchecked, chain_ok, valid, expired;
    uint64_t ts_ok, ts_bad, ts_none, nested_checked, nested_ok, trusted, untrusted;
    uint64_t cat_listed, cat_listed_unsigned, cat_ok, unsigned_unlisted, image_errors;
    uint64_t distrusted, d_disallowed, d_purpose, d_disabled, d_not_before, d_usage, lifetime;
    uint64_t pss, d_revoked, rev_good, rev_unknown, rev_later, rev_revoked;
    uint64_t cs_checked, cs_signed, cs_adhoc, cs_verified, cs_code_bad, cs_errors;
    uint64_t ms_checked, ms_signed, ms_verified, ms_no_key, ms_bad, ms_errors;
    uint64_t ms_compressed, ms_decompress_errors;
    const wgt_span *kkeys;        /* the keys the kernel trusts for modules (-K) */
    size_t nkkeys;
    const wgt_trust_store *trust; /* NULL: trust is not checked */
    wgt_ac_params params;         /* for embedded signatures and catalogs alike */
    catalogs cats;
    links links;                  /* certificate links already verified */
    cryptocheck crypto;           /* what verifies them (-P) */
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

/*
 * "key":true/false when the check ran to a verdict (st is WGT_OK or fail,
 * the failure that means "no"), else "key_error":"why".
 */
static void print_verdict(FILE *o, const char *key, wgt_status st, wgt_status fail)
{
    if (st == WGT_OK || st == fail)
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

/* Seconds since 1970 as "YYYY-MM-DDTHH:MM:SSZ" (civil_from_days, H. Hinnant). */
static void print_time(FILE *o, const char *key, int64_t t)
{
    int64_t days = t >= 0 ? t / 86400 : -((-t + 86399) / 86400);
    int64_t secs = t - days * 86400, z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1, m = mp < 10 ? mp + 3 : mp - 9;
    int64_t y = yoe + era * 400 + (m <= 2 ? 1 : 0);

    fprintf(o, ",\"%s\":\"%04lld-%02lld-%02lldT%02lld:%02lld:%02lldZ\"", key, (long long)y,
            (long long)m, (long long)d, (long long)(secs / 3600),
            (long long)(secs / 60 % 60), (long long)(secs % 60));
}

/* Why a chain is not trusted, as "distrust":[...]. */
static void print_distrust(FILE *o, uint32_t d)
{
    static const struct { uint32_t bit; const char *name; } k[] = {
        { WGT_AC_D_DISALLOWED, "disallowed" }, { WGT_AC_D_PURPOSE, "purpose" },
        { WGT_AC_D_DISABLED, "disabled" },     { WGT_AC_D_NOT_BEFORE, "not_before" },
        { WGT_AC_D_USAGE, "usage" },           { WGT_AC_D_REVOKED, "revoked" },
    };
    size_t i;
    bool first = true;

    fputs(",\"distrust\":[", o);
    for (i = 0; i < WGT_ARRAY_COUNT(k); i++) {
        if (d & k[i].bit) {
            fprintf(o, "%s\"%s\"", first ? "" : ",", k[i].name);
            first = false;
        }
    }
    fputc(']', o);
}

/* What the CRLs say about a chain, when there are any. */
static void print_revocation(FILE *o, const wgt_ac_signer *r)
{
    static const char *const names[] = { NULL, "unknown", "good", "revoked_later", "revoked" };
    const char *reason;

    if (r->rev == WGT_AC_REV_NOT_CHECKED || r->rev >= WGT_ARRAY_COUNT(names))
        return;
    fprintf(o, ",\"revocation\":\"%s\"", names[r->rev]);
    if (r->rev != WGT_AC_REV_LATER && r->rev != WGT_AC_REV_REVOKED)
        return;
    print_name(o, "revoked_cert", r->revoked_name, r->revoked_name_len);
    print_time(o, "revoked_at", r->rev_time);
    reason = wgt_crl_reason_name(r->rev_reason);
    if (reason != NULL)
        fprintf(o, ",\"revocation_reason\":\"%s\"", reason);
}

/* A signer or time-stamping authority, its chain, and its validity. */
static void print_signer(FILE *o, const wgt_ac_signer *r, const char *eku, const uint32_t *certs)
{
    print_verdict(o, "signer_ok", r->status, WGT_E_BAD_SIGNATURE);
    if (r->status == WGT_E_NOT_FOUND || (r->status == WGT_E_UNSUPPORTED && r->name_len == 0))
        return; /* no signer certificate, so nothing more to say */
    if (r->flags & WGT_AC_S_BARE_DIGEST)
        print_bool(o, "bare_digest", true);
    if (r->flags & WGT_AC_S_PSS)
        print_bool(o, "pss", true);
    print_name(o, "signer", r->name, r->name_len);
    if (r->key == WGT_KEY_RSA || r->key == WGT_KEY_EC)
        fprintf(o, ",\"signer_key\":\"%s-%lu\"", wgt_key_type_name(r->key),
                (unsigned long)r->key_bits);
    print_bool(o, eku, (r->flags & WGT_AC_S_EKU) != 0);
    print_verdict(o, "chain_ok", r->chain_status, WGT_E_BAD_SIGNATURE);
    fprintf(o, ",\"chain\":%lu", (unsigned long)r->chain_len);
    if (certs != NULL)
        fprintf(o, ",\"certs\":%lu", (unsigned long)*certs);
    print_name(o, "root", r->root_name, r->root_name_len);
    print_bool(o, "root_included", (r->flags & WGT_AC_S_ROOT_INCLUDED) != 0);
    if (r->trust_status == WGT_OK || r->trust_status == WGT_E_NOT_FOUND ||
        r->trust_status == WGT_E_DISTRUSTED)
        print_bool(o, "trusted", r->trust_status == WGT_OK);
    if (r->distrust != 0)
        print_distrust(o, r->distrust);
    print_verdict(o, "valid", r->time_status, WGT_E_EXPIRED);
    if (r->time_status == WGT_E_EXPIRED)
        print_name(o, "expired_cert", r->expired_name, r->expired_name_len);
    print_revocation(o, r);
}

static void print_timestamp(FILE *o, const wgt_ac_timestamp *ts)
{
    fprintf(o, ",\"timestamp\":{\"kind\":\"%s\"",
            ts->kind == WGT_AC_TS_RFC3161 ? "rfc3161" : "pkcs9");
    if (WGT_FAILED(ts->status)) {
        fprintf(o, ",\"error\":\"%s\"}", wgt_status_name(ts->status));
        return;
    }
    print_time(o, "time", ts->time);
    fprintf(o, ",\"alg\":\"%s\"", wgt_hash_name(ts->alg));
    print_bool(o, "verified", (ts->flags & WGT_AC_TS_VERIFIED) != 0);
    print_bool(o, "imprint_ok", (ts->flags & WGT_AC_TS_IMPRINT_OK) != 0);
    print_bool(o, "content_ok", (ts->flags & WGT_AC_TS_CONTENT_OK) != 0);
    print_signer(o, &ts->tsa, "time_stamping", NULL);
    fputc('}', o);
}

/* The signer, timestamp, and signer count of a signature or catalog. */
static void print_sig_signer(FILE *o, const wgt_ac_sig *g)
{
    print_signer(o, &g->signer, "code_signing", &g->certs);
    if (g->signer.time_status == WGT_OK || g->signer.time_status == WGT_E_EXPIRED)
        fprintf(o, ",\"valid_at\":\"%s\"",
                (g->flags & WGT_AC_TIME_FROM_TS) ? "timestamp" : "now");
    if (g->flags & WGT_AC_LIFETIME)
        print_bool(o, "lifetime_signing", true);
    if (g->ts.kind != WGT_AC_TS_NONE)
        print_timestamp(o, &g->ts);
    if (g->signers > 1)
        fprintf(o, ",\"signers\":%lu", (unsigned long)g->signers);
}

/* The fields of one signature; the caller opens and closes the object. */
static void print_sig(FILE *o, const wgt_ac_sig *g)
{
    bool ok = (g->flags & WGT_AC_DIGEST_OK) != 0;

    fprintf(o, ",\"digest_alg\":\"%s\"", wgt_hash_name(g->digest_alg));
    if (g->signer_alg != g->digest_alg)
        fprintf(o, ",\"signer_alg\":\"%s\"", wgt_hash_name(g->signer_alg));
    if (g->digest_len != 0) {
        /* After an error the checks did not run: leave the verdicts
         * out rather than report them as false. */
        if (WGT_SUCCEEDED(g->status))
            fprintf(o, ",\"digest_ok\":%s,\"content_ok\":%s", ok ? "true" : "false",
                    (g->flags & WGT_AC_CONTENT_OK) ? "true" : "false");
        print_hex(o, "digest", g->signed_digest, g->digest_len);
        if (!ok && WGT_SUCCEEDED(g->status))
            print_hex(o, "file_digest", g->file_digest, g->digest_len);
    }
    print_sig_signer(o, g);
}

/* Ranks catalog signatures: trusted first, then valid, then the rest. */
static unsigned cat_rank(const wgt_ac_sig *g)
{
    unsigned r = 0;

    if (WGT_SUCCEEDED(g->status))
        r += 1;
    if (g->flags & WGT_AC_CONTENT_OK)
        r += 2;
    if (g->signer.flags & WGT_AC_S_SIG_OK)
        r += 4;
    if (g->signer.flags & WGT_AC_S_CHAIN_OK)
        r += 8;
    if (g->signer.flags & WGT_AC_S_VALID)
        r += 16;
    if (g->signer.flags & WGT_AC_S_TRUSTED)
        r += 32;
    return r;
}

/* True when a catalog's list, signer, and chain check out, and its trust when asked. */
static bool cat_verified(const scan *s, const wgt_ac_sig *g)
{
    const uint32_t f = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID |
                       (s->trust != NULL ? WGT_AC_S_TRUSTED : 0u);
    return WGT_SUCCEEDED(g->status) && (g->flags & WGT_AC_CONTENT_OK) &&
           (g->signer.flags & f) == f;
}

/*
 * Looks up the image hashes in the catalogs and prints "catalog":{...}
 * for the best-ranked catalog that lists the image, if any. Returns
 * whether one did.
 */
static bool print_catalog(scan *s, FILE *o, const wgt_authenticode *ac)
{
    const cat_file *best = NULL;
    const cat_entry *e;
    wgt_hash_alg best_alg = WGT_HASH_NONE;
    size_t i, j, n, total = 0;

    if (ac->image_status != WGT_OK)
        return false;
    for (i = 0; i < WGT_AC_MAX_IMAGE_ALGS; i++) {
        if (s->params.image_algs[i] == WGT_HASH_NONE)
            continue;
        n = catalogs_find(&s->cats, s->params.image_algs[i], ac->image_digest[i], &e);
        for (j = 0; j < n; j++) {
            const cat_file *f = &s->cats.files[e[j].file];
            if (best == NULL || cat_rank(&f->sig) > cat_rank(&best->sig)) {
                best = f;
                best_alg = s->params.image_algs[i];
            }
        }
        total += n;
    }
    if (best == NULL)
        return false;
    fputs(",\"catalog\":{\"file\":", o);
    (void)json_str(o, best->path, strlen(best->path));
    fprintf(o, ",\"alg\":\"%s\"", wgt_hash_name(best_alg));
    if (total > 1)
        fprintf(o, ",\"listed\":%llu", (unsigned long long)total);
    if (WGT_SUCCEEDED(best->sig.status)) {
        fprintf(o, ",\"signer_alg\":\"%s\"", wgt_hash_name(best->sig.signer_alg));
        print_bool(o, "content_ok", (best->sig.flags & WGT_AC_CONTENT_OK) != 0);
    }
    if (best->sig.signers != 0)
        print_sig_signer(o, &best->sig);
    if (WGT_FAILED(best->sig.status))
        fprintf(o, ",\"error\":\"%s\"", wgt_status_name(best->sig.status));
    fputc('}', o);
    if (cat_verified(s, &best->sig))
        s->cat_ok++;
    return true;
}

/* True when the hashes, the signer, and its chain all check out. */
static bool sig_verified(const wgt_ac_sig *g)
{
    const uint32_t s = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK;
    return WGT_SUCCEEDED(g->status) && (g->flags & WGT_AC_DIGEST_OK) &&
           (g->flags & WGT_AC_CONTENT_OK) && (g->signer.flags & s) == s;
}

static void count_primary(scan *s, const wgt_ac_sig *g)
{
    if (g->signer.status == WGT_OK)
        s->signer_ok++;
    else if (g->signer.status == WGT_E_BAD_SIGNATURE)
        s->signer_bad++;
    else
        s->signer_unchecked++;
    if (g->signer.flags & WGT_AC_S_CHAIN_OK)
        s->chain_ok++;
    if (g->signer.trust_status == WGT_OK)
        s->trusted++;
    else if (s->trust != NULL)
        s->untrusted++;
    if (g->signer.trust_status == WGT_E_DISTRUSTED) {
        s->distrusted++;
        if (g->signer.distrust & WGT_AC_D_DISALLOWED)
            s->d_disallowed++;
        if (g->signer.distrust & WGT_AC_D_PURPOSE)
            s->d_purpose++;
        if (g->signer.distrust & WGT_AC_D_DISABLED)
            s->d_disabled++;
        if (g->signer.distrust & WGT_AC_D_NOT_BEFORE)
            s->d_not_before++;
        if (g->signer.distrust & WGT_AC_D_USAGE)
            s->d_usage++;
        if (g->signer.distrust & WGT_AC_D_REVOKED)
            s->d_revoked++;
    }
    if (g->signer.rev == WGT_AC_REV_GOOD)
        s->rev_good++;
    else if (g->signer.rev == WGT_AC_REV_UNKNOWN)
        s->rev_unknown++;
    else if (g->signer.rev == WGT_AC_REV_LATER)
        s->rev_later++;
    else if (g->signer.rev == WGT_AC_REV_REVOKED)
        s->rev_revoked++;
    if (g->signer.flags & WGT_AC_S_PSS)
        s->pss++;
    if (g->flags & WGT_AC_LIFETIME)
        s->lifetime++;
    if (g->signer.time_status == WGT_OK)
        s->valid++;
    else if (g->signer.time_status == WGT_E_EXPIRED)
        s->expired++;
    if (g->ts.kind == WGT_AC_TS_NONE)
        s->ts_none++;
    else if (g->ts.flags & WGT_AC_TS_VERIFIED)
        s->ts_ok++;
    else
        s->ts_bad++;
}

/* Checks the embedded Authenticode signatures and prints "authenticode":{...}. */
static void print_authenticode(scan *s, FILE *o, const wgt_reader *rd)
{
    static const struct { uint32_t bit; const char *name; } k[] = {
        { WGT_PE_F_CERT_RANGE, "cert_out_of_file" },
        { WGT_PE_F_CERT_NOT_END, "data_after_cert_table" },
        { WGT_PE_F_CERT_OVERLAP, "cert_table_overlaps_image" },
        { WGT_PE_F_SECT_PAST_END, "section_past_eof" },
    };
    static wgt_authenticode ac; /* several KiB; the walk is single-threaded */
    const wgt_ac_sig *g = &ac.sig[0], *n;
    wgt_status st;
    uint32_t i;
    bool first = true;

    st = wgt_authenticode_check(rd, wgt_pal_heap(), &s->params, &ac);
    s->sig_checked++;
    fputs(",\"authenticode\":{", o);
    fprintf(o, "\"signed\":%s", (ac.flags & WGT_AC_SIGNED) ? "true" : "false");
    if (ac.flags & WGT_AC_SIGNED) {
        s->sig_signed++;
        if (g->digest_len != 0) {
            if ((g->flags & WGT_AC_DIGEST_OK) && (g->flags & WGT_AC_CONTENT_OK))
                s->sig_ok++;
            else if (WGT_SUCCEEDED(st))
                s->sig_bad++;
        }
        count_primary(s, g);
        print_sig(o, g);
        fprintf(o, ",\"nested\":%lu", (unsigned long)ac.nested);
        if (ac.count > 1) {
            fputs(",\"nested_sigs\":[", o);
            for (i = 1; i < ac.count; i++) {
                n = &ac.sig[i];
                s->nested_checked++;
                if (sig_verified(n))
                    s->nested_ok++;
                fprintf(o, "%s{\"index\":%lu", i > 1 ? "," : "", (unsigned long)i);
                if (n->signers != 0)
                    print_sig(o, n);
                if (WGT_FAILED(n->status))
                    fprintf(o, ",\"error\":\"%s\"", wgt_status_name(n->status));
                fputc('}', o);
            }
            fputc(']', o);
        }
        if (ac.entries > 1)
            fprintf(o, ",\"entries\":%lu", (unsigned long)ac.entries);
    }
    if (s->cats.count != 0) {
        if (print_catalog(s, o, &ac)) {
            s->cat_listed++;
            if (!(ac.flags & WGT_AC_SIGNED))
                s->cat_listed_unsigned++;
        } else if (!(ac.flags & WGT_AC_SIGNED)) {
            s->unsigned_unlisted++;
        }
        if (ac.image_status != WGT_OK) {
            s->image_errors++;
            fprintf(o, ",\"image_hash_error\":\"%s\"", wgt_status_name(ac.image_status));
        }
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

/* Reads the whole file at path; defined below. */
static wgt_status read_whole(const char *path, uint8_t **out, size_t *len);

static bool is_sep(char c)
{
#if defined(_WIN32)
    return c == '/' || c == '\\';
#else
    return c == '/';
#endif
}

/* Length of path[0..n) without its last component and the separator before it. */
static size_t parent_len(const char *path, size_t n)
{
    while (n > 0 && !is_sep(path[n - 1]))
        n--;
    while (n > 1 && is_sep(path[n - 1]) && is_sep(path[n - 2]))
        n--;
    return n > 0 ? n - 1 : 0;
}

/* True when the last component of path[0..n) is name. */
static bool last_is(const char *path, size_t n, const char *name)
{
    size_t k = strlen(name);
    return n >= k + 1 && is_sep(path[n - k - 1]) && memcmp(path + n - k, name, k) == 0;
}

/* True when dir/name can be opened as a regular file. */
static bool file_in(const char *dir, const char *name)
{
    char path[4096];
    wgt_file *f;
    int n = snprintf(path, sizeof path, "%s/%s", dir, name);

    if (n < 0 || (size_t)n >= sizeof path || WGT_FAILED(wgt_file_open(path, &f)))
        return false;
    wgt_file_close(f);
    return true;
}

/*
 * The directory of the bundle whose main executable is at path, in buf:
 * X.app/Contents for X.app/Contents/MacOS/X (apps, plug-ins, XPC
 * services), X.framework/Versions/A for X.framework/Versions/A/X, or the
 * executable's own directory when that holds an Info.plist (a shallow
 * bundle, such as /usr/libexec/ApplicationFirewall). *info gets where
 * Info.plist lies under it. False when path is in none of these.
 */
static bool bundle_dir(const char *path, char *buf, size_t cap, const char **info)
{
    size_t dir = parent_len(path, strlen(path)), up;
    bool shallow = false;

    if (dir == 0)
        return false;
    up = parent_len(path, dir);
    if (last_is(path, dir, "MacOS") && last_is(path, up, "Contents")) {
        *info = "Info.plist";
        dir = up;
    } else if (up != 0 && last_is(path, up, "Versions")) {
        *info = "Resources/Info.plist";
    } else {
        *info = "Info.plist";
        shallow = true;
    }
    if (dir + 1 > cap)
        return false;
    memcpy(buf, path, dir);
    buf[dir] = '\0';
    return !shallow || file_in(buf, *info);
}

/* Whether the file dir/name hashes to want, as a special slot of cs holds it. */
static wgt_status bundle_file_ok(const scan *s, const wgt_codesign *cs, const char *dir,
                                 const char *name, const uint8_t *want)
{
    uint8_t md[WGT_HASH_MAX_SIZE], *data;
    char path[4096];
    size_t len;
    wgt_status st;
    int n;

    n = snprintf(path, sizeof path, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof path)
        return WGT_E_UNSUPPORTED;
    st = read_whole(path, &data, &len);
    if (WGT_FAILED(st))
        return st;
    st = wgt_hash_span(s->params.hash, wgt_pal_heap(), wgt_codesign_hash_alg(cs->hash_type),
                       wgt_span_make(data, len), md, sizeof md);
    free(data);
    if (WGT_FAILED(st))
        return st;
    return memcmp(md, want, cs->hash_size) == 0 ? WGT_OK : WGT_E_BAD_SIGNATURE;
}

static const char *cs_hash_name(uint8_t type)
{
    switch (type) {
    case WGT_CS_HASH_SHA1: return "sha1";
    case WGT_CS_HASH_SHA256: return "sha256";
    case WGT_CS_HASH_SHA256_TRUNCATED: return "sha256_truncated";
    case WGT_CS_HASH_SHA384: return "sha384";
    default: return "unknown";
    }
}

/* The special slots that differ or whose component is missing, as "bad_slots":[...]. */
static void print_bad_slots(FILE *o, uint32_t bad)
{
    static const char *const names[] = {
        NULL, "info_plist", "requirements", "resources", "application", "entitlements",
        "rep_specific", "der_entitlements", "launch_constraint_self",
        "launch_constraint_parent", "launch_constraint_responsible", "library_constraint",
    };
    size_t k;
    bool first = true;

    fputs(",\"bad_slots\":[", o);
    for (k = 1; k < WGT_ARRAY_COUNT(names); k++) {
        if (bad & (1u << k)) {
            fprintf(o, "%s\"%s\"", first ? "" : ",", names[k]);
            first = false;
        }
    }
    fputc(']', o);
}

/*
 * Checks the code signature of one Mach-O image (a thin file, or the
 * slice at base) and prints "codesign":{...}. When path lies in a bundle,
 * the Info.plist and CodeResources files are checked against the slots
 * that seal them; the resources CodeResources lists are not.
 */
static void print_codesign(scan *s, FILE *o, const wgt_reader *rd, uint64_t base, uint64_t size,
                           const char *path)
{
    static wgt_codesign cs; /* the walk is single-threaded */
    const wgt_ac_sig *g = &cs.sig;
    const uint32_t chain = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK;
    wgt_status st, info_st = WGT_OK, res_st = WGT_OK;
    const char *info = NULL;
    char dir[4096];
    bool bundle, code_ok, ok;
    uint32_t bad;

    st = wgt_codesign_check(rd, base, size, wgt_pal_heap(), &s->params, &cs);
    if (st == WGT_E_INVALID_ARG)
        return; /* not a Mach-O image: an ar archive in a universal static library */
    s->cs_checked++;
    bad = cs.bad_slots;
    fputs(",\"codesign\":{", o);
    fprintf(o, "\"signed\":%s", (cs.flags & WGT_CS_SIGNED) ? "true" : "false");
    if (cs.flags & WGT_CS_SIGNED) {
        s->cs_signed++;
        print_bool(o, "adhoc", (cs.flags & WGT_CS_ADHOC) != 0);
        print_name(o, "identifier", cs.ident, cs.ident_len);
        print_name(o, "team", cs.team, cs.team_len);
        print_hex(o, "cdhash", cs.cdhash, cs.cdhash_len < 20 ? cs.cdhash_len : 20u);
        fprintf(o, ",\"hash\":\"%s\",\"cds\":%lu,\"cd_version\":%lu,\"cd_flags\":%lu",
                cs_hash_name(cs.hash_type), (unsigned long)cs.cd_count,
                (unsigned long)cs.cd_version, (unsigned long)cs.cd_flags);
        if (cs.cd_flags & WGT_CS_CD_RUNTIME)
            print_bool(o, "runtime", true);
        if (cs.platform != 0)
            fprintf(o, ",\"platform\":%u", (unsigned)cs.platform);
        fprintf(o, ",\"code_limit\":%llu", (unsigned long long)cs.code_limit);
        if (cs.page_status != WGT_OK || (cs.flags & WGT_CS_PAGES_OK)) {
            print_verdict(o, "pages_ok", cs.page_status, WGT_E_BAD_SIGNATURE);
            if (cs.page_status == WGT_E_BAD_SIGNATURE)
                fprintf(o, ",\"bad_page\":%lu", (unsigned long)cs.bad_page);
        }
    }
    if (WGT_SUCCEEDED(st) && (cs.flags & WGT_CS_SIGNED)) {
        /*
         * Slot 1 seals the bundle's Info.plist for a bundle's main
         * executable, even one that embeds a plist too, and the embedded
         * plist for anything else, such as a helper tool beside it. Which
         * one this is would take the bundle's CFBundleExecutable, so the
         * slot is taken to seal whichever of the two it matches.
         */
        bundle = (cs.slots & (1u << 1 | 1u << 3)) != 0 &&
                 bundle_dir(path, dir, sizeof dir, &info);
        bad &= ~(1u << 1);
        print_bool(o, "slots_ok", bad == 0);
        if (bad != 0)
            print_bad_slots(o, bad);
        if (cs.slots & (1u << 1)) {
            info_st = bundle ? bundle_file_ok(s, &cs, dir, info, cs.info_hash)
                             : WGT_E_NOT_FOUND;
            if (info_st != WGT_OK && (cs.flags & WGT_CS_INFO_EMBEDDED))
                info_st = (cs.bad_slots & (1u << 1)) ? WGT_E_BAD_SIGNATURE : WGT_OK;
            print_verdict(o, "info_plist_ok", info_st, WGT_E_BAD_SIGNATURE);
        }
        if (cs.slots & (1u << 3)) {
            res_st = bundle ? bundle_file_ok(s, &cs, dir, "_CodeSignature/CodeResources",
                                             cs.resources_hash)
                            : WGT_E_NOT_FOUND;
            print_verdict(o, "resources_ok", res_st, WGT_E_BAD_SIGNATURE);
        }
    }

    /* The signer. */
    if ((cs.flags & WGT_CS_SIGNED) && !(cs.flags & WGT_CS_ADHOC)) {
        if (!(cs.flags & WGT_CS_HAS_CMS)) {
            print_bool(o, "has_cms", false);
        } else if (g->signers != 0) {
            fprintf(o, ",\"signer_alg\":\"%s\"", wgt_hash_name(g->signer_alg));
            if (WGT_SUCCEEDED(g->status)) {
                print_bool(o, "content_ok", (g->flags & WGT_AC_CONTENT_OK) != 0);
                if (cs.flags & (WGT_CS_AGILITY_V1 | WGT_CS_AGILITY_V2))
                    print_bool(o, "agility_ok", (cs.flags & WGT_CS_AGILITY_OK) != 0);
            }
            count_primary(s, g);
            print_sig_signer(o, g);
            if (cs.flags & WGT_CS_EXPIRY_OK)
                print_bool(o, "expiry_allowed", true);
            print_name(o, "signer_team", cs.signer_team, cs.signer_team_len);
            if (cs.flags & WGT_CS_TEAM_DIFFERS)
                print_bool(o, "team_differs", true);
        }
        if (WGT_FAILED(g->status) && g->status != WGT_E_NOT_FOUND)
            fprintf(o, ",\"sig_error\":\"%s\"", wgt_status_name(g->status));
    }

    /* The verdict codesign --verify would give, short of the requirements. */
    if (WGT_SUCCEEDED(st) && (cs.flags & WGT_CS_SIGNED)) {
        code_ok = (cs.flags & WGT_CS_PAGES_OK) && bad == 0 && info_st == WGT_OK &&
                  res_st == WGT_OK;
        ok = code_ok;
        if (cs.flags & WGT_CS_ADHOC) {
            s->cs_adhoc++;
        } else {
            ok = ok && WGT_SUCCEEDED(g->status) && (g->flags & WGT_AC_CONTENT_OK) &&
                 (cs.flags & WGT_CS_AGILITY_OK) && (g->signer.flags & chain) == chain &&
                 ((g->signer.flags & WGT_AC_S_VALID) || (cs.flags & WGT_CS_EXPIRY_OK)) &&
                 (s->trust == NULL || (g->signer.flags & WGT_AC_S_TRUSTED));
        }
        if (!code_ok)
            s->cs_code_bad++;
        if (ok)
            s->cs_verified++;
        print_bool(o, "verified", ok);
    }
    if (WGT_FAILED(st)) {
        s->cs_errors++;
        fprintf(o, ",\"error\":\"%s\"", wgt_status_name(st));
    }
    fputc('}', o);
}

/*
 * Prints "modsig":{...}: the signature appended to a kernel module, judged
 * as the kernel judges it against the keys given with -K. Printed for
 * every signed ELF file and every unsigned relocatable one (a module or
 * object file).
 */
static void print_modsig(scan *s, FILE *o, const wgt_reader *rd, uint64_t size, uint32_t e_type)
{
    static wgt_modsig ms;
    const wgt_ac_signer *r = &ms.sig.signer;
    wgt_status st;

    st = wgt_modsig_check(rd, 0, size, wgt_pal_heap(), &s->params, s->kkeys, s->nkkeys, &ms);
    if (!(ms.flags & WGT_MS_SIGNED) && WGT_SUCCEEDED(st) && e_type != 1u /* ET_REL */)
        return;
    s->ms_checked++;
    fprintf(o, ",\"modsig\":{\"signed\":%s", (ms.flags & WGT_MS_SIGNED) ? "true" : "false");
    if (ms.flags & WGT_MS_SIGNED) {
        s->ms_signed++;
        fprintf(o, ",\"id_type\":%u,\"sig_len\":%lu", (unsigned)ms.id_type,
                (unsigned long)ms.sig_len);
        print_bool(o, "info_ok", (ms.flags & WGT_MS_INFO_OK) != 0);
    }
    if (ms.sig.signers != 0) {
        fprintf(o, ",\"hash\":\"%s\"", wgt_hash_name(ms.sig.signer_alg));
        print_bool(o, "alg_ok", (ms.flags & WGT_MS_ALG_OK) != 0);
        if (ms.flags & WGT_MS_AUTHATTRS)
            print_bool(o, "authattrs", true);
        fprintf(o, ",\"key_id_kind\":\"%s\"", (ms.flags & WGT_MS_SKID) ? "skid" : "serial");
        print_hex(o, "key_id", ms.key_id, ms.key_id_len);
        print_name(o, "issuer", ms.issuer, ms.issuer_len);
        if (ms.sig.certs != 0)
            fprintf(o, ",\"certs\":%lu", (unsigned long)ms.sig.certs);
    }
    if (WGT_SUCCEEDED(st) && (ms.flags & WGT_MS_SIGNED)) {
        print_bool(o, "content_ok", (ms.sig.flags & WGT_AC_CONTENT_OK) != 0);
        print_verdict(o, "signer_ok", r->status, WGT_E_BAD_SIGNATURE);
        print_name(o, "signer", r->name, r->name_len);
        if (r->key == WGT_KEY_RSA || r->key == WGT_KEY_EC)
            fprintf(o, ",\"signer_key\":\"%s-%lu\"", wgt_key_type_name(r->key),
                    (unsigned long)r->key_bits);
        if (r->flags & WGT_AC_S_TRUSTED) {
            fprintf(o, ",\"chain\":%lu", (unsigned long)r->chain_len);
            print_name(o, "key", r->root_name, r->root_name_len);
        }
        print_verdict(o, "trusted", r->trust_status, WGT_E_NOT_FOUND);
        /* Validity, for information: the kernel does not check it. */
        if (r->time_status == WGT_OK || r->time_status == WGT_E_EXPIRED)
            print_bool(o, "valid", r->time_status == WGT_OK);
        if (r->time_status == WGT_E_EXPIRED)
            print_name(o, "expired_cert", r->expired_name, r->expired_name_len);
        print_bool(o, "verified", (ms.flags & WGT_MS_VERIFIED) != 0);
        if (ms.flags & WGT_MS_VERIFIED)
            s->ms_verified++;
        else if (r->trust_status == WGT_E_NOT_FOUND)
            s->ms_no_key++;
        else if (r->status == WGT_E_BAD_SIGNATURE || r->trust_status == WGT_E_BAD_SIGNATURE)
            s->ms_bad++;
    }
    if (WGT_FAILED(st)) {
        s->ms_errors++;
        fprintf(o, ",\"error\":\"%s\"", wgt_status_name(st));
    }
    fputc('}', o);
}

/* Prints the architecture table of a universal Mach-O as "slices":[...],
 * with each slice's code signature when asked. Stops at the first
 * unreadable entry and names it in "slices_error". */
static void print_fat_slices(scan *s, FILE *o, const wgt_reader *rd, uint32_t count,
                             const char *path)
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
        if (s->sigs && !(sl.flags & WGT_DF_TRUNCATED))
            print_codesign(s, o, rd, sl.offset, sl.size, path);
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

/*
 * Prints the conflicts found since the last call, one line each, as found in
 * the file path or else while loading what phase names.
 */
static void print_conflicts(scan *s, const char *path, const char *phase)
{
    while (s->crypto.pending != 0) {
        if (path != NULL)
            json_path(stdout, path);
        else
            printf("{\"phase\":\"%s\"", phase);
        cryptocheck_print_conflict(&s->crypto, stdout);
    }
}

static void on_entry(void *ctx, const char *path, const walk_entry *e)
{
    scan *s = (scan *)ctx;
    wgt_detect_result r;
    wgt_mem_reader mr;
    const wgt_reader *rd;
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    comp_kind ck = COMP_NONE;
    wgt_file *f;
    wgt_status st;
    uint64_t size, isize;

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
    if (s->sigs && r.format == WGT_FMT_UNKNOWN &&
        (ck = comp_detect(path, wgt_file_reader(f))) != COMP_NONE) {
        /* A compressed kernel module: what follows is about its contents. */
        s->ms_compressed++;
        st = comp_read(ck, wgt_file_reader(f), &plain, &plain_len);
        if (WGT_SUCCEEDED(st)) {
            wgt_mem_reader_init(&mr, wgt_span_make(plain, plain_len));
            rd = &mr.reader;
            st = wgt_detect(rd, &r);
        }
        if (WGT_FAILED(st)) {
            s->ms_decompress_errors++;
            json_path(stdout, path);
            printf(",\"size\":%llu,\"compressed\":\"%s\",\"decompress_error\":\"%s\"}\n",
                   (unsigned long long)size, comp_name(ck), wgt_status_name(st));
            free(plain);
            wgt_file_close(f);
            return;
        }
    }
    rd = plain != NULL ? &mr.reader : wgt_file_reader(f);
    isize = rd->size;
    if (r.format == WGT_FMT_UNKNOWN && !s->all) {
        free(plain);
        wgt_file_close(f);
        return;
    }
    if (r.format != WGT_FMT_UNKNOWN)
        s->matched++;

    cryptocheck_begin_file(&s->crypto);
    json_path(stdout, path);
    printf(",\"size\":%llu", (unsigned long long)size);
    if (plain != NULL)
        printf(",\"compressed\":\"%s\",\"uncompressed_size\":%llu", comp_name(ck),
               (unsigned long long)isize);
    printf(",\"format\":\"%s\",\"kind\":\"%s\"", wgt_format_name(r.format),
           wgt_detect_kind(&r));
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
        print_fat_slices(s, stdout, rd, r.subtype, path);
    if (s->sigs && r.format == WGT_FMT_PE)
        print_authenticode(s, stdout, rd);
    if (s->sigs && r.format == WGT_FMT_MACHO)
        print_codesign(s, stdout, rd, 0, isize, path);
    if (s->sigs && r.format == WGT_FMT_ELF)
        print_modsig(s, stdout, rd, isize, r.subtype);
    cryptocheck_print_file(&s->crypto, stdout);
    free(plain);
    wgt_file_close(f);
    if (e->has_mode)
        printf(",\"exec_perm\":%s", (e->mode & 0111u) ? "true" : "false");
    if (r.format == WGT_FMT_SCRIPT) {
        fputs(",\"interp\":", stdout);
        (void)json_str(stdout, r.interp, strlen(r.interp));
    }
    fputs("}\n", stdout);
    print_conflicts(s, path, NULL);
}

static void usage(void)
{
    fputs("usage: wgtscan [-a] [-s [-T] [-t FILE]... [-A FILE]... [-R PATH]... [-C] [-c PATH]...\n"
          "               [-K FILE]... [-P soft|os|both]] [-x] PATH...\n"
          "  Walks each PATH and prints one JSON object per executable file.\n"
          "  -a       also report files whose format is not recognised\n"
          "  -s       check Authenticode signatures of PE files, embedded and in the\n"
          "           system's catalogs (reads whole files), trusting the system's\n"
          "           root certificates with their restrictions, completing chains\n"
          "           from its intermediate certificates, distrusting what it\n"
          "           distrusts, and checking revocation against the CRLs it has\n"
          "           (Windows), code signatures of Mach-O files, trusting the\n"
          "           system's root certificates (macOS), and signatures appended\n"
          "           to kernel modules (ELF), against the keys given with -K\n"
          "  -t FILE  also trust the certificates in FILE (PEM or DER)\n"
          "  -T       do not use the system's certificate stores\n"
          "  -A FILE  apply a Windows root program list: authroot.stl restricts the\n"
          "           trusted roots it names; disallowedcert.stl names certificates\n"
          "           never to trust\n"
          "  -R PATH  also check revocation against the CRLs in PATH (PEM or DER), or\n"
          "           in the files under it\n"
          "  -c PATH  also use the catalog PATH, or the *.cat files under it\n"
          "  -K FILE  trust the certificates in FILE (PEM or DER) as the kernel's\n"
          "           module signing keys\n"
          "  -C       do not use the system's catalogs\n"
          "  -P WHICH verify with the built-in crypto (soft, the default), with the\n"
          "           system's (os), or with both, reporting where they disagree; the\n"
          "           exit status is 3 if they do\n"
          "  -x       stay on the filesystem of each PATH (Unix)\n",
          stderr);
}

/* True for the options that take an argument. */
static bool takes_arg(const char *opt)
{
    return strcmp(opt, "-t") == 0 || strcmp(opt, "-c") == 0 || strcmp(opt, "-A") == 0 ||
           strcmp(opt, "-R") == 0 || strcmp(opt, "-K") == 0 || strcmp(opt, "-P") == 0;
}

/*
 * Loads the catalogs: the system's unless no_system, then each -c PATH.
 * Returns false after reporting a path that fails.
 */
static bool load_catalogs(scan *s, bool no_system, int argc, char **argv)
{
    size_t added = 0, total = 0, i;
    uint64_t verified = 0;
    wgt_status st;
    int k;

    if (!no_system) {
        st = catalogs_load_system(&s->cats, &s->params, &added);
        if (WGT_FAILED(st) && st != WGT_E_UNSUPPORTED)
            fprintf(stderr, "wgtscan: system catalogs: %s\n", wgt_status_name(st));
        if (st == WGT_E_NO_MEMORY)
            return false;
        total += added;
    }
    for (k = 1; k + 1 < argc; k++) {
        if (strcmp(argv[k], "-c") != 0)
            continue;
        st = catalogs_load(&s->cats, argv[++k], &s->params, &added);
        if (WGT_FAILED(st)) {
            fprintf(stderr, "wgtscan: %s: %s\n", argv[k], wgt_status_name(st));
            return false;
        }
        total += added;
    }
    catalogs_finish(&s->cats);
    if (s->cats.count == 0 && s->cats.bad == 0)
        return true;
    for (i = 0; i < s->cats.count; i++)
        if (cat_verified(s, &s->cats.files[i].sig))
            verified++;
    fprintf(stderr,
            "wgtscan: %llu catalogs (%llu unusable), %llu members, %llu PE image hashes; "
            "%llu signatures verified\n",
            (unsigned long long)total, (unsigned long long)s->cats.bad,
            (unsigned long long)s->cats.members, (unsigned long long)s->cats.n,
            (unsigned long long)verified);
    s->params.image_algs[0] = WGT_HASH_SHA256;
    if (s->cats.sha1)
        s->params.image_algs[1] = WGT_HASH_SHA1;
    return true;
}

/*
 * Loads the certificates to trust: the system's unless no_system, then
 * each -t FILE. Returns false after reporting a file that fails.
 */
static bool load_roots(roots *rt, bool no_system, int argc, char **argv)
{
    size_t added = 0, total = 0;
    wgt_status st;
    int i;

    if (!no_system) {
        st = roots_load_system(rt, &added);
        if (WGT_FAILED(st) && st != WGT_E_UNSUPPORTED)
            fprintf(stderr, "wgtscan: system root certificates: %s\n", wgt_status_name(st));
        total += added;
    }
    for (i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "-t") != 0)
            continue;
        st = roots_load_file(rt, argv[++i], &added);
        if (WGT_FAILED(st)) {
            fprintf(stderr, "wgtscan: %s: %s\n", argv[i], wgt_status_name(st));
            return false;
        }
        total += added;
    }
    (void)roots_store(rt);
    if (rt->count != 0)
        fprintf(stderr,
                "wgtscan: trusting %llu certificates (%llu unusable), %llu with restrictions\n",
                (unsigned long long)total, (unsigned long long)rt->bad,
                (unsigned long long)roots_restricted(rt));
    return true;
}

/* Reads a whole file of at most 64 MiB into a malloc'd buffer. */
static wgt_status read_whole(const char *path, uint8_t **out, size_t *len)
{
    wgt_file *f;
    wgt_status st;
    uint64_t size;

    st = wgt_file_open(path, &f);
    if (WGT_FAILED(st))
        return st;
    size = wgt_file_reader(f)->size;
    if (size > 64u * 1024u * 1024u) {
        wgt_file_close(f);
        return WGT_E_UNSUPPORTED;
    }
    *len = (size_t)size;
    *out = (uint8_t *)malloc(*len ? *len : 1);
    if (*out == NULL) {
        wgt_file_close(f);
        return WGT_E_NO_MEMORY;
    }
    st = wgt_reader_read_exact(wgt_file_reader(f), 0, *out, *len);
    wgt_file_close(f);
    if (WGT_FAILED(st))
        free(*out);
    return st;
}

/* Prints whether a list's signature checks out, as cat_verified judges. */
static void print_list_sig(const scan *s, const char *path, wgt_span der)
{
    static wgt_ac_sig g;
    const uint32_t f = WGT_AC_S_SIG_OK | WGT_AC_S_CHAIN_OK | WGT_AC_S_VALID |
                       (s->trust != NULL ? WGT_AC_S_TRUSTED : 0u);
    bool ok;

    (void)wgt_ctl_verify(der, wgt_pal_heap(), &s->params, &g);
    ok = WGT_SUCCEEDED(g.status) && (g.flags & WGT_AC_CONTENT_OK) && (g.signer.flags & f) == f;
    fprintf(stderr, "wgtscan: %s: signature %s", path, ok ? "verified" : "NOT verified");
    if (g.signer.name_len != 0)
        fprintf(stderr, " (%.*s)", (int)g.signer.name_len, g.signer.name);
    fputc('\n', stderr);
}

/*
 * Loads what else decides trust: the system's intermediate and distrusted
 * certificates unless no_system, then each -A FILE. Returns false after
 * reporting a file that fails.
 */
static bool load_trust(scan *s, roots *rt, roots *ca, distrust *d, bool no_system, int argc,
                       char **argv)
{
    const wgt_trust_store *inner = rt->count != 0 && rt->subjects != NULL ? &rt->list.store : NULL;
    size_t added = 0, certs = 0, listed = 0;
    uint8_t *der;
    size_t len, before;
    wgt_ctl ctl = { 0 };
    wgt_status st;
    int i;

    if (!no_system) {
        st = roots_load_system_ca(ca, &added);
        if (WGT_FAILED(st) && st != WGT_E_UNSUPPORTED)
            fprintf(stderr, "wgtscan: system intermediate certificates: %s\n",
                    wgt_status_name(st));
        s->params.intermediates = roots_store(ca);
        if (ca->count != 0)
            fprintf(stderr, "wgtscan: %llu intermediate certificates\n",
                    (unsigned long long)ca->count);
        st = distrust_load_system(d, &certs, &listed);
        if (WGT_FAILED(st) && st != WGT_E_UNSUPPORTED)
            fprintf(stderr, "wgtscan: system distrusted certificates: %s\n",
                    wgt_status_name(st));
    }
    s->trust = s->params.trust = distrust_store(d, inner);
    for (i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "-A") != 0)
            continue;
        st = read_whole(argv[++i], &der, &len);
        if (WGT_SUCCEEDED(st)) {
            st = wgt_ctl_parse(wgt_span_make(der, len), &ctl);
            if (WGT_FAILED(st))
                free(der);
        }
        if (WGT_SUCCEEDED(st)) {
            print_list_sig(s, argv[i], wgt_span_make(der, len));
            if (ctl.kind == WGT_CTL_ROOTS) {
                st = roots_apply_ctl(rt, der, len, &added); /* takes der */
                if (WGT_SUCCEEDED(st))
                    fprintf(stderr, "wgtscan: %s: %llu roots listed, %llu of those trusted\n",
                            argv[i], (unsigned long long)ctl.entries,
                            (unsigned long long)added);
            } else if (ctl.kind == WGT_CTL_DISALLOWED) {
                before = d->listed;
                st = distrust_add_ctl(d, der, len); /* takes der */
                if (WGT_SUCCEEDED(st))
                    fprintf(stderr, "wgtscan: %s: %llu certificates distrusted\n", argv[i],
                            (unsigned long long)(d->listed - before));
            } else {
                free(der);
                st = WGT_E_UNSUPPORTED;
            }
        }
        if (WGT_FAILED(st)) {
            fprintf(stderr, "wgtscan: %s: %s\n", argv[i], wgt_status_name(st));
            return false;
        }
    }
    s->trust = s->params.trust = distrust_store(d, inner);
    if (d->ncerts != 0 || d->nlists != 0)
        fprintf(stderr, "wgtscan: distrusting %llu certificates and %llu listed\n",
                (unsigned long long)d->ncerts, (unsigned long long)d->listed);
    return true;
}

/*
 * Loads the CRLs: the system's unless no_system, then each -R PATH, and
 * makes them the revocation source. Returns false after reporting a path
 * that fails.
 */
static bool load_revocation(scan *s, revocation *rv, bool no_system, int argc, char **argv)
{
    size_t added = 0, total = 0;
    wgt_status st;
    int i;

    if (!no_system) {
        st = revocation_load_system(rv, &added);
        if (WGT_FAILED(st) && st != WGT_E_UNSUPPORTED)
            fprintf(stderr, "wgtscan: system CRLs: %s\n", wgt_status_name(st));
        if (st == WGT_E_NO_MEMORY)
            return false;
        total += added;
    }
    for (i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "-R") != 0)
            continue;
        st = revocation_load(rv, argv[++i], &added);
        if (WGT_FAILED(st)) {
            fprintf(stderr, "wgtscan: %s: %s\n", argv[i], wgt_status_name(st));
            return false;
        }
        total += added;
    }
    s->params.revocation = revocation_source(rv, s->params.hash, s->params.pubkey, wgt_pal_heap());
    if (rv->count != 0)
        fprintf(stderr, "wgtscan: %llu CRLs listing %llu revoked certificates\n",
                (unsigned long long)total, (unsigned long long)rv->entries);
    return true;
}

/*
 * Loads the keys the kernel trusts for modules from each -K FILE. Returns
 * false after reporting a file that fails.
 */
static bool load_kernel_keys(scan *s, roots *kk, int argc, char **argv)
{
    size_t added = 0;
    wgt_status st;
    int i;

    for (i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "-K") != 0)
            continue;
        st = roots_load_file(kk, argv[++i], &added);
        if (WGT_FAILED(st)) {
            fprintf(stderr, "wgtscan: %s: %s\n", argv[i], wgt_status_name(st));
            return false;
        }
    }
    s->kkeys = kk->certs;
    s->nkkeys = kk->count;
    if (kk->count != 0)
        fprintf(stderr, "wgtscan: %llu kernel module signing keys\n",
                (unsigned long long)kk->count);
    return true;
}

static int run(int argc, char **argv)
{
    static scan s; /* holds the catalog index */
    static distrust d;
    static revocation rv;
    walk_opts opts;
    roots rt, ca, kk;
    int i, npaths = 0, rc;
    bool no_system = false, no_catalogs = false, have_mode = false, ok;
    crypto_mode mode = CRYPTO_SOFT;

    memset(&s, 0, sizeof s);
    memset(&opts, 0, sizeof opts);
    memset(&rt, 0, sizeof rt);
    memset(&ca, 0, sizeof ca);
    memset(&kk, 0, sizeof kk);
    memset(&d, 0, sizeof d);
    memset(&rv, 0, sizeof rv);
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-a") == 0)
            s.all = true;
        else if (strcmp(argv[i], "-s") == 0)
            s.sigs = true;
        else if (strcmp(argv[i], "-T") == 0)
            no_system = true;
        else if (strcmp(argv[i], "-C") == 0)
            no_catalogs = true;
        else if (strcmp(argv[i], "-P") == 0 && i + 1 < argc) {
            if (!cryptocheck_mode(argv[++i], &mode)) {
                fprintf(stderr, "wgtscan: -P %s: not soft, os, or both\n", argv[i]);
                return 2;
            }
            have_mode = true;
        }
        else if (takes_arg(argv[i]) && i + 1 < argc)
            i++;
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
    if (have_mode && !s.sigs) {
        fputs("wgtscan: -P needs -s\n", stderr);
        return 2;
    }
    if (s.sigs) {
        rc = cryptocheck_init(&s.crypto, mode);
        if (rc != 0)
            return rc;
        if (!load_roots(&rt, no_system, argc, argv)) {
            cryptocheck_free(&s.crypto);
            roots_free(&rt);
            return 2;
        }
        s.params.hash = d.hash = s.crypto.hash;
        s.params.pubkey = s.crypto.pubkey;
        s.params.have_now = true;
        s.params.now = (int64_t)time(NULL);
        links_init(&s.links);
        s.params.links = &s.links.cache;
        ok = load_trust(&s, &rt, &ca, &d, no_system, argc, argv);
        print_conflicts(&s, NULL, "trust");
        ok = ok && load_revocation(&s, &rv, no_system, argc, argv);
        print_conflicts(&s, NULL, "revocation");
        ok = ok && load_catalogs(&s, no_catalogs, argc, argv);
        print_conflicts(&s, NULL, "catalogs");
        ok = ok && load_kernel_keys(&s, &kk, argc, argv);
        if (!ok) {
            cryptocheck_free(&s.crypto);
            roots_free(&kk);
            catalogs_free(&s.cats);
            revocation_free(&rv);
            links_free(&s.links);
            distrust_free(&d);
            roots_free(&ca);
            roots_free(&rt);
            return 2;
        }
    }
    for (i = 1; i < argc; i++) {
        wgt_status st;
        if (takes_arg(argv[i])) {
            i++;
            continue;
        }
        if (argv[i][0] == '-' && argv[i][1] != '\0')
            continue;
        npaths++;
        st = walk_path(argv[i], &opts, on_entry, &s);
        if (WGT_FAILED(st))
            print_error(&s, argv[i], st);
    }
    if (npaths == 0) {
        usage();
        cryptocheck_free(&s.crypto);
        roots_free(&kk);
        catalogs_free(&s.cats);
        revocation_free(&rv);
        links_free(&s.links);
        distrust_free(&d);
        roots_free(&ca);
        roots_free(&rt);
        return 2;
    }
    fflush(stdout);
    fprintf(stderr, "wgtscan: %llu files, %llu recognised, %llu errors\n",
            (unsigned long long)s.files, (unsigned long long)s.matched,
            (unsigned long long)s.errors);
    if (s.sigs) {
        if (s.sig_checked != 0 || (s.cs_checked == 0 && s.ms_checked == 0))
            fprintf(stderr,
                    "wgtscan: %llu PE files checked, %llu signed: %llu hash ok, %llu mismatch, "
                    "%llu errors\n",
                    (unsigned long long)s.sig_checked, (unsigned long long)s.sig_signed,
                    (unsigned long long)s.sig_ok, (unsigned long long)s.sig_bad,
                    (unsigned long long)s.sig_errors);
        if (s.cs_checked != 0)
            fprintf(stderr,
                    "wgtscan: %llu Mach-O images checked, %llu signed (%llu ad hoc): "
                    "%llu verified, %llu code mismatch, %llu errors\n",
                    (unsigned long long)s.cs_checked, (unsigned long long)s.cs_signed,
                    (unsigned long long)s.cs_adhoc, (unsigned long long)s.cs_verified,
                    (unsigned long long)s.cs_code_bad, (unsigned long long)s.cs_errors);
        if (s.ms_checked != 0 || s.ms_compressed != 0)
            fprintf(stderr,
                    "wgtscan: %llu kernel modules checked, %llu signed: %llu verified, "
                    "%llu without a key, %llu bad signature, %llu errors\n",
                    (unsigned long long)s.ms_checked, (unsigned long long)s.ms_signed,
                    (unsigned long long)s.ms_verified, (unsigned long long)s.ms_no_key,
                    (unsigned long long)s.ms_bad, (unsigned long long)s.ms_errors);
        if (s.ms_compressed != 0)
            fprintf(stderr, "wgtscan: %llu compressed modules, %llu could not be decompressed\n",
                    (unsigned long long)s.ms_compressed,
                    (unsigned long long)s.ms_decompress_errors);
        if (s.ms_signed != 0 && s.nkkeys == 0)
            fputs("wgtscan: no kernel keys given (-K), so no module signer can be trusted\n",
                  stderr);
    }
    /* What follows is about PE and Mach-O signers, which modules do not count in. */
    if (s.sigs && (s.sig_checked != 0 || s.cs_checked != 0 || s.ms_checked == 0)) {
        fprintf(stderr,
                "wgtscan: signers: %llu verified, %llu bad signature, %llu not checked; "
                "%llu chains ok\n",
                (unsigned long long)s.signer_ok, (unsigned long long)s.signer_bad,
                (unsigned long long)s.signer_unchecked, (unsigned long long)s.chain_ok);
        fprintf(stderr,
                "wgtscan: timestamps: %llu verified, %llu not verified, %llu none; "
                "%llu signers valid at their time, %llu expired\n",
                (unsigned long long)s.ts_ok, (unsigned long long)s.ts_bad,
                (unsigned long long)s.ts_none, (unsigned long long)s.valid,
                (unsigned long long)s.expired);
        fprintf(stderr, "wgtscan: nested signatures: %llu checked, %llu verified\n",
                (unsigned long long)s.nested_checked, (unsigned long long)s.nested_ok);
        if (s.trust != NULL)
            fprintf(stderr,
                    "wgtscan: trust: %llu signers chain to a trusted root, %llu do not; "
                    "%llu distrusted (%llu disallowed, %llu purpose, %llu disabled, "
                    "%llu not before, %llu usage, %llu revoked)\n",
                    (unsigned long long)s.trusted, (unsigned long long)s.untrusted,
                    (unsigned long long)s.distrusted, (unsigned long long)s.d_disallowed,
                    (unsigned long long)s.d_purpose, (unsigned long long)s.d_disabled,
                    (unsigned long long)s.d_not_before, (unsigned long long)s.d_usage,
                    (unsigned long long)s.d_revoked);
        if (s.params.revocation != NULL)
            fprintf(stderr,
                    "wgtscan: revocation: %llu signers' chains covered by CRLs, %llu not "
                    "fully; %llu revoked by their time, %llu revoked only later\n",
                    (unsigned long long)s.rev_good, (unsigned long long)s.rev_unknown,
                    (unsigned long long)s.rev_revoked, (unsigned long long)s.rev_later);
        if (s.pss != 0)
            fprintf(stderr, "wgtscan: %llu signers with RSA-PSS signatures\n",
                    (unsigned long long)s.pss);
        if (s.lifetime != 0)
            fprintf(stderr, "wgtscan: %llu signers with lifetime signing\n",
                    (unsigned long long)s.lifetime);
        if (s.cats.count != 0)
            fprintf(stderr,
                    "wgtscan: catalogs: %llu files listed (%llu not otherwise signed), "
                    "%llu of them by a verified catalog; %llu unsigned and not listed; "
                    "%llu image hash errors\n",
                    (unsigned long long)s.cat_listed, (unsigned long long)s.cat_listed_unsigned,
                    (unsigned long long)s.cat_ok, (unsigned long long)s.unsigned_unlisted,
                    (unsigned long long)s.image_errors);
    }
    cryptocheck_summary(&s.crypto, stderr);
    rc = cryptocheck_alarm(&s.crypto) ? 3 : s.errors ? 1 : 0;
    cryptocheck_free(&s.crypto);
    roots_free(&kk);
    catalogs_free(&s.cats);
    revocation_free(&rv);
    links_free(&s.links);
    distrust_free(&d);
    roots_free(&ca);
    roots_free(&rt);
    return rc;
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
