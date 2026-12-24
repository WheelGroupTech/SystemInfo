/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* cryptocheck.c - our crypto, the operating system's, or both compared. */
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_selftest.h"
#include "wgt/wgt_soft_hash.h"
#include "wgt/wgt_soft_pubkey.h"
#include "cryptocheck.h"

/* Beyond this many waiting to be printed, conflicts are only counted. */
#define MAX_PENDING 1000u

struct crypto_conflict {
    crypto_conflict *next;
    wgt_cmp_op op;
    wgt_hash_alg hash;
    wgt_status primary, secondary;
    uint8_t d1[WGT_HASH_MAX_SIZE], d2[WGT_HASH_MAX_SIZE]; /* WGT_CMP_HASH */
    uint8_t digest[WGT_HASH_MAX_SIZE];                    /* WGT_CMP_VERIFY, as are these */
    wgt_sig_alg alg;
    size_t spki_len, sig_len;
    uint8_t data[1]; /* the SubjectPublicKeyInfo, then the signature */
};

static void keep(cryptocheck *c, const wgt_cmp_event *e)
{
    size_t spki = e->key != NULL ? e->key->spki.len : 0, n = wgt_hash_size(e->hash);
    crypto_conflict *r;

    if (c->pending >= MAX_PENDING ||
        (r = (crypto_conflict *)calloc(1, sizeof *r + spki + e->sig.len)) == NULL) {
        c->lost++;
        return;
    }
    r->op = e->op;
    r->hash = e->hash;
    r->primary = e->primary;
    r->secondary = e->secondary;
    if (e->op == WGT_CMP_HASH) {
        memcpy(r->d1, e->primary_digest, n);
        memcpy(r->d2, e->secondary_digest, n);
    } else {
        r->alg = *e->alg;
        if (e->digest_len <= sizeof r->digest)
            memcpy(r->digest, e->digest, e->digest_len);
        if (spki != 0)
            memcpy(r->data, e->key->spki.p, spki);
        if (e->sig.len != 0)
            memcpy(r->data + spki, e->sig.p, e->sig.len);
        r->spki_len = spki;
        r->sig_len = e->sig.len;
    }
    if (c->last != NULL)
        c->last->next = r;
    else
        c->first = r;
    c->last = r;
    c->pending++;
}

static void tally(crypto_tally *t, wgt_cmp_result r)
{
    switch (r) {
    case WGT_CMP_CONFLICT:
        t->conflicts++;
        t->compared++;
        break;
    case WGT_CMP_AGREE:
        t->compared++;
        break;
    case WGT_CMP_NOT_COMPARED:
        t->not_compared++;
        break;
    case WGT_CMP_ERROR:
        t->errors++;
        break;
    }
}

static void observe(void *ctx, const wgt_cmp_event *e)
{
    cryptocheck *c = (cryptocheck *)ctx;

    if (e->result == WGT_CMP_ERROR && c->total.errors == 0) {
        c->error_op = e->op;
        c->error_status = WGT_FAILED(e->secondary) ? e->secondary : e->primary;
    }
    tally(&c->total, e->result);
    tally(&c->file, e->result);
    if (e->result == WGT_CMP_CONFLICT)
        keep(c, e);
}

bool cryptocheck_mode(const char *arg, crypto_mode *out)
{
    if (strcmp(arg, "soft") == 0)
        *out = CRYPTO_SOFT;
    else if (strcmp(arg, "os") == 0)
        *out = CRYPTO_OS;
    else if (strcmp(arg, "both") == 0)
        *out = CRYPTO_BOTH;
    else
        return false;
    return true;
}

/* Runs the self-test on one side's providers, reporting a failure. */
static bool sound(const char *whose, const wgt_hash_provider *hp, const wgt_pubkey_provider *kp)
{
    wgt_selftest_result r;

    if (WGT_SUCCEEDED(wgt_selftest(hp, kp, wgt_pal_heap(), &r))) {
        if (r.unsupported != 0)
            fprintf(stderr, "wgtscan: %s crypto lacks %lu of the algorithms tested\n", whose,
                    (unsigned long)r.unsupported);
        return true;
    }
    fprintf(stderr, "wgtscan: %s crypto FAILED its self-test: %lu of %lu tests, first %s (%s)\n",
            whose, (unsigned long)r.failed, (unsigned long)(r.failed + r.passed),
            r.first_failed, wgt_status_name(r.first_status));
    return false;
}

int cryptocheck_init(cryptocheck *c, crypto_mode mode)
{
    const wgt_hash_provider *soft_hash = wgt_soft_hash_provider();
    const wgt_pubkey_provider *soft_pubkey = wgt_soft_pubkey_provider();
    wgt_os_crypto os;
    wgt_status st;

    memset(c, 0, sizeof *c);
    c->mode = mode;
    c->hash = soft_hash;
    c->pubkey = soft_pubkey;
    if (!sound("built-in", soft_hash, soft_pubkey))
        return 2;
    if (mode == CRYPTO_SOFT)
        return 0;
    st = wgt_os_crypto_open(&os);
    if (st == WGT_E_UNSUPPORTED) {
        fputs("wgtscan: -P: this system's own crypto cannot be used yet\n", stderr);
        return 2;
    }
    if (WGT_FAILED(st)) {
        fprintf(stderr, "wgtscan: -P: the system's crypto does not load: %s\n",
                wgt_status_name(st));
        return 2;
    }
    if (!sound("the system's", os.hash, os.pubkey)) {
        c->selftest_failed = true;
        if (mode == CRYPTO_OS)
            return 3;
    }
    if (mode == CRYPTO_OS) {
        c->hash = os.hash;
        c->pubkey = os.pubkey;
        return 0;
    }
    st = wgt_compare_init(&c->cmp, soft_hash, soft_pubkey, os.hash, os.pubkey, observe, c);
    if (WGT_FAILED(st)) {
        fprintf(stderr, "wgtscan: -P: %s\n", wgt_status_name(st));
        return 2;
    }
    c->hash = &c->cmp.hash;
    c->pubkey = &c->cmp.pubkey;
    return 0;
}

/* ---- Output -------------------------------------------------------------- */

void cryptocheck_begin_file(cryptocheck *c)
{
    memset(&c->file, 0, sizeof c->file);
}

void cryptocheck_print_file(const cryptocheck *c, FILE *o)
{
    const crypto_tally *t = &c->file;

    if (c->mode != CRYPTO_BOTH || t->compared + t->not_compared + t->errors == 0)
        return;
    fprintf(o,
            ",\"crypto_check\":{\"compared\":%llu,\"conflicts\":%llu,\"not_compared\":%llu,"
            "\"os_errors\":%llu}",
            (unsigned long long)t->compared, (unsigned long long)t->conflicts,
            (unsigned long long)t->not_compared, (unsigned long long)t->errors);
}

static void hex(FILE *o, const char *key, const uint8_t *p, size_t n)
{
    size_t i;

    fprintf(o, ",\"%s\":\"", key);
    for (i = 0; i < n; i++)
        fprintf(o, "%02x", (unsigned)p[i]);
    fputc('"', o);
}

static const char *scheme_name(wgt_sig_scheme s)
{
    switch (s) {
    case WGT_SIG_RSA_PKCS1:      return "rsa-pkcs1";
    case WGT_SIG_RSA_PSS:        return "rsa-pss";
    case WGT_SIG_RSA_PKCS1_BARE: return "rsa-pkcs1-bare";
    case WGT_SIG_ECDSA:          return "ecdsa";
    case WGT_SIG_NONE:           break;
    }
    return "unknown";
}

void cryptocheck_print_conflict(cryptocheck *c, FILE *o)
{
    crypto_conflict *r = c->first;
    size_t n;

    if (r == NULL)
        return;
    n = wgt_hash_size(r->hash);
    fprintf(o, ",\"event\":\"crypto_conflict\",\"op\":\"%s\",\"hash\":\"%s\"",
            wgt_cmp_op_name(r->op), wgt_hash_name(r->hash));
    if (r->op == WGT_CMP_HASH) {
        hex(o, "ours", r->d1, n);
        hex(o, "os", r->d2, n);
    } else {
        fprintf(o, ",\"scheme\":\"%s\"", scheme_name(r->alg.scheme));
        if (r->alg.scheme == WGT_SIG_RSA_PSS)
            fprintf(o, ",\"mgf_hash\":\"%s\",\"salt_len\":%lu", wgt_hash_name(r->alg.mgf_hash),
                    (unsigned long)r->alg.salt_len);
        fprintf(o, ",\"ours\":\"%s\",\"os\":\"%s\"", wgt_status_name(r->primary),
                wgt_status_name(r->secondary));
        hex(o, "digest", r->digest, n);
        hex(o, "spki", r->data, r->spki_len);
        hex(o, "signature", r->data + r->spki_len, r->sig_len);
    }
    fputs("}\n", o);
    c->first = r->next;
    if (c->first == NULL)
        c->last = NULL;
    c->pending--;
    free(r);
}

void cryptocheck_summary(const cryptocheck *c, FILE *o)
{
    const crypto_tally *t = &c->total;

    if (c->mode != CRYPTO_BOTH)
        return;
    fprintf(o,
            "wgtscan: crypto: %llu results compared with the system's, %llu conflicts; "
            "%llu not compared, %llu errors\n",
            (unsigned long long)t->compared, (unsigned long long)t->conflicts,
            (unsigned long long)t->not_compared, (unsigned long long)t->errors);
    if (t->errors != 0)
        fprintf(o, "wgtscan: crypto: the first error was in a %s: %s\n",
                wgt_cmp_op_name(c->error_op), wgt_status_name(c->error_status));
    if (c->lost != 0)
        fprintf(o, "wgtscan: crypto: %llu conflicts are counted but not listed\n",
                (unsigned long long)c->lost);
    if (cryptocheck_alarm(c))
        fputs("wgtscan: crypto: WARNING: the system's crypto gave wrong answers, or ours did\n",
              o);
}

bool cryptocheck_alarm(const cryptocheck *c)
{
    return c->selftest_failed || c->total.conflicts != 0;
}

void cryptocheck_free(cryptocheck *c)
{
    while (c->first != NULL) {
        crypto_conflict *r = c->first;
        c->first = r->next;
        free(r);
    }
    c->last = NULL;
    c->pending = 0;
}
