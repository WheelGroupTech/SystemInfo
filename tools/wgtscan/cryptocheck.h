/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * cryptocheck.h - which crypto the scanner uses (-P): ours, the operating
 * system's, or both compared. Disagreements are kept until the caller is
 * between lines of output, as they turn up in the middle of a file's line.
 */
#ifndef WGTSCAN_CRYPTOCHECK_H
#define WGTSCAN_CRYPTOCHECK_H

#include <stdio.h>

#include "wgt/wgt_compare.h"
#include "wgt/wgt_os_crypto.h"

typedef enum crypto_mode {
    CRYPTO_SOFT = 0, /* crypto/soft */
    CRYPTO_OS,       /* the operating system's */
    CRYPTO_BOTH      /* crypto/soft, with the operating system's compared */
} crypto_mode;

typedef struct crypto_tally {
    uint64_t compared; /* both answered, conflicts included */
    uint64_t conflicts, not_compared, errors;
} crypto_tally;

typedef struct crypto_conflict crypto_conflict;

typedef struct cryptocheck {
    crypto_mode mode;
    const wgt_hash_provider *hash; /* what to check with */
    const wgt_pubkey_provider *pubkey;
    wgt_compare cmp;
    crypto_tally total, file;
    crypto_conflict *first, *last; /* not yet printed */
    size_t pending;
    uint64_t lost;        /* conflicts counted but not kept */
    bool selftest_failed; /* the operating system's crypto failed its self-test */
    wgt_cmp_op error_op;  /* the first error, for the summary */
    wgt_status error_status;
} cryptocheck;

/* Parses -P's argument; false when it is not a mode. */
bool cryptocheck_mode(const char *arg, crypto_mode *out);

/*
 * Tests the providers mode needs and makes them ready. c must stay where it
 * is afterwards. Returns 0, or the exit status to stop with after saying
 * why: 2 when mode cannot be had here or our own crypto fails its
 * self-test, 3 when mode is CRYPTO_OS and the system's does.
 */
int cryptocheck_init(cryptocheck *c, crypto_mode mode);

/* Starts the tally of a file; cryptocheck_print_file adds it to the file's line. */
void cryptocheck_begin_file(cryptocheck *c);
void cryptocheck_print_file(const cryptocheck *c, FILE *o);

/*
 * Prints the oldest conflict kept as the rest of a JSON object that the
 * caller has begun with a first member, closing it, and forgets it. Call
 * while c->pending is not 0.
 */
void cryptocheck_print_conflict(cryptocheck *c, FILE *o);

/* Prints the totals, when comparing. */
void cryptocheck_summary(const cryptocheck *c, FILE *o);

/* True when something was found that should not happen on a sound system. */
bool cryptocheck_alarm(const cryptocheck *c);

void cryptocheck_free(cryptocheck *c);

#endif /* WGTSCAN_CRYPTOCHECK_H */
