/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* wgt_test.h - a minimal test harness with no dependencies. */
#ifndef WGT_TEST_H
#define WGT_TEST_H

#include <stdio.h>

#include "wgt/wgt_platform.h"
#include "wgt/wgt_alloc.h"

extern int wgt_test_failures;

/* malloc-backed allocator that counts live allocations, to catch leaks. */
extern const wgt_alloc wgt_test_heap;
size_t wgt_test_live_allocs(void);

#define WGT_CHECK(cond)                                                        \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__,   \
                    #cond);                                                    \
            wgt_test_failures++;                                               \
        }                                                                      \
    } while (0)

#define WGT_CHECK_EQ(a, b)                                                     \
    do {                                                                       \
        unsigned long long wgt_a_ = (unsigned long long)(a);                   \
        unsigned long long wgt_b_ = (unsigned long long)(b);                   \
        if (wgt_a_ != wgt_b_) {                                                \
            fprintf(stderr, "%s:%d: CHECK_EQ failed: %s (0x%llx) != %s (0x%llx)\n", \
                    __FILE__, __LINE__, #a, wgt_a_, #b, wgt_b_);               \
            wgt_test_failures++;                                               \
        }                                                                      \
    } while (0)

/* Test entry points; add new ones here and to the table in test_main.c. */
void test_span(void);
void test_checked(void);
void test_reader(void);
void test_text(void);
void test_detect(void);
void test_hash(void);
void test_der(void);
void test_pubkey(void);
void test_x509(void);
void test_authenticode(void);
void test_catalog(void);
void test_policy(void);
void test_crl(void);
void test_codesign(void);
void test_modsig(void);
void test_compare(void);
void test_os_crypto(void);

#endif /* WGT_TEST_H */
