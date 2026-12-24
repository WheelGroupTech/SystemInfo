/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#include <stdlib.h>
#include <string.h>

#include "wgt_test.h"

int wgt_test_failures = 0;

static size_t g_live;

static void *test_alloc(void *ctx, size_t size)
{
    void *p = malloc(size);
    WGT_UNUSED(ctx);
    if (p != NULL)
        g_live++;
    return p;
}

static void test_free(void *ctx, void *ptr, size_t size)
{
    WGT_UNUSED(ctx);
    WGT_UNUSED(size);
    if (ptr != NULL) {
        g_live--;
        free(ptr);
    }
}

const wgt_alloc wgt_test_heap = { NULL, test_alloc, test_free };

size_t wgt_test_live_allocs(void)
{
    return g_live;
}

static const struct {
    const char *name;
    void (*fn)(void);
} k_tests[] = {
    { "span", test_span },
    { "checked", test_checked },
    { "reader", test_reader },
    { "text", test_text },
    { "detect", test_detect },
    { "hash", test_hash },
    { "der", test_der },
    { "pubkey", test_pubkey },
    { "x509", test_x509 },
    { "authenticode", test_authenticode },
    { "catalog", test_catalog },
    { "policy", test_policy },
    { "crl", test_crl },
    { "codesign", test_codesign },
    { "modsig", test_modsig },
    { "compare", test_compare },
    { "os_crypto", test_os_crypto },
};

/* Runs every test, or only those named on the command line. */
int main(int argc, char **argv)
{
    size_t i;
    int ran = 0;

    for (i = 0; i < WGT_ARRAY_COUNT(k_tests); i++) {
        int j, selected = argc < 2;
        int before = wgt_test_failures;
        for (j = 1; j < argc; j++)
            if (strcmp(argv[j], k_tests[i].name) == 0)
                selected = 1;
        if (!selected)
            continue;
        k_tests[i].fn();
        ran++;
        printf("%-12s %s\n", k_tests[i].name, wgt_test_failures == before ? "ok" : "FAILED");
    }
    printf("%d test group(s), %d failure(s)\n", ran, wgt_test_failures);
    return wgt_test_failures == 0 && ran > 0 ? 0 : 1;
}
