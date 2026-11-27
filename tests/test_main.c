/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#include <string.h>

#include "wgt_test.h"

int wgt_test_failures = 0;

static const struct {
    const char *name;
    void (*fn)(void);
} k_tests[] = {
    { "span", test_span },
    { "checked", test_checked },
    { "reader", test_reader },
    { "text", test_text },
    { "detect", test_detect },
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
        printf("%-10s %s\n", k_tests[i].name, wgt_test_failures == before ? "ok" : "FAILED");
    }
    printf("%d test group(s), %d failure(s)\n", ran, wgt_test_failures);
    return wgt_test_failures == 0 && ran > 0 ? 0 : 1;
}
