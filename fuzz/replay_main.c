/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * replay_main.c - runs a fuzz target over files given on the command line,
 * for compilers without libFuzzer and for reproducing crashes.
 */
#include <stdio.h>
#include <stdlib.h>

#include "fuzz.h"

int main(int argc, char **argv)
{
    int i;

    for (i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        unsigned char *buf;
        long len;
        size_t got;

        if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (len = ftell(f)) < 0 ||
            fseek(f, 0, SEEK_SET) != 0) {
            fprintf(stderr, "replay: cannot read %s\n", argv[i]);
            if (f != NULL)
                fclose(f);
            return 1;
        }
        buf = (unsigned char *)malloc((size_t)len + 1);
        if (buf == NULL) {
            fclose(f);
            return 1;
        }
        got = fread(buf, 1, (size_t)len, f);
        fclose(f);
        LLVMFuzzerTestOneInput(buf, got);
        free(buf);
        printf("replay: %s ok\n", argv[i]);
    }
    return 0;
}
