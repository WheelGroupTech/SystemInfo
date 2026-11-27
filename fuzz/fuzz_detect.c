/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * fuzz_detect.c - libFuzzer target for wgt_detect.
 *
 * Build with the "fuzz" preset (Clang). Without libFuzzer, the same target
 * links with replay_main.c to re-run crash files or a corpus.
 */
#include "fuzz.h"

#include "wgt/wgt_detect.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    wgt_detect_result r;
    size_t i;

    if (wgt_detect_span(wgt_span_make(data, size), &r) != WGT_OK)
        WGT_FUZZ_TRAP();
    /* interp must always be NUL-terminated inside its buffer. */
    for (i = 0; i < sizeof r.interp && r.interp[i] != '\0'; i++)
        ;
    if (i == sizeof r.interp)
        WGT_FUZZ_TRAP();
    (void)wgt_detect_kind(&r);
    (void)wgt_machine_name(r.format, r.machine);
    return 0;
}
