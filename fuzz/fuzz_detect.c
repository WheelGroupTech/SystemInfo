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

    /* Every slice detection counted must be readable or cut off, and no more. */
    if (r.format == WGT_FMT_MACHO_FAT) {
        wgt_mem_reader m;
        wgt_fat_slice sl;
        uint32_t k;
        wgt_mem_reader_init(&m, wgt_span_make(data, size));
        for (k = 0; k < r.subtype; k++) {
            wgt_status st = wgt_fat_slice_get(&m.reader, k, &sl);
            if (st != WGT_OK && st != WGT_E_TRUNCATED)
                WGT_FUZZ_TRAP();
            (void)wgt_macho_arch_name(sl.cputype, sl.cpusubtype);
        }
        if (wgt_fat_slice_get(&m.reader, r.subtype, &sl) != WGT_E_INVALID_ARG)
            WGT_FUZZ_TRAP();
    }
    return 0;
}
