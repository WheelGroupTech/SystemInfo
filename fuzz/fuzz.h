/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#ifndef WGT_FUZZ_H
#define WGT_FUZZ_H

#include "wgt/wgt_platform.h"

/* Abort so the fuzzer (or debugger) records the input. */
#if defined(WGT_CC_MSVC)
#  define WGT_FUZZ_TRAP() __debugbreak()
#else
#  define WGT_FUZZ_TRAP() __builtin_trap()
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#endif /* WGT_FUZZ_H */
