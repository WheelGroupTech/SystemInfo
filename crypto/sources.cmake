# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Portable crypto sources, relative to crypto/. Same rules as core/: pure
# portable C that kernel build systems can compile as is.
set(WGT_CRYPTO_SOFT_SOURCES
    soft/wgt_soft_hash.c
    soft/wgt_soft_rsa.c
)
