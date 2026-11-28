/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_soft_hash.h - portable MD5, SHA-1, SHA-256, SHA-384, and SHA-512.
 *
 * Follows the core rules (no OS headers, no allocation, no floating point,
 * small stack), so it works in user space and in any kernel. Prefer the
 * platform's own provider where one exists; this one is the fallback and
 * the reference for tests. MD5 is here only to check old Authenticode
 * signatures that still use it; an MD5 match says nothing about tampering
 * by someone who can choose the file.
 */
#ifndef WGT_SOFT_HASH_H
#define WGT_SOFT_HASH_H

#include "wgt/wgt_hash.h"

WGT_BEGIN_DECLS

const wgt_hash_provider *wgt_soft_hash_provider(void);

WGT_END_DECLS

#endif /* WGT_SOFT_HASH_H */
