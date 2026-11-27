/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_text.h - UTF-8, WTF-8, and UTF-16 conversion.
 *
 * Common code treats names as length-counted byte strings. On Windows they
 * are WTF-8: UTF-8 extended so that unpaired UTF-16 surrogates, which NTFS
 * allows in file names, round-trip exactly. On Unix they are whatever bytes
 * the filesystem holds, which need not be valid UTF-8.
 */
#ifndef WGT_TEXT_H
#define WGT_TEXT_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/*
 * Decodes one strict UTF-8 sequence at p (n bytes available). Returns its
 * length (1-4) and stores the code point, or returns 0 if the bytes are not
 * valid UTF-8 (overlong forms, surrogates, and values above U+10FFFF are
 * rejected).
 */
size_t wgt_utf8_decode(const uint8_t *p, size_t n, uint32_t *cp);

/*
 * Converts UTF-16 (n code units) to WTF-8. Paired surrogates become 4-byte
 * sequences; unpaired ones become 3-byte sequences. With dst == NULL only
 * the required length is computed. Does not write a terminating NUL.
 */
wgt_status wgt_wtf8_from_utf16(const uint16_t *src, size_t n, char *dst,
                             size_t dst_cap, size_t *dst_len);

/*
 * Converts WTF-8 (n bytes) to UTF-16. Fails with WGT_E_MALFORMED on bytes
 * that are not WTF-8. With dst == NULL only the required count of code
 * units is computed. Does not write a terminating NUL.
 */
wgt_status wgt_utf16_from_wtf8(const char *src, size_t n, uint16_t *dst,
                             size_t dst_cap, size_t *dst_len);

WGT_END_DECLS

#endif /* WGT_TEXT_H */
