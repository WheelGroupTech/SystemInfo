/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_der.h - a strict, non-recursive DER reader.
 *
 * Elements are read one at a time from the front of a span; a parser walks
 * a known structure by reading an element and then reading inside its
 * value. Nothing is allocated and nothing recurses.
 *
 * Only DER is accepted: definite lengths in minimal form, and identifier
 * octets with a tag number below 31 (all that X.509 and CMS use).
 */
#ifndef WGT_DER_H
#define WGT_DER_H

#include "wgt/wgt_platform.h"
#include "wgt/wgt_span.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* Identifier octets (class, constructed bit, and tag number in one byte). */
#define WGT_DER_BOOLEAN      0x01u
#define WGT_DER_INTEGER      0x02u
#define WGT_DER_BIT_STRING   0x03u
#define WGT_DER_OCTET_STRING 0x04u
#define WGT_DER_NULL         0x05u
#define WGT_DER_OID          0x06u
#define WGT_DER_UTF8_STRING  0x0Cu
#define WGT_DER_NUMERIC_STRING 0x12u
#define WGT_DER_PRINTABLE_STRING 0x13u
#define WGT_DER_T61_STRING   0x14u /* TeletexString */
#define WGT_DER_IA5_STRING   0x16u
#define WGT_DER_UTC_TIME     0x17u
#define WGT_DER_GENERALIZED_TIME 0x18u
#define WGT_DER_VISIBLE_STRING 0x1Au
#define WGT_DER_UNIVERSAL_STRING 0x1Cu
#define WGT_DER_BMP_STRING   0x1Eu
#define WGT_DER_SEQUENCE     0x30u
#define WGT_DER_SET          0x31u
#define WGT_DER_CTX(n)       (0x80u | (n)) /* [n] IMPLICIT, primitive */
#define WGT_DER_CTX_CONS(n)  (0xA0u | (n)) /* [n], constructed */

typedef struct wgt_der_elem {
    uint8_t tag;     /* identifier octet */
    wgt_span value;  /* contents octets */
    wgt_span whole;  /* identifier, length, and contents */
} wgt_der_elem;

/*
 * Reads the element at the front of *in and advances *in past it.
 * Fails with WGT_E_TRUNCATED if *in is empty or the element runs past its
 * end, WGT_E_MALFORMED for an indefinite or non-minimal length, and
 * WGT_E_UNSUPPORTED for a high tag number.
 */
wgt_status wgt_der_read(wgt_span *in, wgt_der_elem *out);

/* As wgt_der_read, but fails with WGT_E_MALFORMED unless the tag matches. */
wgt_status wgt_der_expect(wgt_span *in, uint8_t tag, wgt_der_elem *out);

/* True when *in is non-empty and its next identifier octet is tag. */
bool wgt_der_peek(wgt_span in, uint8_t tag);

/* True when e is an OBJECT IDENTIFIER whose contents equal oid[0..len). */
bool wgt_der_oid_is(const wgt_der_elem *e, const uint8_t *oid, size_t len);

/*
 * Converts a UTCTime (YYMMDDHHMMSSZ; YY below 50 is 20YY, as RFC 5280
 * says) or GeneralizedTime (YYYYMMDDHHMMSS[.fraction]Z) to seconds since
 * 1970-01-01T00:00:00Z; earlier times are negative. A fraction of a second
 * is dropped. Fails with WGT_E_MALFORMED for any other form (local time,
 * offsets, missing seconds) or an impossible date.
 */
wgt_status wgt_der_time(const wgt_der_elem *e, int64_t *secs);

WGT_END_DECLS

#endif /* WGT_DER_H */
