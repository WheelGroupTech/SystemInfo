/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
#include "wgt/wgt_status.h"

const char *wgt_status_name(wgt_status s)
{
    switch (s) {
    case WGT_OK:                 return "ok";
    case WGT_E_INVALID_ARG:      return "invalid_arg";
    case WGT_E_NO_MEMORY:        return "no_memory";
    case WGT_E_IO:               return "io";
    case WGT_E_NOT_FOUND:        return "not_found";
    case WGT_E_ACCESS:           return "access";
    case WGT_E_TRUNCATED:        return "truncated";
    case WGT_E_MALFORMED:        return "malformed";
    case WGT_E_UNSUPPORTED:      return "unsupported";
    case WGT_E_OVERFLOW:         return "overflow";
    case WGT_E_BUFFER_TOO_SMALL: return "buffer_too_small";
    case WGT_E_NOT_REGULAR:      return "not_regular";
    case WGT_E_BAD_SIGNATURE:    return "bad_signature";
    case WGT_E_EXPIRED:          return "expired";
    case WGT_E_DISTRUSTED:       return "distrusted";
    default:                    return "unknown_status";
    }
}
