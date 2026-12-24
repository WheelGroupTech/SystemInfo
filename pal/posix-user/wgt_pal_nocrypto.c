/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/* wgt_pal_nocrypto.c - for systems whose own crypto has no provider yet. */
#include "wgt/wgt_os_crypto.h"

wgt_status wgt_os_crypto_open(wgt_os_crypto *out)
{
    if (out == NULL)
        return WGT_E_INVALID_ARG;
    out->hash = NULL;
    out->pubkey = NULL;
    out->name = "none";
    return WGT_E_UNSUPPORTED;
}
