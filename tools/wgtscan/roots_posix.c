/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots_posix.c - the system stores outside Windows.
 *
 * macOS: the system's trusted roots (SecTrustCopyAnchorCertificates),
 * which Apple's code signatures chain to. Elsewhere, and for everything
 * else, there is no system store: the TLS bundles of Linux and the BSDs
 * do not carry the roots Windows code signing chains to, so roots come
 * only from -t files, Windows' restrictions and distrusted certificates
 * only from -A lists, catalogs only from -c, and CRLs only from -R.
 */
#include <stddef.h>

#if defined(__APPLE__)
#  include <CoreFoundation/CoreFoundation.h>
#  include <Security/Security.h>
#endif

#include "catalogs.h"
#include "distrust.h"
#include "revocation.h"
#include "roots.h"

#if defined(__APPLE__)
/* The system's anchors, without the user's or administrator's trust settings. */
wgt_status roots_load_system(roots *r, size_t *added)
{
    CFArrayRef anchors = NULL;
    CFIndex i, n;
    wgt_status st = WGT_OK;

    *added = 0;
    if (SecTrustCopyAnchorCertificates(&anchors) != errSecSuccess || anchors == NULL)
        return WGT_E_IO;
    n = CFArrayGetCount(anchors);
    for (i = 0; i < n && WGT_SUCCEEDED(st); i++) {
        SecCertificateRef c = (SecCertificateRef)CFArrayGetValueAtIndex(anchors, i);
        CFDataRef d = SecCertificateCopyData(c);
        if (d == NULL)
            continue;
        st = roots_add(r, CFDataGetBytePtr(d), (size_t)CFDataGetLength(d));
        CFRelease(d);
        if (WGT_SUCCEEDED(st))
            (*added)++;
    }
    CFRelease(anchors);
    return st;
}
#else
wgt_status roots_load_system(roots *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}
#endif

wgt_status roots_load_system_ca(roots *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}

wgt_status distrust_load_system(distrust *d, size_t *certs, size_t *listed)
{
    (void)d;
    *certs = *listed = 0;
    return WGT_E_UNSUPPORTED;
}

char *catalogs_system_dir(void)
{
    return NULL;
}

wgt_status revocation_load_system(revocation *r, size_t *added)
{
    (void)r;
    *added = 0;
    return WGT_E_UNSUPPORTED;
}
