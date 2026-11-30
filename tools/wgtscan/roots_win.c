/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots_win.c - the Windows trusted root stores.
 *
 * Root holds the roots the user and administrators trust; AuthRoot holds
 * the third-party roots Windows Update has delivered so far. Windows
 * downloads others from its root program on first use, so a root missing
 * here may still be trusted by Windows.
 *
 * Also where Windows keeps its catalogs: System32\CatRoot, one directory
 * per catalog database.
 */
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_text.h"
#include "catalogs.h"
#include "roots.h"

char *catalogs_system_dir(void)
{
    static const char sub[] = "\\CatRoot";
    wchar_t dir[MAX_PATH];
    UINT n = GetSystemDirectoryW(dir, MAX_PATH);
    size_t len;
    char *out;

    if (n == 0 || n >= MAX_PATH)
        return NULL;
    if (WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)dir, n, NULL, 0, &len)))
        return NULL;
    out = (char *)malloc(len + sizeof sub);
    if (out == NULL)
        return NULL;
    if (WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)dir, n, out, len, &len))) {
        free(out);
        return NULL;
    }
    memcpy(out + len, sub, sizeof sub);
    return out;
}

static wgt_status add_store(roots *r, HCERTSTORE store, size_t *added)
{
    PCCERT_CONTEXT c = NULL;
    wgt_status st = WGT_OK;

    while ((c = CertEnumCertificatesInStore(store, c)) != NULL) {
        st = roots_add(r, c->pbCertEncoded, c->cbCertEncoded);
        if (WGT_FAILED(st)) {
            CertFreeCertificateContext(c);
            break;
        }
        (*added)++;
    }
    return st;
}

static HCERTSTORE open_store(DWORD where, const wchar_t *name)
{
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                         where | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, name);
}

wgt_status roots_load_system(roots *r, size_t *added)
{
    HCERTSTORE s;
    wgt_status st;

    *added = 0;
    /*
     * The user's Root is a logical store that also shows the machine's,
     * group policy's, and the enterprise's roots. Without a profile (a
     * service account), fall back to the machine's.
     */
    s = open_store(CERT_SYSTEM_STORE_CURRENT_USER, L"Root");
    if (s == NULL)
        s = open_store(CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    if (s == NULL)
        return wgt_win_status(GetLastError());
    st = add_store(r, s, added);
    CertCloseStore(s, 0);
    if (WGT_FAILED(st))
        return st;
    s = open_store(CERT_SYSTEM_STORE_LOCAL_MACHINE, L"AuthRoot");
    if (s == NULL)
        return WGT_OK; /* none delivered yet */
    st = add_store(r, s, added);
    CertCloseStore(s, 0);
    return st;
}
