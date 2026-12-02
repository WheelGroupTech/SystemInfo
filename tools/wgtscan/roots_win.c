/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * roots_win.c - the Windows certificate stores.
 *
 * Root holds the roots the user and administrators trust; AuthRoot holds
 * the third-party roots Windows Update has delivered so far. Windows
 * downloads others from its root program on first use, so a root missing
 * here may still be trusted by Windows. Windows judges a chain by the
 * properties stored on its root (purposes, disable and not-before dates),
 * which for AuthRoot copy Microsoft's authroot.stl, so those are read too.
 *
 * CA holds intermediate certificates Windows has seen or been given, which
 * it uses to complete chains. Disallowed holds certificates never to trust,
 * and Windows Update keeps a signed list of more of them in the registry.
 *
 * Also where Windows keeps its catalogs: System32\CatRoot, one directory
 * per catalog database; and the CRLs it has: some in the CA and Root
 * stores, and those it fetched in the URL cache of each account
 * (CryptnetUrlCache\Content, next to OCSP responses, certificates, and
 * other downloads).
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
#include "distrust.h"
#include "revocation.h"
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

/* Copies the properties that restrict trust from c to certificate i of r. */
static wgt_status add_policy(roots *r, size_t i, PCCERT_CONTEXT c)
{
    static const DWORD ids[] = {
        WGT_PROP_ENHKEY_USAGE, WGT_PROP_DISALLOWED_FILETIME, WGT_PROP_DISALLOWED_ENHKEY_USAGE,
        WGT_PROP_NOT_BEFORE_FILETIME, WGT_PROP_NOT_BEFORE_ENHKEY_USAGE,
    };
    uint8_t buf[512];
    size_t k;
    wgt_status st;

    for (k = 0; k < sizeof ids / sizeof ids[0]; k++) {
        DWORD n = sizeof buf;
        if (!CertGetCertificateContextProperty(c, ids[k], buf, &n))
            continue; /* not set, or too long to be a real one */
        st = roots_add_policy(r, i, ids[k], buf, n);
        if (WGT_FAILED(st))
            return st;
    }
    return WGT_OK;
}

static wgt_status add_store(roots *r, HCERTSTORE store, bool policies, size_t *added)
{
    PCCERT_CONTEXT c = NULL;
    wgt_status st = WGT_OK;

    while ((c = CertEnumCertificatesInStore(store, c)) != NULL) {
        st = roots_add(r, c->pbCertEncoded, c->cbCertEncoded);
        if (WGT_SUCCEEDED(st) && policies)
            st = add_policy(r, r->count - 1, c);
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
    st = add_store(r, s, true, added);
    CertCloseStore(s, 0);
    if (WGT_FAILED(st))
        return st;
    s = open_store(CERT_SYSTEM_STORE_LOCAL_MACHINE, L"AuthRoot");
    if (s == NULL)
        return WGT_OK; /* none delivered yet */
    st = add_store(r, s, true, added);
    CertCloseStore(s, 0);
    return st;
}

/* The user's logical store (which shows the machine's too), else the machine's. */
static HCERTSTORE open_logical(const wchar_t *name)
{
    HCERTSTORE s = open_store(CERT_SYSTEM_STORE_CURRENT_USER, name);
    return s != NULL ? s : open_store(CERT_SYSTEM_STORE_LOCAL_MACHINE, name);
}

wgt_status roots_load_system_ca(roots *r, size_t *added)
{
    HCERTSTORE s;
    wgt_status st;

    *added = 0;
    s = open_logical(L"CA");
    if (s == NULL)
        return wgt_win_status(GetLastError());
    st = add_store(r, s, false, added);
    CertCloseStore(s, 0);
    return st;
}

/* Reads a REG_BINARY value under HKLM into a malloc'd buffer. */
static wgt_status read_reg_binary(const wchar_t *key, const wchar_t *value, uint8_t **out,
                                  size_t *len)
{
    DWORD n = 0;
    LSTATUS e;

    e = RegGetValueW(HKEY_LOCAL_MACHINE, key, value, RRF_RT_REG_BINARY, NULL, NULL, &n);
    if (e != ERROR_SUCCESS)
        return e == ERROR_FILE_NOT_FOUND ? WGT_E_NOT_FOUND : wgt_win_status((unsigned long)e);
    *out = (uint8_t *)malloc(n ? n : 1);
    if (*out == NULL)
        return WGT_E_NO_MEMORY;
    e = RegGetValueW(HKEY_LOCAL_MACHINE, key, value, RRF_RT_REG_BINARY, NULL, *out, &n);
    if (e != ERROR_SUCCESS) {
        free(*out);
        return wgt_win_status((unsigned long)e);
    }
    *len = n;
    return WGT_OK;
}

wgt_status distrust_load_system(distrust *d, size_t *certs, size_t *listed)
{
    PCCERT_CONTEXT c = NULL;
    HCERTSTORE s;
    uint8_t *der;
    size_t len = 0, before = d->listed;
    wgt_status st = WGT_OK;

    *certs = *listed = 0;
    s = open_logical(L"Disallowed");
    if (s != NULL) {
        while ((c = CertEnumCertificatesInStore(s, c)) != NULL) {
            st = distrust_add_cert(d, c->pbCertEncoded, c->cbCertEncoded);
            if (WGT_FAILED(st)) {
                CertFreeCertificateContext(c);
                break;
            }
            (*certs)++;
        }
        CertCloseStore(s, 0);
        if (WGT_FAILED(st))
            return st;
    }
    st = read_reg_binary(L"SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate",
                         L"DisallowedCertEncodedCtl", &der, &len);
    if (st == WGT_E_NOT_FOUND)
        return WGT_OK; /* never synced with Windows Update */
    if (WGT_FAILED(st))
        return st;
    st = distrust_add_ctl(d, der, len); /* takes der */
    *listed = d->listed - before;
    return st;
}

static wgt_status add_store_crls(revocation *r, HCERTSTORE s, size_t *added)
{
    PCCRL_CONTEXT c = NULL;
    wgt_status st;
    bool a;

    while ((c = CertEnumCRLsInStore(s, c)) != NULL) {
        st = revocation_add(r, c->pbCrlEncoded, c->cbCrlEncoded, &a);
        if (st == WGT_E_NO_MEMORY) {
            CertFreeCRLContext(c);
            return st;
        }
        if (a)
            (*added)++;
    }
    return WGT_OK;
}

/* Adds the CRLs under the directory the environment variable var names, plus rel. */
static wgt_status add_url_cache(revocation *r, const wchar_t *var, const wchar_t *rel,
                                size_t *added)
{
    wchar_t dir[2 * MAX_PATH];
    DWORD n = GetEnvironmentVariableW(var, dir, MAX_PATH);
    size_t m = wcslen(rel), len, a = 0;
    char *path;
    wgt_status st;

    if (n == 0 || n >= MAX_PATH || (size_t)n + m >= WGT_ARRAY_COUNT(dir))
        return WGT_OK;
    memcpy(dir + n, rel, (m + 1) * sizeof(wchar_t));
    if (WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)dir, n + m, NULL, 0, &len)))
        return WGT_OK;
    path = (char *)malloc(len + 1);
    if (path == NULL)
        return WGT_E_NO_MEMORY;
    if (WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)dir, n + m, path, len, &len))) {
        free(path);
        return WGT_OK;
    }
    path[len] = '\0';
    st = revocation_load(r, path, &a); /* missing or unreadable: nothing to add */
    free(path);
    *added += a;
    return st == WGT_E_NO_MEMORY ? st : WGT_OK;
}

wgt_status revocation_load_system(revocation *r, size_t *added)
{
    static const struct { const wchar_t *var, *rel; } caches[] = {
        { L"USERPROFILE", L"\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\Content" },
        { L"SystemRoot", L"\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft"
                         L"\\CryptnetUrlCache\\Content" },
        { L"SystemRoot", L"\\ServiceProfiles\\LocalService\\AppData\\LocalLow\\Microsoft"
                         L"\\CryptnetUrlCache\\Content" },
        { L"SystemRoot", L"\\ServiceProfiles\\NetworkService\\AppData\\LocalLow\\Microsoft"
                         L"\\CryptnetUrlCache\\Content" },
    };
    static const wchar_t *const stores[] = { L"CA", L"Root" };
    HCERTSTORE s;
    wgt_status st;
    size_t i;

    *added = 0;
    for (i = 0; i < WGT_ARRAY_COUNT(stores); i++) {
        s = open_logical(stores[i]);
        if (s == NULL)
            continue;
        st = add_store_crls(r, s, added);
        CertCloseStore(s, 0);
        if (WGT_FAILED(st))
            return st;
    }
    for (i = 0; i < WGT_ARRAY_COUNT(caches); i++) {
        st = add_url_cache(r, caches[i].var, caches[i].rel, added);
        if (WGT_FAILED(st))
            return st;
    }
    return WGT_OK;
}
