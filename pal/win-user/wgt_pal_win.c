/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pal_win.c - Windows user-space PAL.
 */
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_text.h"

WGT_STATIC_ASSERT(sizeof(wchar_t) == sizeof(uint16_t), "Windows wchar_t is UTF-16");

/* ---- Heap -------------------------------------------------------------- */

static void *heap_alloc(void *ctx, size_t size)
{
    WGT_UNUSED(ctx);
    return malloc(size);
}

static void heap_free(void *ctx, void *ptr, size_t size)
{
    WGT_UNUSED(ctx);
    WGT_UNUSED(size);
    free(ptr);
}

static const wgt_alloc g_heap = { NULL, heap_alloc, heap_free };

const wgt_alloc *wgt_pal_heap(void)
{
    return &g_heap;
}

/* ---- Errors ------------------------------------------------------------ */

wgt_status wgt_win_status(unsigned long err)
{
    switch (err) {
    case ERROR_SUCCESS:
        return WGT_OK;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
    case ERROR_BAD_NETPATH:
        return WGT_E_NOT_FOUND;
    case ERROR_ACCESS_DENIED:
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return WGT_E_ACCESS;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return WGT_E_NO_MEMORY;
    default:
        return WGT_E_IO;
    }
}

/* ---- Paths ------------------------------------------------------------- */

static wchar_t *widen(const char *s)
{
    size_t n = strlen(s), wlen;
    wchar_t *w;

    if (WGT_FAILED(wgt_utf16_from_wtf8(s, n, NULL, 0, &wlen)))
        return NULL;
    w = (wchar_t *)malloc((wlen + 1) * sizeof(wchar_t));
    if (w == NULL)
        return NULL;
    if (WGT_FAILED(wgt_utf16_from_wtf8(s, n, (uint16_t *)w, wlen, &wlen))) {
        free(w);
        return NULL;
    }
    w[wlen] = L'\0';
    return w;
}

wgt_status wgt_win_path_from_wtf8(const char *path, wchar_t **out)
{
    static const wchar_t k_local[] = L"\\\\?\\";
    static const wchar_t k_unc[] = L"\\\\?\\UNC\\";
    wchar_t *rel, *full, *res;
    DWORD need, got;
    size_t prefix_len, skip, body_len;
    const wchar_t *prefix;

    *out = NULL;
    rel = widen(path);
    if (rel == NULL)
        return WGT_E_MALFORMED;
    if (wcsncmp(rel, k_local, 4) == 0) { /* already a \\?\ path */
        *out = rel;
        return WGT_OK;
    }

    need = GetFullPathNameW(rel, 0, NULL, NULL);
    if (need == 0) {
        wgt_status st = wgt_win_status(GetLastError());
        free(rel);
        return st;
    }
    full = (wchar_t *)malloc((size_t)need * sizeof(wchar_t));
    if (full == NULL) {
        free(rel);
        return WGT_E_NO_MEMORY;
    }
    got = GetFullPathNameW(rel, need, full, NULL);
    free(rel);
    if (got == 0 || got >= need) {
        free(full);
        return WGT_E_IO;
    }

    if (full[0] == L'\\' && full[1] == L'\\') { /* \\server\share\... */
        prefix = k_unc;
        prefix_len = WGT_ARRAY_COUNT(k_unc) - 1;
        skip = 2;
    } else {
        prefix = k_local;
        prefix_len = WGT_ARRAY_COUNT(k_local) - 1;
        skip = 0;
    }
    body_len = (size_t)got - skip;
    res = (wchar_t *)malloc((prefix_len + body_len + 1) * sizeof(wchar_t));
    if (res == NULL) {
        free(full);
        return WGT_E_NO_MEMORY;
    }
    memcpy(res, prefix, prefix_len * sizeof(wchar_t));
    memcpy(res + prefix_len, full + skip, (body_len + 1) * sizeof(wchar_t));
    free(full);
    *out = res;
    return WGT_OK;
}

void wgt_win_path_free(wchar_t *p)
{
    free(p);
}

/* ---- Files ------------------------------------------------------------- */

struct wgt_file {
    wgt_reader reader;
    HANDLE h;
};

static wgt_status file_read_at(void *ctx, uint64_t offset, void *buf, size_t len,
                              size_t *got)
{
    wgt_file *f = (wgt_file *)ctx;
    OVERLAPPED ov;
    DWORD want, n = 0;

    *got = 0;
    want = len > 0x40000000u ? 0x40000000u : (DWORD)len;
    memset(&ov, 0, sizeof ov);
    ov.Offset = (DWORD)(offset & 0xFFFFFFFFu);
    ov.OffsetHigh = (DWORD)(offset >> 32);
    /* With a synchronous handle, OVERLAPPED gives a positional read. */
    if (!ReadFile(f->h, buf, want, &n, &ov)) {
        DWORD err = GetLastError();
        if (err == ERROR_HANDLE_EOF)
            return WGT_OK;
        return wgt_win_status(err);
    }
    *got = n;
    return WGT_OK;
}

wgt_status wgt_file_open(const char *path, wgt_file **out)
{
    wchar_t *wpath;
    wgt_status st;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION info;
    LARGE_INTEGER size;
    wgt_file *f;

    if (path == NULL || out == NULL)
        return WGT_E_INVALID_ARG;
    *out = NULL;
    st = wgt_win_path_from_wtf8(path, &wpath);
    if (WGT_FAILED(st))
        return st;

    h = CreateFileW(wpath, FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    wgt_win_path_free(wpath);
    if (h == INVALID_HANDLE_VALUE)
        return wgt_win_status(GetLastError());

    if (!GetFileInformationByHandle(h, &info)) {
        st = wgt_win_status(GetLastError());
        CloseHandle(h);
        return st;
    }
    if (info.dwFileAttributes &
        (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) {
        CloseHandle(h);
        return WGT_E_NOT_REGULAR;
    }
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0) {
        st = wgt_win_status(GetLastError());
        CloseHandle(h);
        return WGT_FAILED(st) ? st : WGT_E_IO;
    }

    f = (wgt_file *)malloc(sizeof *f);
    if (f == NULL) {
        CloseHandle(h);
        return WGT_E_NO_MEMORY;
    }
    f->h = h;
    f->reader.ctx = f;
    f->reader.size = (uint64_t)size.QuadPart;
    f->reader.read_at = file_read_at;
    *out = f;
    return WGT_OK;
}

const wgt_reader *wgt_file_reader(const wgt_file *f)
{
    return &f->reader;
}

void wgt_file_close(wgt_file *f)
{
    if (f == NULL)
        return;
    CloseHandle(f->h);
    free(f);
}
