/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * walk_win.c - directory walk with FindFirstFileExW over \\?\ paths.
 */
#ifndef WIN32_LEAN_AND_MEAN
#  define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdlib.h>
#include <string.h>

#include "wgt/wgt_pal.h"
#include "wgt/wgt_text.h"
#include "walk.h"

typedef struct wbuf {
    wchar_t *p;
    size_t len, cap; /* in wchar_t, excluding the NUL */
} wbuf;

typedef struct walker {
    walk_fn fn;
    void *ctx;
    char *u8;        /* scratch for WTF-8 conversion */
    size_t u8_cap;
} walker;

static bool wbuf_append(wbuf *b, const wchar_t *s, size_t n)
{
    if (b->cap - b->len < n + 1) {
        size_t cap = b->cap ? b->cap : 512;
        wchar_t *p;
        while (cap - b->len < n + 1)
            cap *= 2;
        p = (wchar_t *)realloc(b->p, (cap + 1) * sizeof(wchar_t));
        if (p == NULL)
            return false;
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->len, s, n * sizeof(wchar_t));
    b->len += n;
    b->p[b->len] = L'\0';
    return true;
}

/* Reports a path, converted to WTF-8 without the \\?\ prefix. */
static void emit(walker *w, const wchar_t *path, size_t len, const walk_entry *e)
{
    const wchar_t *disp = path;
    size_t n = len, need;
    wchar_t unc_lead = 0;

    if (n >= 8 && wcsncmp(disp, L"\\\\?\\UNC\\", 8) == 0) {
        disp += 7; /* keep one '\'; we restore the second below */
        n -= 7;
        unc_lead = L'\\';
    } else if (n >= 4 && wcsncmp(disp, L"\\\\?\\", 4) == 0) {
        disp += 4;
        n -= 4;
    }
    if (WGT_FAILED(wgt_wtf8_from_utf16((const uint16_t *)disp, n, NULL, 0, &need)))
        return;
    need += unc_lead ? 2 : 1;
    if (need > w->u8_cap) {
        char *p = (char *)realloc(w->u8, need);
        if (p == NULL)
            return;
        w->u8 = p;
        w->u8_cap = need;
    }
    {
        size_t off = unc_lead ? 1 : 0, got;
        if (unc_lead)
            w->u8[0] = '\\';
        (void)wgt_wtf8_from_utf16((const uint16_t *)disp, n, w->u8 + off,
                                 w->u8_cap - off, &got);
        w->u8[off + got] = '\0';
    }
    w->fn(w->ctx, w->u8, e);
}

static void walk_dir(walker *w, wbuf *dir)
{
    WIN32_FIND_DATAW fd;
    HANDLE h;
    size_t base = dir->len;

    if (!wbuf_append(dir, L"\\*", 2))
        return;
    h = FindFirstFileExW(dir->p, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL,
                         FIND_FIRST_EX_LARGE_FETCH);
    dir->len = base;
    dir->p[base] = L'\0';
    if (h == INVALID_HANDLE_VALUE) {
        walk_entry e = { 0 };
        e.status = wgt_win_status(GetLastError());
        emit(w, dir->p, dir->len, &e);
        return;
    }
    do {
        const wchar_t *name = fd.cFileName;
        if (name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0')))
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
            continue; /* symlinks, junctions, mount points, cloud placeholders */
        if (!wbuf_append(dir, L"\\", 1) || !wbuf_append(dir, name, wcslen(name)))
            break;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            walk_dir(w, dir);
        } else if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DEVICE)) {
            walk_entry e = { 0 };
            e.status = WGT_OK;
            e.size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            emit(w, dir->p, dir->len, &e);
        }
        dir->len = base;
        dir->p[base] = L'\0';
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

wgt_status walk_path(const char *root, const walk_opts *opts, walk_fn fn, void *ctx)
{
    walker w;
    wbuf dir = { NULL, 0, 0 };
    wchar_t *wroot;
    DWORD attr;
    size_t len;
    wgt_status st;

    WGT_UNUSED(opts);
    st = wgt_win_path_from_wtf8(root, &wroot);
    if (WGT_FAILED(st))
        return st;
    attr = GetFileAttributesW(wroot);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        st = wgt_win_status(GetLastError());
        wgt_win_path_free(wroot);
        return st;
    }

    w.fn = fn;
    w.ctx = ctx;
    w.u8 = NULL;
    w.u8_cap = 0;
    len = wcslen(wroot);
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        while (len > 0 && wroot[len - 1] == L'\\')
            len--; /* "C:\" -> "C:" so children become "C:\x" */
        if (wbuf_append(&dir, wroot, len))
            walk_dir(&w, &dir);
        free(dir.p);
    } else {
        walk_entry e = { 0 };
        e.status = WGT_OK;
        emit(&w, wroot, len, &e);
    }
    free(w.u8);
    wgt_win_path_free(wroot);
    return WGT_OK;
}
