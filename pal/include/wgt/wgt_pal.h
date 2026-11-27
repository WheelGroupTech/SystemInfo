/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_pal.h - user-space platform abstraction layer (PAL).
 *
 * The PAL turns OS objects into the interfaces core code consumes
 * (wgt_reader, wgt_alloc) and converts native errors to wgt_status.
 * Kernel PALs (pal/win-km, pal/linux-km, ...) expose the same idea over
 * FILE_OBJECTs, struct file, or vnodes, with their own headers.
 *
 * Paths are NUL-terminated WTF-8 on Windows and raw bytes elsewhere.
 */
#ifndef WGT_PAL_H
#define WGT_PAL_H

#include "wgt/wgt_alloc.h"
#include "wgt/wgt_reader.h"
#include "wgt/wgt_status.h"

WGT_BEGIN_DECLS

/* The process heap as an wgt_alloc. */
const wgt_alloc *wgt_pal_heap(void);

typedef struct wgt_file wgt_file;

/*
 * Opens a regular file for reading without following a final symbolic link
 * or reparse point. Fails with WGT_E_NOT_REGULAR for anything else.
 */
wgt_status wgt_file_open(const char *path, wgt_file **out);
const wgt_reader *wgt_file_reader(const wgt_file *f);
void wgt_file_close(wgt_file *f);

#if defined(WGT_OS_WINDOWS)
/*
 * Converts a WTF-8 path to an absolute UTF-16 path with the \\?\ prefix so
 * that it is not limited to MAX_PATH. Free the result with wgt_win_path_free.
 */
wgt_status wgt_win_path_from_wtf8(const char *path, wchar_t **out);
void wgt_win_path_free(wchar_t *p);

/* Maps a Win32 error code (GetLastError) to wgt_status. */
wgt_status wgt_win_status(unsigned long err);
#else
/* Maps an errno value to wgt_status. */
wgt_status wgt_posix_status(int err);
#endif

WGT_END_DECLS

#endif /* WGT_PAL_H */
