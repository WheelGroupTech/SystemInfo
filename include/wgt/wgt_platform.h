/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * wgt_platform.h - environment selection for all common code.
 *
 * This is the ONLY header in core/ that may test the operating system,
 * compiler, or user/kernel environment, and the only one that includes
 * system headers. Every core source reaches the outside world through it.
 *
 * In every supported environment it guarantees:
 *   int8_t..int64_t, uint8_t..uint64_t, uintptr_t, size_t, NULL,
 *   bool / true / false,
 *   wgt_memcpy / wgt_memmove / wgt_memset / wgt_memcmp,
 *   WGT_STATIC_ASSERT, WGT_BEGIN_DECLS / WGT_END_DECLS, WGT_INLINE.
 *
 * Kernel builds define WGT_KERNEL (it is also inferred from the usual
 * kernel macros below). The BSD, Solaris, and Darwin kernel branches have
 * not been compiled yet; verify them when the first kernel port lands.
 */
#ifndef WGT_PLATFORM_H
#define WGT_PLATFORM_H

/* ---- Operating system ------------------------------------------------- */

#if defined(_WIN32)
#  define WGT_OS_WINDOWS 1
#elif defined(__linux__)
#  define WGT_OS_LINUX 1
#elif defined(__APPLE__) && defined(__MACH__)
#  define WGT_OS_DARWIN 1
#elif defined(__NetBSD__)
#  define WGT_OS_NETBSD 1
#elif defined(__FreeBSD__)
#  define WGT_OS_FREEBSD 1
#elif defined(__OpenBSD__)
#  define WGT_OS_OPENBSD 1
#elif defined(__sun) && defined(__SVR4)
#  define WGT_OS_SOLARIS 1 /* Solaris and illumos */
#else
#  error "wgt_platform.h: unsupported operating system"
#endif

#if !defined(WGT_OS_WINDOWS)
#  define WGT_OS_UNIX 1
#endif

/* ---- User or kernel environment --------------------------------------- */

#if !defined(WGT_KERNEL)
#  if (defined(WGT_OS_WINDOWS) && defined(_KERNEL_MODE)) ||                    \
      (defined(WGT_OS_LINUX) && defined(__KERNEL__)) ||                        \
      (defined(WGT_OS_DARWIN) && defined(KERNEL)) ||                           \
      ((defined(WGT_OS_NETBSD) || defined(WGT_OS_FREEBSD) ||                   \
        defined(WGT_OS_OPENBSD) || defined(WGT_OS_SOLARIS)) && defined(_KERNEL))
#    define WGT_KERNEL 1
#  endif
#endif

#if defined(WGT_KERNEL)
#  define WGT_ENV_KERNEL 1
#else
#  define WGT_ENV_USER 1
#endif

/* ---- Compiler ---------------------------------------------------------- */

#if defined(__clang__)
#  define WGT_CC_CLANG 1 /* includes clang-cl, which also defines _MSC_VER */
#elif defined(__GNUC__)
#  define WGT_CC_GCC 1
#elif defined(_MSC_VER)
#  define WGT_CC_MSVC 1
#endif

/* ---- Fundamental types ------------------------------------------------- */

#if defined(WGT_KERNEL) && defined(WGT_OS_LINUX)
   /* The Linux kernel builds with -nostdinc; linux/types.h supplies the
    * C99 fixed-width names, uintptr_t, size_t and bool. */
#  include <linux/types.h>
#  include <linux/stddef.h>
#elif defined(WGT_KERNEL) && !defined(WGT_OS_WINDOWS) && !defined(WGT_OS_DARWIN)
   /* BSD and Solaris kernels: fixed-width types come from sys/types.h. */
#  include <sys/types.h>
#  include <sys/param.h>
#  if !defined(__cplusplus) && !defined(__bool_true_false_are_defined) &&      \
      !(defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L)
#    if !defined(bool)
typedef _Bool bool;
#    endif
#    if !defined(true)
#      define true 1
#      define false 0
#    endif
#  endif
#else
   /* User space everywhere, plus the Windows (WDK) and Darwin kernels:
    * these headers are freestanding and need no C runtime. */
#  include <stdint.h>
#  include <stddef.h>
#  include <stdbool.h>
#endif

#define WGT_SIZE_MAX ((size_t)-1)
#define WGT_U64_MAX  ((uint64_t)-1)
#define WGT_U32_MAX  ((uint32_t)0xFFFFFFFFu)
#define WGT_U16_MAX  ((uint16_t)0xFFFFu)

/* ---- Memory primitives ------------------------------------------------- */
/* Compiler builtins lower to memcpy/memset/memcmp, which every kernel and
 * C runtime provides. Core code never includes <string.h> itself. */

#if defined(WGT_CC_CLANG) || defined(WGT_CC_GCC)
#  define wgt_memcpy  __builtin_memcpy
#  define wgt_memmove __builtin_memmove
#  define wgt_memset  __builtin_memset
#  define wgt_memcmp  __builtin_memcmp
#else
#  include <string.h>
#  define wgt_memcpy  memcpy
#  define wgt_memmove memmove
#  define wgt_memset  memset
#  define wgt_memcmp  memcmp
#endif

/* ---- Language helpers -------------------------------------------------- */

#define WGT_INLINE static inline
#define WGT_UNUSED(x) ((void)(x))
#define WGT_ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

#if defined(__cplusplus)
#  define WGT_BEGIN_DECLS extern "C" {
#  define WGT_END_DECLS }
#  define WGT_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#  define WGT_BEGIN_DECLS
#  define WGT_END_DECLS
#  define WGT_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* ---- Assumptions the core relies on ------------------------------------ */

WGT_STATIC_ASSERT(sizeof(uint8_t) == 1, "uint8_t must be 1 byte");
WGT_STATIC_ASSERT(sizeof(uint16_t) == 2, "uint16_t must be 2 bytes");
WGT_STATIC_ASSERT(sizeof(uint32_t) == 4, "uint32_t must be 4 bytes");
WGT_STATIC_ASSERT(sizeof(uint64_t) == 8, "uint64_t must be 8 bytes");
WGT_STATIC_ASSERT(sizeof(uintptr_t) == sizeof(void *), "uintptr_t must hold a pointer");
WGT_STATIC_ASSERT(sizeof(size_t) >= 4, "size_t must be at least 32 bits");

#endif /* WGT_PLATFORM_H */
