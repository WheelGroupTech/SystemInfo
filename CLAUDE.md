# SystemInfo — notes for Claude

Cross-platform C11 tools for whole-system analysis. The common core
(`core/`, `include/wgt/`) must compile unchanged in Windows/Linux/BSD/Solaris
kernels and in user space. Follow "Rules for core/" in README.md strictly:
no OS or libc headers in core, caller-supplied `wgt_alloc`/`wgt_reader`,
`wgt_rd_*` accessors only, checked arithmetic, no FP/VLA/unbounded
recursion, frames under 1 KB, MSVC + Clang + GCC warning-free.

OS-specific code goes in `pal/` or `tools/`, never `core/`. New core
sources must be added to `core/sources.cmake`. New parsers need unit tests in
`tests/` and a fuzz target in `fuzz/`.

Every new source or build file starts with the SPDX line
`/* SPDX-License-Identifier: MIT OR GPL-2.0-only */` (`#` comment in CMake
and YAML). Do not add code under other licenses without asking: anything
linked into the core must be compatible with both MIT and GPL-2.0-only.

## Build and test

Windows (PowerShell):

    cmake --preset clang; cmake --build --preset clang; ctest --preset clang
    cmake --preset msvc;  cmake --build --preset msvc;  ctest --preset msvc

The `asan` preset works on Windows; `fuzz` is Linux/macOS only.

Linux check from Windows via WSL (GCC 13 in Ubuntu; no CMake there), from the
repo root:

    wsl -e sh -c 'gcc -std=c11 -Wall -Wextra -Wpedantic -Wconversion -Werror \
      -Iinclude -Icrypto/include -Ipal/include -fsanitize=address,undefined \
      -o /tmp/wgt_tests tests/*.c core/*.c core/*/*.c crypto/*/*.c && /tmp/wgt_tests'

The 1 KB frame limit (`-Wframe-larger-than=1024`) applies to `core/` and
`crypto/` in the plain builds only; sanitizer redzones inflate frames.
Hash code goes in `crypto/` behind `wgt_hash_provider`, never in `core/`.

macOS check on the Intel Mac mini (git remote `mac`, over SSH): run
`./scripts/mac-build.ps1` (presets `clang` and `asan` by default;
`-Preset clang` for one; `-Uncommitted` to include working-tree changes
without committing). It builds HEAD in `build/pc-worktree` on the Mac and
never touches the Mac's own checkout. One `access` error for `/usr/bin/sudo`
is expected. `git push mac main` also works: the Mac repo has
`receive.denyCurrentBranch updateInstead`, so it is refused if the Mac has
uncommitted changes.
