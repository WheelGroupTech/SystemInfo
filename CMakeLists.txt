# SPDX-License-Identifier: MIT OR GPL-2.0-only
cmake_minimum_required(VERSION 3.22)
project(SystemInfo VERSION 0.1.0 LANGUAGES C)

option(WGT_WERROR      "Treat warnings as errors"                 OFF)
option(WGT_SANITIZE    "Build with AddressSanitizer (+UBSan)"      OFF)
option(WGT_BUILD_TESTS "Build unit tests"                         ON)
option(WGT_BUILD_TOOLS "Build command-line tools"                 ON)
option(WGT_BUILD_FUZZ  "Build libFuzzer targets (Clang only)"     OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

include(cmake/WgtCompilerFlags.cmake)

# ---- Core: portable, OS-free, kernel-safe ----------------------------------
include(core/sources.cmake)
list(TRANSFORM WGT_CORE_SOURCES PREPEND core/)
add_library(wgt_core STATIC ${WGT_CORE_SOURCES})
target_include_directories(wgt_core PUBLIC include)
wgt_warnings(wgt_core CORE)

# ---- Portable crypto: a hash provider with the same rules as core ----------
include(crypto/sources.cmake)
list(TRANSFORM WGT_CRYPTO_SOFT_SOURCES PREPEND crypto/)
add_library(wgt_crypto_soft STATIC ${WGT_CRYPTO_SOFT_SOURCES})
target_include_directories(wgt_crypto_soft PUBLIC crypto/include)
target_link_libraries(wgt_crypto_soft PUBLIC wgt_core)
wgt_warnings(wgt_crypto_soft CORE)

# ---- User-space platform abstraction layer --------------------------------
if(WIN32)
    add_library(wgt_pal STATIC pal/win-user/wgt_pal_win.c)
else()
    add_library(wgt_pal STATIC pal/posix-user/wgt_pal_posix.c)
endif()
target_include_directories(wgt_pal PUBLIC pal/include)
target_link_libraries(wgt_pal PUBLIC wgt_core)
wgt_warnings(wgt_pal)

# ---- Tools ----------------------------------------------------------------
if(WGT_BUILD_TOOLS)
    if(WIN32)
        set(WGTSCAN_OS tools/wgtscan/walk_win.c tools/wgtscan/roots_win.c)
    else()
        set(WGTSCAN_OS tools/wgtscan/walk_posix.c tools/wgtscan/roots_posix.c)
    endif()
    add_executable(wgtscan tools/wgtscan/main.c tools/wgtscan/roots.c tools/wgtscan/catalogs.c
                   tools/wgtscan/links.c tools/wgtscan/distrust.c tools/wgtscan/pem.c
                   tools/wgtscan/revocation.c tools/wgtscan/decompress.c
                   ${WGTSCAN_OS})
    target_link_libraries(wgtscan PRIVATE wgt_pal wgt_crypto_soft)
    if(WIN32)
        target_link_libraries(wgtscan PRIVATE shell32 crypt32 advapi32)
    elseif(APPLE)
        target_link_libraries(wgtscan PRIVATE "-framework Security" "-framework CoreFoundation")
    endif()
    # Compressed kernel modules (.ko.xz, .ko.zst, .ko.gz), with whichever of
    # the system's libraries are there. Only the tool links them, never core.
    if(NOT WIN32)
        find_package(LibLZMA QUIET)
        find_package(ZLIB QUIET)
        find_path(WGT_ZSTD_INCLUDE_DIR zstd.h)
        find_library(WGT_ZSTD_LIBRARY zstd)
        if(LIBLZMA_FOUND)
            target_compile_definitions(wgtscan PRIVATE WGTSCAN_HAVE_LZMA)
            target_link_libraries(wgtscan PRIVATE LibLZMA::LibLZMA)
        endif()
        if(ZLIB_FOUND)
            target_compile_definitions(wgtscan PRIVATE WGTSCAN_HAVE_ZLIB)
            target_link_libraries(wgtscan PRIVATE ZLIB::ZLIB)
        endif()
        if(WGT_ZSTD_INCLUDE_DIR AND WGT_ZSTD_LIBRARY)
            target_compile_definitions(wgtscan PRIVATE WGTSCAN_HAVE_ZSTD)
            target_include_directories(wgtscan PRIVATE ${WGT_ZSTD_INCLUDE_DIR})
            target_link_libraries(wgtscan PRIVATE ${WGT_ZSTD_LIBRARY})
        endif()
    endif()
    wgt_warnings(wgtscan)
endif()

# fuzz/fuzz_<name>.c for each name.
set(WGT_FUZZ_TARGETS detect authenticode x509 catalog ctl crl codesign modsig)

# ---- Tests ----------------------------------------------------------------
if(WGT_BUILD_TESTS)
    enable_testing()
    add_executable(wgt_tests tests/test_main.c tests/test_core.c tests/test_detect.c
                   tests/test_hash.c tests/test_der.c tests/test_pubkey.c
                   tests/test_x509.c tests/test_authenticode.c
                   tests/test_catalog.c tests/test_trust.c tests/test_crl.c
                   tests/test_codesign.c tests/test_modsig.c)
    target_link_libraries(wgt_tests PRIVATE wgt_crypto_soft) # brings wgt_core
    wgt_warnings(wgt_tests)
    add_test(NAME unit COMMAND wgt_tests)
    wgt_test_env(unit)

    if(WGT_BUILD_TOOLS)
        # End to end: the scanner must recognise its own executable.
        add_test(NAME wgtscan_self COMMAND wgtscan $<TARGET_FILE:wgtscan>)
        set_tests_properties(wgtscan_self PROPERTIES
            PASS_REGULAR_EXPRESSION "\"format\":\"(pe|elf|macho|macho-fat)\"")
        wgt_test_env(wgtscan_self)
    endif()

    # Each fuzz target also builds as a plain replay tool on every compiler.
    foreach(target IN LISTS WGT_FUZZ_TARGETS)
        add_executable(fuzz_${target}_replay fuzz/fuzz_${target}.c fuzz/replay_main.c)
        target_link_libraries(fuzz_${target}_replay PRIVATE wgt_crypto_soft)
        wgt_warnings(fuzz_${target}_replay)
        add_test(NAME fuzz_${target}_replay_smoke
                 COMMAND fuzz_${target}_replay $<TARGET_FILE:fuzz_${target}_replay>)
        wgt_test_env(fuzz_${target}_replay_smoke)
    endforeach()
endif()

# ---- libFuzzer ------------------------------------------------------------
if(WGT_BUILD_FUZZ)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "WGT_BUILD_FUZZ requires Clang")
    endif()
    if(WIN32)
        # LLVM's prebuilt Windows libFuzzer is C++ tied to one MSVC STL
        # version and runtime; fuzz on Linux/macOS and use
        # fuzz_detect_replay with the asan preset on Windows.
        message(FATAL_ERROR "WGT_BUILD_FUZZ is supported on Linux and macOS")
    endif()
    foreach(target IN LISTS WGT_FUZZ_TARGETS)
        add_executable(fuzz_${target} fuzz/fuzz_${target}.c)
        target_link_libraries(fuzz_${target} PRIVATE wgt_crypto_soft)
        target_compile_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
        target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
        wgt_warnings(fuzz_${target})
    endforeach()
endif()
