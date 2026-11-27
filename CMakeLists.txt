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
        set(WGTSCAN_WALK tools/wgtscan/walk_win.c)
    else()
        set(WGTSCAN_WALK tools/wgtscan/walk_posix.c)
    endif()
    add_executable(wgtscan tools/wgtscan/main.c ${WGTSCAN_WALK})
    target_link_libraries(wgtscan PRIVATE wgt_pal)
    if(WIN32)
        target_link_libraries(wgtscan PRIVATE shell32)
    endif()
    wgt_warnings(wgtscan)
endif()

# ---- Tests ----------------------------------------------------------------
if(WGT_BUILD_TESTS)
    enable_testing()
    add_executable(wgt_tests tests/test_main.c tests/test_core.c tests/test_detect.c)
    target_link_libraries(wgt_tests PRIVATE wgt_core)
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

    # The fuzz target also builds as a plain replay tool on every compiler.
    add_executable(fuzz_detect_replay fuzz/fuzz_detect.c fuzz/replay_main.c)
    target_link_libraries(fuzz_detect_replay PRIVATE wgt_core)
    wgt_warnings(fuzz_detect_replay)
    add_test(NAME fuzz_replay_smoke
             COMMAND fuzz_detect_replay $<TARGET_FILE:fuzz_detect_replay>)
    wgt_test_env(fuzz_replay_smoke)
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
    add_executable(fuzz_detect fuzz/fuzz_detect.c)
    target_link_libraries(fuzz_detect PRIVATE wgt_core)
    target_compile_options(fuzz_detect PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_detect PRIVATE -fsanitize=fuzzer)
    wgt_warnings(fuzz_detect)
endif()
