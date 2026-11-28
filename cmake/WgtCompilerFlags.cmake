# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Compiler warnings and sanitizer settings shared by all targets.

if(CMAKE_C_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC" OR MSVC)
    set(WGT_MSVC_FRONTEND ON)
else()
    set(WGT_MSVC_FRONTEND OFF)
endif()

# wgt_warnings(<target> [CORE])
# CORE adds the rules that keep core/ kernel-safe.
function(wgt_warnings target)
    cmake_parse_arguments(ARG "CORE" "" "" ${ARGN})
    if(WGT_MSVC_FRONTEND)
        target_compile_options(${target} PRIVATE /W4 /utf-8 /we4013)
        if(WGT_WERROR)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wvla -Wundef
            -Wstrict-prototypes -Wmissing-prototypes -Wformat=2)
        if(ARG_CORE AND NOT WGT_SANITIZE)
            # Kernel stacks are 12-24 KB; keep every core frame small.
            # Sanitizers pad locals with redzones, so the limit is enforced
            # on the plain builds (clang, gcc), where it measures real use.
            target_compile_options(${target} PRIVATE -Wframe-larger-than=1024)
        endif()
        if(WGT_WERROR)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()
    if(WIN32)
        target_compile_definitions(${target} PRIVATE
            _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE)
    endif()
endfunction()

if(WGT_SANITIZE)
    if(WGT_MSVC_FRONTEND)
        add_compile_options(/fsanitize=address)
    else()
        add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer
                            -fno-sanitize-recover=undefined)
        add_link_options(-fsanitize=address,undefined)
    endif()
endif()

# On Windows the Clang ASan runtime is a DLL in Clang's resource directory,
# which is not on PATH; tests registered with wgt_test_env() get it prepended.
set(WGT_TEST_PATH_PREPEND "")
if(WGT_SANITIZE AND WIN32 AND NOT WGT_MSVC_FRONTEND)
    execute_process(COMMAND ${CMAKE_C_COMPILER} -print-resource-dir
                    OUTPUT_VARIABLE _wgt_res OUTPUT_STRIP_TRAILING_WHITESPACE)
    set(WGT_TEST_PATH_PREPEND "${_wgt_res}/lib/windows")
endif()

function(wgt_test_env test)
    if(WGT_TEST_PATH_PREPEND)
        set_tests_properties(${test} PROPERTIES
            ENVIRONMENT_MODIFICATION "PATH=path_list_prepend:${WGT_TEST_PATH_PREPEND}")
    endif()
endfunction()
