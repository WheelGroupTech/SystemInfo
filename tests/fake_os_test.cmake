# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Runs a wgtscan whose operating system's crypto is tests/fake_os_crypto.c,
# with ENV (NAME=VALUE) telling it how to lie, and checks the exit status and
# that conflicts are listed exactly when they should be.
set(launch ${PROGRAM})
if(ENV)
    set(launch ${CMAKE_COMMAND} -E env ${ENV} ${PROGRAM})
endif()
execute_process(COMMAND ${launch} -s -T -C -P ${MODE} ${FILE}
                RESULT_VARIABLE rc OUTPUT_VARIABLE out ERROR_VARIABLE err)
if(NOT rc STREQUAL CODE AND NOT (CODE EQUAL 0 AND rc EQUAL 1)) # 1: some seeds are damaged
    message(FATAL_ERROR "exit status ${rc}, not ${CODE}\n${err}")
endif()
if(ENV MATCHES "LIE" AND NOT out MATCHES "\"event\":\"crypto_conflict\"")
    message(FATAL_ERROR "no conflict listed\n${out}")
endif()
if(NOT ENV AND out MATCHES "crypto_conflict")
    message(FATAL_ERROR "a conflict without a lie\n${out}")
endif()
if(ENV MATCHES "LIE" AND err MATCHES "self-test")
    message(FATAL_ERROR "the fake was meant to pass the self-test\n${err}")
endif()
