# Regression test for the install-prefix guard in tests/CMakeLists.txt.
#
# The guard must keep test binaries out of a default-prefix install
# (`cmake --install` into /usr/local) on *every* configure of a build
# tree, including reconfigures of an existing one. It originally keyed off
# CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT, which CMake only sets
# during the configure run that creates the cache entry: a plain second
# `cmake -S . -B build` after a default-prefix configure cleared the
# variable, flipped the guard, and the generated tests/cmake_install.cmake
# gained rules installing every test binary.
#
# This script drives the three configure sequences that matter against
# scratch build trees and checks the generated tests/cmake_install.cmake:
#   1. default prefix, configured twice  -> tests NOT installed
#   2. explicit prefix from the start    -> tests installed
#   3. default tree reconfigured with an explicit prefix -> tests installed
# (sequence 3 covers changing your mind: an explicit -DCMAKE_INSTALL_PREFIX
# on a later configure must still opt tests in.)
#
# Run via CTest (bg12_install_prefix_guard_test); requires SOURCE_DIR and
# WORK_DIR. Only configure steps run -- nothing is built.

if(NOT DEFINED SOURCE_DIR OR NOT DEFINED WORK_DIR)
    message(FATAL_ERROR
        "test_install_prefix_guard.cmake requires -DSOURCE_DIR=<repo> -DWORK_DIR=<scratch dir>")
endif()

file(REMOVE_RECURSE "${WORK_DIR}")
file(MAKE_DIRECTORY "${WORK_DIR}")

# Forward dependency locations handed to this script by CTest (see
# tests/CMakeLists.txt) so inner configures find OpenSSL/GMP as the outer
# build did.
set(BG12_FORWARD_ARGS)
foreach(var IN ITEMS
        OPENSSL_CRYPTO_LIBRARY OPENSSL_INCLUDE_DIR OPENSSL_SSL_LIBRARY
        GMP_INCLUDE_DIR GMPXX_LIBRARY GMP_LIBRARY PKG_CONFIG_EXECUTABLE)
    if(DEFINED ${var} AND NOT "${${var}}" STREQUAL "")
        list(APPEND BG12_FORWARD_ARGS -D${var}=${${var}})
    endif()
endforeach()

function(run_configure build_dir)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${build_dir}" ${BG12_FORWARD_ARGS} ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE out
        ERROR_VARIABLE err
    )
    if(NOT result EQUAL 0)
        message(FATAL_ERROR
            "configure of ${build_dir} failed (result=${result}):\n${out}\n${err}")
    endif()
endfunction()

# True if the generated tests install manifest installs test binaries.
function(manifest_installs_tests build_dir out_var)
    set(manifest_file "${build_dir}/tests/cmake_install.cmake")
    if(NOT EXISTS "${manifest_file}")
        message(FATAL_ERROR "missing generated manifest ${manifest_file}")
    endif()
    file(READ "${manifest_file}" manifest)
    string(FIND "${manifest}" "bg12_weak_public_key_test" idx)
    if(idx EQUAL -1)
        set(${out_var} OFF PARENT_SCOPE)
    else()
        set(${out_var} ON PARENT_SCOPE)
    endif()
endfunction()

function(check_case label build_dir installed_before expect_installed)
    manifest_installs_tests("${build_dir}" installed_after)
    if(NOT installed_after STREQUAL expect_installed)
        message(FATAL_ERROR
            "${label}: expected tests installed=${expect_installed} after "
            "reconfigure, got installed=${installed_after} "
            "(install_before=${installed_before})")
    endif()
    message(STATUS "${label}: PASS (tests installed=${installed_after})")
endfunction()

# 1. Default prefix: the reconfigure must not flip the guard.
set(default_build "${WORK_DIR}/default-build")
run_configure("${default_build}")
manifest_installs_tests("${default_build}" installed_first)
if(installed_first)
    message(FATAL_ERROR "default-prefix first configure unexpectedly installs tests")
endif()
run_configure("${default_build}")
check_case("default prefix, configured twice" "${default_build}" "${installed_first}" OFF)

# 2. Explicit prefix from the start: tests are installed.
set(explicit_build "${WORK_DIR}/explicit-build")
run_configure("${explicit_build}" -DCMAKE_INSTALL_PREFIX=${WORK_DIR}/explicit-prefix)
manifest_installs_tests("${explicit_build}" installed_explicit)
if(NOT installed_explicit)
    message(FATAL_ERROR "explicit-prefix configure unexpectedly skips tests")
endif()
message(STATUS "explicit prefix: PASS (tests installed=${installed_explicit})")

# 3. Default tree reconfigured with an explicit prefix: opt tests in.
run_configure("${default_build}" -DCMAKE_INSTALL_PREFIX=${WORK_DIR}/now-explicit)
check_case("default tree, then explicit prefix" "${default_build}" "${installed_first}" ON)

file(REMOVE_RECURSE "${WORK_DIR}")
message(STATUS "All install-prefix guard tests passed")
