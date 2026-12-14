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
# This script drives the configure sequences that matter against scratch
# build trees and checks the generated tests/cmake_install.cmake:
#   1. default prefix, configured twice  -> tests NOT installed
#   2. explicit prefix from the start    -> tests installed
#   3. default tree reconfigured with an explicit prefix -> tests installed
#   4. default tree reconfigured with -DCMAKE_INSTALL_PREFIX=<same default>
#      -> tests NOT installed (known undetectable corner, see
#      tests/CMakeLists.txt; pinned so a CMake change is noticed here)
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
# Matches any bg12_<name>_test target name rather than one literal test,
# so renaming a single test file does not break this guard test.
function(manifest_installs_tests build_dir out_var)
    set(manifest_file "${build_dir}/tests/cmake_install.cmake")
    if(NOT EXISTS "${manifest_file}")
        message(FATAL_ERROR "missing generated manifest ${manifest_file}")
    endif()
    file(READ "${manifest_file}" manifest)
    string(REGEX MATCH "bg12_[a-z0-9_]+_test" matched "${manifest}")
    if(matched STREQUAL "")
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

# 4. Known undetectable corner (see tests/CMakeLists.txt): a default tree
# reconfigured with -DCMAKE_INSTALL_PREFIX set to the very same default
# value keeps the cached decision. Pin the accepted behavior so a future
# CMake change that makes it detectable fails loudly here. The default
# value is whatever the inner configure cached (read from its
# CMakeCache.txt, since this script process has no project of its own).
set(corner_build "${WORK_DIR}/corner-build")
run_configure("${corner_build}")
file(READ "${corner_build}/CMakeCache.txt" corner_cache)
# Parse line by line, anchored at line start: GNUInstallDirs also records
# _GNUInstallDirs_LAST_CMAKE_INSTALL_PREFIX, which an unanchored search
# for CMAKE_INSTALL_PREFIX would match first.
string(REPLACE "\n" ";" corner_lines "${corner_cache}")
set(corner_default "")
foreach(corner_line IN LISTS corner_lines)
    if(corner_line MATCHES "^CMAKE_INSTALL_PREFIX:")
        string(REGEX REPLACE "^CMAKE_INSTALL_PREFIX:[A-Z]+=" "" corner_default "${corner_line}")
    endif()
endforeach()
if(corner_default STREQUAL "")
    message(FATAL_ERROR "could not read default CMAKE_INSTALL_PREFIX from corner cache")
endif()
run_configure("${corner_build}" -DCMAKE_INSTALL_PREFIX=${corner_default})
check_case("default tree, then explicit same-as-default prefix" "${corner_build}" OFF OFF)

file(REMOVE_RECURSE "${WORK_DIR}")
message(STATUS "All install-prefix guard tests passed")
