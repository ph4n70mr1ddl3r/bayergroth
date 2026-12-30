# Every tests/test_*.cpp is built as a bg12_*_test target and registered with
# CTest (test_bg12.cpp becomes bg12_test).
file(GLOB BG12_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/test_*.cpp")

set(BG12_TEST_TARGETS)
foreach(test_source IN LISTS BG12_TEST_SOURCES)
    get_filename_component(test_name "${test_source}" NAME_WE)
    string(REGEX REPLACE "^test_bg12$" "bg12" test_target "${test_name}")
    string(REGEX REPLACE "^test_" "bg12_" test_target "${test_target}")
    string(APPEND test_target "_test")

    add_executable(${test_target} "${test_source}")
    target_link_libraries(${test_target} PRIVATE bg12_core)
    # tests/test_support.h (shared check()/throwsAs() helpers) lives beside
    # the test sources; the glob above picks up only .cpp files, so the
    # header is never treated as a test of its own.
    target_include_directories(${test_target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME ${test_target} COMMAND ${test_target})
    set_tests_properties(${test_target} PROPERTIES TIMEOUT 180)
    list(APPEND BG12_TEST_TARGETS ${test_target})
endforeach()

# Only install tests when the user picked an install prefix explicitly;
# otherwise `cmake --install` would dump test binaries into /usr/local.
#
# CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT is only set during the
# configure run that creates the cache entry, so keying off it directly
# made this guard flip on every reconfigure: a plain second
# `cmake -S . -B build` (or the automatic reconfigure when a CMakeLists
# changes) after a default-prefix configure cleared the variable, and the
# test binaries silently joined the install. Persist the decision instead,
# revisiting it only when the prefix value itself changes (which on a
# reconfigure means -DCMAKE_INSTALL_PREFIX was explicitly set this run).
#
# Known corner (undetectable in CMake): reconfiguring a default-prefix
# tree with `-DCMAKE_INSTALL_PREFIX=<the same default value>` keeps the
# cached decision (tests stay out), because no CMake variable distinguishes
# that run from a no-`-D` reconfigure (verified empirically: the marker is
# unset, the cache type is PATH, and the value is identical in both runs).
# The guard test covers this accepted behavior as sequence 4.
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
    set(BG12_TEST_INSTALL_PREFIX_DEFAULT ON)
elseif(DEFINED CACHE{BG12_TEST_INSTALL_PREFIX} AND
       CMAKE_INSTALL_PREFIX STREQUAL BG12_TEST_INSTALL_PREFIX)
    set(BG12_TEST_INSTALL_PREFIX_DEFAULT ${BG12_TEST_INSTALL_PREFIX_DEFAULT_CACHED})
else()
    set(BG12_TEST_INSTALL_PREFIX_DEFAULT OFF)
endif()
set(BG12_TEST_INSTALL_PREFIX ${CMAKE_INSTALL_PREFIX}
    CACHE INTERNAL "Install prefix as of the last configure" FORCE)
set(BG12_TEST_INSTALL_PREFIX_DEFAULT_CACHED ${BG12_TEST_INSTALL_PREFIX_DEFAULT}
    CACHE INTERNAL "Whether the install prefix was left at its default" FORCE)

if(BG12_TEST_INSTALL_PREFIX_DEFAULT)
    message(STATUS "Skipping test install (default install prefix); "
                   "pass -DCMAKE_INSTALL_PREFIX=<dir> to include tests")
else()
    install(TARGETS ${BG12_TEST_TARGETS} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# Regression test for the guard above: configure a scratch build tree with
# the default prefix twice (the reconfigure is the trigger) and with an
# explicit prefix, and check the generated tests/cmake_install.cmake.
# Forward the already-located dependency paths so the inner configures
# resolve OpenSSL/GMP exactly as this build did (they may live outside the
# default search paths; on a stock system these variables are simply the
# system locations and forwarding them is a no-op in effect).
set(BG12_GUARD_FORWARD_ARGS)
foreach(BG12_GUARD_VAR IN ITEMS
        OPENSSL_CRYPTO_LIBRARY OPENSSL_INCLUDE_DIR
        GMP_INCLUDE_DIR GMPXX_LIBRARY GMP_LIBRARY PKG_CONFIG_EXECUTABLE)
    if(DEFINED ${BG12_GUARD_VAR} AND NOT "${${BG12_GUARD_VAR}}" STREQUAL "")
        list(APPEND BG12_GUARD_FORWARD_ARGS -D${BG12_GUARD_VAR}=${${BG12_GUARD_VAR}})
    endif()
endforeach()
add_test(
    NAME bg12_install_prefix_guard_test
    COMMAND ${CMAKE_COMMAND}
        ${BG12_GUARD_FORWARD_ARGS}
        -DSOURCE_DIR=${PROJECT_SOURCE_DIR}
        -DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/install_prefix_guard_work
        -P ${CMAKE_CURRENT_SOURCE_DIR}/test_install_prefix_guard.cmake
)
set_tests_properties(bg12_install_prefix_guard_test PROPERTIES TIMEOUT 300)
