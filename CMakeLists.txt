# 3.18: find_path/find_library(.. REQUIRED ..) used for the GMP fallback
# below (and mirrored in the package config) were added in 3.18.
cmake_minimum_required(VERSION 3.18)
project(BayerGrothShuffle VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(BG12_ENABLE_WARNINGS "Enable -Wall -Wextra -Wpedantic for this project" ON)
if(BG12_ENABLE_WARNINGS AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Off by default for end users; CI turns it on for the GCC job so a new
# warning fails that job instead of rotting silently (warnings are still
# printed in every configuration). The option applies to both GCC and Clang,
# but the clang CI job does not enable it: that job's compiler is unpinned,
# and a future clang release adding a new warning category would break CI on
# an unrelated change.
option(BG12_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
if(BG12_WARNINGS_AS_ERRORS AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Werror)
endif()

# Crypto component only: bg12_core links OpenSSL::Crypto (see src/), and
# the installed package config requests the same component, so build-time
# and consumer-time OpenSSL requirements cannot drift.
find_package(OpenSSL REQUIRED COMPONENTS Crypto)

# Resolve GMP into the PkgConfig::GMP target. The logic lives in
# cmake/BayerGrothGmp.cmake and is shared verbatim with the installed
# package config, so build-time and consumer-time resolution cannot drift.
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/BayerGrothGmp.cmake)

include(CTest)
# GNUInstallDirs must be included before src/ and apps/ use
# CMAKE_INSTALL_LIBDIR / CMAKE_INSTALL_BINDIR in their install rules.
include(GNUInstallDirs)

add_subdirectory(src)
add_subdirectory(apps)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()

install(EXPORT bg12_targets
    FILE BayerGrothShuffleTargets.cmake
    NAMESPACE BayerGroth::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BayerGrothShuffle
)

include(CMakePackageConfigHelpers)
configure_package_config_file(
    cmake/BayerGrothShuffleConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/BayerGrothShuffleConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BayerGrothShuffle
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/BayerGrothShuffleConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/BayerGrothShuffleConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/BayerGrothShuffleConfigVersion.cmake
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/BayerGrothGmp.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BayerGrothShuffle
)

message(STATUS "=== Bayer-Groth 2012 Shuffle Protocol ===")
message(STATUS "  C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  OpenSSL: ${OPENSSL_VERSION}")
