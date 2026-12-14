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

find_package(OpenSSL REQUIRED)

# Prefer pkg-config for GMP (it locates the right libraries/flags), but fall
# back to find_path/find_library so the build also works on systems without
# a .pc file for GMP. Both paths expose the same PkgConfig::GMP target name.
find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(GMP QUIET IMPORTED_TARGET gmpxx gmp)
endif()
if(NOT TARGET PkgConfig::GMP)
    find_path(GMP_INCLUDE_DIR gmpxx.h REQUIRED)
    find_library(GMPXX_LIBRARY NAMES gmpxx REQUIRED)
    find_library(GMP_LIBRARY NAMES gmp REQUIRED)
    add_library(PkgConfig::GMP INTERFACE IMPORTED)
    target_include_directories(PkgConfig::GMP INTERFACE ${GMP_INCLUDE_DIR})
    target_link_libraries(PkgConfig::GMP INTERFACE ${GMPXX_LIBRARY} ${GMP_LIBRARY})
endif()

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
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/BayerGrothShuffle
)

message(STATUS "=== Bayer-Groth 2012 Shuffle Protocol ===")
message(STATUS "  C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  OpenSSL: ${OPENSSL_VERSION}")
