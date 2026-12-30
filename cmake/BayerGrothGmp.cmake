# Resolves GMP (including the gmpxx C++ bindings) into the PkgConfig::GMP
# target that bg12_core links against. Included both by the top-level build
# and by the installed BayerGrothShuffleConfig.cmake, so the resolution
# logic exists in exactly one place and cannot drift between build-time
# and consumer-time.

if(NOT TARGET PkgConfig::GMP)
    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(GMP QUIET IMPORTED_TARGET gmpxx gmp)
    endif()
endif()
if(NOT TARGET PkgConfig::GMP)
    message(STATUS "GMP: pkg-config modules gmpxx/gmp not found, using find_library fallback")
    find_path(GMP_INCLUDE_DIR gmpxx.h REQUIRED)
    find_library(GMPXX_LIBRARY NAMES gmpxx REQUIRED)
    find_library(GMP_LIBRARY NAMES gmp REQUIRED)
    # GLOBAL so the recreated target is visible even when a consumer calls
    # find_package(BayerGrothShuffle) from a subdirectory while the
    # exported target (included afterwards) references PkgConfig::GMP.
    add_library(PkgConfig::GMP INTERFACE IMPORTED GLOBAL)
    target_include_directories(PkgConfig::GMP INTERFACE ${GMP_INCLUDE_DIR})
    target_link_libraries(PkgConfig::GMP INTERFACE ${GMPXX_LIBRARY} ${GMP_LIBRARY})
endif()
