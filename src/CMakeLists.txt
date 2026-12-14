add_library(bg12_core
    bayer_groth_shuffle.h
    bayer_groth_shuffle.cpp
    card_shuffle_protocol.h
    card_shuffle_protocol.cpp
    crypto_utils.h
    crypto_utils.cpp
)

target_include_directories(bg12_core
    PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(bg12_core
    PUBLIC
        OpenSSL::Crypto
        PkgConfig::GMP
)

# The headers target C++17; state it on the exported target so consumers
# get the requirement without relying on the global CMAKE_CXX_STANDARD.
target_compile_features(bg12_core PUBLIC cxx_std_17)

set_target_properties(bg12_core PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    OUTPUT_NAME "bg12_core"
)

install(TARGETS bg12_core
    EXPORT bg12_targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

install(FILES
    bayer_groth_shuffle.h
    card_shuffle_protocol.h
    crypto_utils.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
