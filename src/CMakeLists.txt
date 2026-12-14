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

# INCLUDES DESTINATION adds the install include dir to the exported
# target, so no $<INSTALL_INTERFACE:...> entry is needed above.
install(TARGETS bg12_core
    EXPORT bg12_targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

# crypto_utils.h is deliberately NOT installed: it declares helpers in
# the global namespace (getRandomBytesFromDevice, secureClear, ...)
# meant for internal use. Tests include it via the build interface.
install(FILES
    bayer_groth_shuffle.h
    card_shuffle_protocol.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
