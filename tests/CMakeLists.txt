add_executable(bg12_test test_bg12.cpp)

target_link_libraries(bg12_test
    PRIVATE
        bg12_core
        OpenSSL::Crypto
)

target_include_directories(bg12_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

set_target_properties(bg12_test PROPERTIES
    OUTPUT_NAME "bg12_test"
)

add_test(NAME bg12_test COMMAND bg12_test)

add_executable(bg12_malformed_proof_test test_malformed_proof.cpp)

target_link_libraries(bg12_malformed_proof_test
    PRIVATE
        bg12_core
        OpenSSL::Crypto
)

target_include_directories(bg12_malformed_proof_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_test(NAME bg12_malformed_proof_test COMMAND bg12_malformed_proof_test)

add_executable(bg12_forged_shuffle_test test_forged_shuffle.cpp)

target_link_libraries(bg12_forged_shuffle_test
    PRIVATE
        bg12_core
        OpenSSL::Crypto
)

target_include_directories(bg12_forged_shuffle_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_test(NAME bg12_forged_shuffle_test COMMAND bg12_forged_shuffle_test)

install(TARGETS bg12_test bg12_malformed_proof_test bg12_forged_shuffle_test RUNTIME DESTINATION bin)
