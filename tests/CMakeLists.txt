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

add_executable(bg12_rebalanced_ciphertexts_test test_rebalanced_ciphertexts.cpp)

target_link_libraries(bg12_rebalanced_ciphertexts_test
    PRIVATE
        bg12_core
        OpenSSL::Crypto
)

target_include_directories(bg12_rebalanced_ciphertexts_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_test(NAME bg12_rebalanced_ciphertexts_test COMMAND bg12_rebalanced_ciphertexts_test)

add_executable(bg12_proof_binding_test test_proof_binding.cpp)

target_link_libraries(bg12_proof_binding_test
    PRIVATE
        bg12_core
        OpenSSL::Crypto
)

target_include_directories(bg12_proof_binding_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_test(NAME bg12_proof_binding_test COMMAND bg12_proof_binding_test)

add_executable(bg12_two_player_protocol_test test_two_player_protocol.cpp)

target_link_libraries(bg12_two_player_protocol_test
    PRIVATE
        bg12_core
        OpenSSL::Crypto
)

target_include_directories(bg12_two_player_protocol_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

add_test(NAME bg12_two_player_protocol_test COMMAND bg12_two_player_protocol_test)



add_executable(bg12_getsecurerandom_test test_getsecurerandom.cpp)
target_link_libraries(bg12_getsecurerandom_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_getsecurerandom_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_getsecurerandom_test COMMAND bg12_getsecurerandom_test)

add_executable(bg12_secure_random_uniformity_test test_secure_random_uniformity.cpp)
target_link_libraries(bg12_secure_random_uniformity_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_secure_random_uniformity_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_secure_random_uniformity_test COMMAND bg12_secure_random_uniformity_test)

add_executable(bg12_z6_bug_test test_z6_bug.cpp)
target_link_libraries(bg12_z6_bug_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_z6_bug_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_z6_bug_test COMMAND bg12_z6_bug_test)

add_executable(bg12_constant_time_equals_sign_test test_constant_time_equals_sign.cpp)
target_link_libraries(bg12_constant_time_equals_sign_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_constant_time_equals_sign_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_constant_time_equals_sign_test COMMAND bg12_constant_time_equals_sign_test)

add_executable(bg12_empty_proof_test test_empty_proof.cpp)
target_link_libraries(bg12_empty_proof_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_empty_proof_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_empty_proof_test COMMAND bg12_empty_proof_test)

add_executable(bg12_reencrypt_validation_test test_reencrypt_validation.cpp)
target_link_libraries(bg12_reencrypt_validation_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_reencrypt_validation_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_reencrypt_validation_test COMMAND bg12_reencrypt_validation_test)

add_executable(bg12_cooperative_reveal_bounds_test test_cooperative_reveal_bounds.cpp)
target_link_libraries(bg12_cooperative_reveal_bounds_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_cooperative_reveal_bounds_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_cooperative_reveal_bounds_test COMMAND bg12_cooperative_reveal_bounds_test)

add_executable(bg12_constant_time_equals_bytes_test test_constant_time_equals_bytes.cpp)
target_link_libraries(bg12_constant_time_equals_bytes_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_constant_time_equals_bytes_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_constant_time_equals_bytes_test COMMAND bg12_constant_time_equals_bytes_test)

add_executable(bg12_player2_shuffle_binding_test test_player2_shuffle_binding.cpp)
target_link_libraries(bg12_player2_shuffle_binding_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_player2_shuffle_binding_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_player2_shuffle_binding_test COMMAND bg12_player2_shuffle_binding_test)

add_executable(bg12_z8_bug_test test_z8_bug.cpp)
target_link_libraries(bg12_z8_bug_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_z8_bug_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_z8_bug_test COMMAND bg12_z8_bug_test)

add_executable(bg12_ab_response_binding_test test_ab_response_binding.cpp)
target_link_libraries(bg12_ab_response_binding_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_ab_response_binding_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_ab_response_binding_test COMMAND bg12_ab_response_binding_test)

add_executable(bg12_challenge_binding_test test_challenge_binding.cpp)
target_link_libraries(bg12_challenge_binding_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_challenge_binding_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_challenge_binding_test COMMAND bg12_challenge_binding_test)

add_executable(bg12_mod_arithmetic_canonical_test test_mod_arithmetic_canonical.cpp)
target_link_libraries(bg12_mod_arithmetic_canonical_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_mod_arithmetic_canonical_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_mod_arithmetic_canonical_test COMMAND bg12_mod_arithmetic_canonical_test)

add_executable(bg12_proof_reuse_test test_proof_reuse.cpp)
target_link_libraries(bg12_proof_reuse_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_proof_reuse_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_proof_reuse_test COMMAND bg12_proof_reuse_test)

add_executable(bg12_mod_degenerate_modulus_test test_mod_degenerate_modulus.cpp)
target_link_libraries(bg12_mod_degenerate_modulus_test PRIVATE bg12_core OpenSSL::Crypto)
target_include_directories(bg12_mod_degenerate_modulus_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
add_test(NAME bg12_mod_degenerate_modulus_test COMMAND bg12_mod_degenerate_modulus_test)

install(TARGETS bg12_test bg12_malformed_proof_test bg12_forged_shuffle_test bg12_rebalanced_ciphertexts_test bg12_proof_binding_test bg12_two_player_protocol_test bg12_getsecurerandom_test bg12_secure_random_uniformity_test bg12_z6_bug_test bg12_constant_time_equals_sign_test bg12_empty_proof_test bg12_reencrypt_validation_test bg12_cooperative_reveal_bounds_test bg12_constant_time_equals_bytes_test bg12_player2_shuffle_binding_test bg12_challenge_binding_test bg12_mod_arithmetic_canonical_test bg12_proof_reuse_test bg12_mod_degenerate_modulus_test RUNTIME DESTINATION bin)