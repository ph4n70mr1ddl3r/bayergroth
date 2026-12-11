add_executable(bg12_card_shuffle main.cpp)

target_link_libraries(bg12_card_shuffle
    PRIVATE
        bg12_core
)

target_include_directories(bg12_card_shuffle PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})


install(TARGETS bg12_card_shuffle RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
