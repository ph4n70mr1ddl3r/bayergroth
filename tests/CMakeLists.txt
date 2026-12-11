# Every tests/test_*.cpp is built as bg12_<name>_test and registered with CTest.
file(GLOB BG12_TEST_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/test_*.cpp")

set(BG12_TEST_TARGETS)
foreach(test_source IN LISTS BG12_TEST_SOURCES)
    get_filename_component(test_name "${test_source}" NAME_WE)
    string(REGEX REPLACE "^test_bg12$" "bg12" test_target "${test_name}")
    string(REGEX REPLACE "^test_" "bg12_" test_target "${test_target}")
    string(APPEND test_target "_test")

    add_executable(${test_target} "${test_source}")
    target_link_libraries(${test_target} PRIVATE bg12_core)
    add_test(NAME ${test_target} COMMAND ${test_target})
    list(APPEND BG12_TEST_TARGETS ${test_target})
endforeach()

install(TARGETS ${BG12_TEST_TARGETS} RUNTIME DESTINATION bin)
