include(CTest)

if(NOT BUILD_TESTING)
    return()
endif()

find_package(GTest QUIET)

if(NOT GTest_FOUND)
    message(STATUS "GoogleTest unavailable; native tests are skipped.")
    return()
endif()

function(uncompile_add_test target)
    cmake_parse_arguments(
        TEST
        ""
        ""
        "SOURCES;LIBRARIES"
        ${ARGN}
    )

    if(NOT TEST_SOURCES)
        message(FATAL_ERROR "No test sources provided for ${target}")
    endif()

    add_executable(${target} ${TEST_SOURCES})

    target_link_libraries(${target}
        PRIVATE
            GTest::gtest_main
            ${TEST_LIBRARIES}
    )

    include(GoogleTest)
    gtest_discover_tests(${target})
endfunction()

uncompile_add_test(uncompile_pe_resource_pipeline_tests
    SOURCES
        pe_resource_pipeline_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_rva_mapper_tests
    SOURCES
        pe_rva_mapper_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_json_tests
    SOURCES
        pe_resource_json_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_statistics_tests
    SOURCES
        pe_resource_statistics_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_filter_tests
    SOURCES
        pe_resource_filter_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_report_tests
    SOURCES
        pe_resource_report_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_validator_tests
    SOURCES
        pe_resource_validator_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_extractor_tests
    SOURCES
        pe_resource_extractor_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_reader_tests
    SOURCES
        pe_resource_reader_tests.cpp
    LIBRARIES
        uncompile_core
)

uncompile_add_test(uncompile_pe_resource_index_tests
    SOURCES
        pe_resource_index_tests.cpp
    LIBRARIES
        uncompile_core
)
