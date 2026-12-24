add_library(uncompile_core STATIC
    src/binary_reader.cpp
    src/binary_detector.cpp
    src/pe_parser.cpp
    src/elf_parser.cpp
    src/string_extractor.cpp
    src/symbol_extractor.cpp

    # PE resource analysis pipeline
    src/pe_resource_validator.cpp
    src/pe_resource_report.cpp
    src/pe_resource_json.cpp
    src/pe_resource_statistics.cpp
    src/pe_resource_filter.cpp
    src/pe_resource_pipeline.cpp
)

target_compile_features(uncompile_core PUBLIC cxx_std_23)

target_include_directories(uncompile_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

set_target_properties(uncompile_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)

if(UNCOMPILE_ENABLE_WARNINGS)
    if(MSVC)
        target_compile_options(uncompile_core PRIVATE /W4 /permissive-)
    else()
        target_compile_options(uncompile_core PRIVATE
            -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
        )
    endif()
endif()

if(UNCOMPILE_BUILD_PYTHON AND pybind11_FOUND)
    pybind11_add_module(uncompile_native MODULE
        src/bindings.cpp
        src/bindings_core.cpp
        src/bindings_format.cpp
        src/bindings_binary_reader.cpp
        src/bindings_binary_detector.cpp
        src/bindings_string_extractor.cpp
        src/bindings_symbol_extractor.cpp
    )

    target_link_libraries(uncompile_native PRIVATE uncompile_core)

    target_include_directories(uncompile_native PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
    )

    target_compile_features(uncompile_native PRIVATE cxx_std_23)

    install(TARGETS uncompile_native
        LIBRARY DESTINATION .
        RUNTIME DESTINATION .
    )
endif()

if(UNCOMPILE_BUILD_TESTS AND BUILD_TESTING)
    add_executable(uncompile_core_tests
        tests/core_tests.cpp
    )

    target_link_libraries(uncompile_core_tests PRIVATE uncompile_core)
    target_compile_features(uncompile_core_tests PRIVATE cxx_std_23)

    add_test(NAME uncompile_core_tests COMMAND uncompile_core_tests)
endif()

include(GNUInstallDirs)

install(TARGETS uncompile_core
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)

install(DIRECTORY include/
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)

# Optional PE resource pipeline tests.
include(CTest)

if(BUILD_TESTING)
    find_package(GTest QUIET)

    if(GTest_FOUND)
        add_executable(uncompile_pe_resource_pipeline_tests
            tests/pe_resource_pipeline_tests.cpp
        )

        target_link_libraries(uncompile_pe_resource_pipeline_tests
            PRIVATE
                uncompile_core
                GTest::gtest_main
        )

        include(GoogleTest)
        gtest_discover_tests(uncompile_pe_resource_pipeline_tests)
    else()
        message(STATUS
            "GoogleTest not found; PE resource pipeline tests are disabled.")
    endif()
endif()
