# ============================================================
# UNCOMPILE - Native C++20 Core
# ============================================================

set(UNCOMPILE_CORE_SOURCES
    src/binary_reader.cpp
    src/pe_parser.cpp
    src/elf_parser.cpp
    src/string_extractor.cpp
    src/symbol_extractor.cpp
)

add_library(
    uncompile_core
    STATIC
    ${UNCOMPILE_CORE_SOURCES}
)

add_library(
    uncompile::core
    ALIAS uncompile_core
)

target_include_directories(
    uncompile_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_compile_features(
    uncompile_core
    PUBLIC
        cxx_std_20
)

set_target_properties(
    uncompile_core
    PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED YES
        CXX_EXTENSIONS NO
        POSITION_INDEPENDENT_CODE ON
)

# ============================================================
# Platform definitions
# ============================================================

if(WIN32)
    target_compile_definitions(
        uncompile_core
        PUBLIC
            UNCOMPILE_PLATFORM_WINDOWS=1
    )
elseif(APPLE)
    target_compile_definitions(
        uncompile_core
        PUBLIC
            UNCOMPILE_PLATFORM_MACOS=1
    )
elseif(UNIX)
    target_compile_definitions(
        uncompile_core
        PUBLIC
            UNCOMPILE_PLATFORM_LINUX=1
    )
endif()

# ============================================================
# Python extension module
# ============================================================

if(UNCOMPILE_BUILD_PYTHON)

    pybind11_add_module(
        uncompile_native
        MODULE
        src/bindings.cpp
    )

    target_link_libraries(
        uncompile_native
        PRIVATE
            uncompile::core
    )

    target_compile_features(
        uncompile_native
        PRIVATE
            cxx_std_20
    )

    set_target_properties(
        uncompile_native
        PROPERTIES
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED YES
            CXX_EXTENSIONS NO
    )

    install(
        TARGETS uncompile_native
        LIBRARY DESTINATION uncompile
        RUNTIME DESTINATION uncompile
    )

endif()

# ============================================================
# Native tests
# ============================================================

if(UNCOMPILE_BUILD_TESTS AND BUILD_TESTING)

    add_executable(
        uncompile_core_tests
        tests/core_tests.cpp
    )

    target_link_libraries(
        uncompile_core_tests
        PRIVATE
            uncompile::core
    )

    target_compile_features(
        uncompile_core_tests
        PRIVATE
            cxx_std_20
    )

    add_test(
        NAME uncompile_core_tests
        COMMAND uncompile_core_tests
    )

endif()

# ============================================================
# Installation
# ============================================================

install(
    TARGETS uncompile_core
    EXPORT uncompileCoreTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)

install(
    DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

message(STATUS "UNCOMPILE native core configured")
