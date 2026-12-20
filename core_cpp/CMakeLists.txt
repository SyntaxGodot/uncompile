cmake_minimum_required(VERSION 3.24)

project(uncompile_core LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# --------------------------------------------------
# Native core library
# --------------------------------------------------

add_library(uncompile_core STATIC
    src/binary_reader.cpp
    src/binary_detector.cpp
    src/pe_parser.cpp
    src/elf_parser.cpp
    src/string_extractor.cpp
    src/symbol_extractor.cpp
)

add_library(uncompile::core ALIAS uncompile_core)

target_include_directories(uncompile_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_compile_features(uncompile_core PUBLIC cxx_std_23)

set_target_properties(uncompile_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)

# --------------------------------------------------
# Compiler-specific settings
# --------------------------------------------------

if(MSVC)
    target_compile_options(uncompile_core PRIVATE
        /W4
        /permissive-
    )
else()
    target_compile_options(uncompile_core PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
    )
endif()

# --------------------------------------------------
# Python bindings
# --------------------------------------------------

if(UNCOMPILE_BUILD_PYTHON AND TARGET pybind11::module)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/bindings.cpp")
        pybind11_add_module(uncompile_native
            src/bindings.cpp
        )

        target_link_libraries(uncompile_native
            PRIVATE
                uncompile::core
        )

        target_compile_features(uncompile_native PRIVATE cxx_std_23)

        install(TARGETS uncompile_native
            LIBRARY DESTINATION .
            RUNTIME DESTINATION .
        )
    else()
        message(STATUS
            "Python bindings skipped: src/bindings.cpp does not exist yet."
        )
    endif()
endif()

# --------------------------------------------------
# Native tests
# --------------------------------------------------

if(UNCOMPILE_BUILD_TESTS)
    if(BUILD_TESTING)
        add_executable(uncompile_core_tests
            tests/core_tests.cpp
        )

        target_link_libraries(uncompile_core_tests
            PRIVATE
                uncompile::core
        )

        target_compile_features(uncompile_core_tests PRIVATE cxx_std_23)

        add_test(
            NAME uncompile_core_tests
            COMMAND uncompile_core_tests
        )
    endif()
endif()

# --------------------------------------------------
# Installation
# --------------------------------------------------

include(GNUInstallDirs)

install(TARGETS uncompile_core
    EXPORT uncompileCoreTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)

install(DIRECTORY include/uncompile
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)

install(EXPORT uncompileCoreTargets
    FILE uncompileCoreTargets.cmake
    NAMESPACE uncompile::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/uncompile"
)
