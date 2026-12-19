cmake_minimum_required(VERSION 3.24)

project(uncompile
    VERSION 0.1.0
    DESCRIPTION "Open-source AI-assisted binary reverse engineering framework"
    LANGUAGES CXX
)

# --------------------------------------------------
# Project configuration
# --------------------------------------------------

option(UNCOMPILE_BUILD_PYTHON
    "Build Python bindings"
    ON
)

option(UNCOMPILE_BUILD_TESTS
    "Build native tests"
    ON
)

option(UNCOMPILE_FETCH_DEPENDENCIES
    "Fetch missing third-party dependencies"
    ON
)

option(UNCOMPILE_ENABLE_WARNINGS
    "Enable strict compiler warnings"
    ON
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
include(CTest)

# --------------------------------------------------
# Compiler warnings
# --------------------------------------------------

if(UNCOMPILE_ENABLE_WARNINGS)
    if(MSVC)
        add_compile_options(/W4 /permissive-)
    else()
        add_compile_options(
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
            -Wnon-virtual-dtor
        )
    endif()
endif()

# --------------------------------------------------
# Python and pybind11
# --------------------------------------------------

if(UNCOMPILE_BUILD_PYTHON)
    find_package(
        Python3 3.11
        COMPONENTS Interpreter Development.Module
        REQUIRED
    )

    find_package(pybind11 CONFIG QUIET)

    if(NOT pybind11_FOUND AND UNCOMPILE_FETCH_DEPENDENCIES)
        include(FetchContent)

        set(FETCHCONTENT_UPDATES_DISCONNECTED ON)

        FetchContent_Declare(
            pybind11
            GIT_REPOSITORY https://github.com/pybind/pybind11.git
            GIT_TAG v2.13.6
            GIT_SHALLOW TRUE
        )

        FetchContent_MakeAvailable(pybind11)
    elseif(NOT pybind11_FOUND)
        message(WARNING
            "pybind11 was not found. Python bindings will be disabled."
        )
        set(UNCOMPILE_BUILD_PYTHON OFF)
    endif()
endif()

# --------------------------------------------------
# Native C++ core
# --------------------------------------------------

add_subdirectory(core_cpp)

# --------------------------------------------------
# Testing
# --------------------------------------------------

if(UNCOMPILE_BUILD_TESTS)
    enable_testing()
endif()

# --------------------------------------------------
# Build summary
# --------------------------------------------------

message(STATUS "----------------------------------------")
message(STATUS "uncompile configuration")
message(STATUS "Version: ${PROJECT_VERSION}")
message(STATUS "C++ standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Python bindings: ${UNCOMPILE_BUILD_PYTHON}")
message(STATUS "Native tests: ${UNCOMPILE_BUILD_TESTS}")
message(STATUS "Dependency fetching: ${UNCOMPILE_FETCH_DEPENDENCIES}")
message(STATUS "----------------------------------------")
