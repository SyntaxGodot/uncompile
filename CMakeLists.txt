cmake_minimum_required(VERSION 3.20)

project(
    uncompile
    VERSION 0.1.0
    DESCRIPTION "AI-powered binary reverse engineering and C++20 reconstruction"
    LANGUAGES CXX
)

# ============================================================
# Project options
# ============================================================

option(UNCOMPILE_BUILD_PYTHON
    "Build the Python extension module"
    ON
)

option(UNCOMPILE_BUILD_TESTS
    "Build native and integration tests"
    ON
)

option(UNCOMPILE_FETCH_DEPENDENCIES
    "Download missing dependencies automatically"
    ON
)

option(UNCOMPILE_ENABLE_WARNINGS
    "Enable strict compiler warnings"
    ON
)

# ============================================================
# C++ standard
# ============================================================

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ============================================================
# Build directories
# ============================================================

include(GNUInstallDirs)

set(
    CMAKE_RUNTIME_OUTPUT_DIRECTORY
    "${CMAKE_BINARY_DIR}/bin"
)

set(
    CMAKE_LIBRARY_OUTPUT_DIRECTORY
    "${CMAKE_BINARY_DIR}/lib"
)

set(
    CMAKE_ARCHIVE_OUTPUT_DIRECTORY
    "${CMAKE_BINARY_DIR}/lib"
)

foreach(CONFIG DEBUG RELEASE RELWITHDEBINFO MINSIZEREL)
    set(
        CMAKE_RUNTIME_OUTPUT_DIRECTORY_${CONFIG}
        "${CMAKE_BINARY_DIR}/bin/${CONFIG}"
    )

    set(
        CMAKE_LIBRARY_OUTPUT_DIRECTORY_${CONFIG}
        "${CMAKE_BINARY_DIR}/lib/${CONFIG}"
    )

    set(
        CMAKE_ARCHIVE_OUTPUT_DIRECTORY_${CONFIG}
        "${CMAKE_BINARY_DIR}/lib/${CONFIG}"
    )
endforeach()

# ============================================================
# Compiler warnings
# ============================================================

if(UNCOMPILE_ENABLE_WARNINGS)

    if(MSVC)

        add_compile_options(
            /W4
            /permissive-
            /Zc:__cplusplus
        )

    elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")

        add_compile_options(
            -Wall
            -Wextra
            -Wpedantic
            -Wconversion
            -Wsign-conversion
            -Wshadow
        )

    endif()

endif()

# ============================================================
# Python integration
# ============================================================

if(UNCOMPILE_BUILD_PYTHON)

    find_package(
        Python3 3.11
        COMPONENTS Interpreter Development.Module
        REQUIRED
    )

    message(STATUS "Python executable: ${Python3_EXECUTABLE}")
    message(STATUS "Python version: ${Python3_VERSION}")

    # --------------------------------------------------------
    # pybind11 discovery
    # --------------------------------------------------------

    find_package(
        pybind11 CONFIG QUIET
    )

    if(NOT pybind11_FOUND)

        if(UNCOMPILE_FETCH_DEPENDENCIES)

            include(FetchContent)

            message(STATUS "Fetching pybind11...")

            FetchContent_Declare(
                pybind11
                GIT_REPOSITORY
                https://github.com/pybind/pybind11.git
                GIT_TAG v2.13.6
                GIT_SHALLOW TRUE
            )

            FetchContent_MakeAvailable(pybind11)

        else()

            message(FATAL_ERROR
                "pybind11 was not found. Install pybind11 or enable "
                "UNCOMPILE_FETCH_DEPENDENCIES."
            )

        endif()

    endif()

    message(STATUS "pybind11 integration enabled")

else()

    message(STATUS "Python extension disabled")

endif()

# ============================================================
# Native core
# ============================================================

add_subdirectory(core_cpp)

# ============================================================
# Testing infrastructure
# ============================================================

include(CTest)

if(UNCOMPILE_BUILD_TESTS AND BUILD_TESTING)

    enable_testing()

    message(STATUS "Native testing enabled")

endif()

# ============================================================
# Installation metadata
# ============================================================

install(
    DIRECTORY core_cpp/include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

# ============================================================
# Build summary
# ============================================================

message(STATUS "")
message(STATUS "==========================================")
message(STATUS "          UNCOMPILE BUILD SYSTEM")
message(STATUS "==========================================")
message(STATUS "Version:           ${PROJECT_VERSION}")
message(STATUS "C++ standard:      ${CMAKE_CXX_STANDARD}")
message(STATUS "Compiler:          ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "Compiler version:  ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "Build type:        ${CMAKE_BUILD_TYPE}")
message(STATUS "Python enabled:    ${UNCOMPILE_BUILD_PYTHON}")
message(STATUS "Tests enabled:     ${UNCOMPILE_BUILD_TESTS}")
message(STATUS "==========================================")
message(STATUS "")
