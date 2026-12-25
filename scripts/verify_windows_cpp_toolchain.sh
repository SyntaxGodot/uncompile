#!/usr/bin/env bash
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

FAILED=0

check_tool() {
    if command -v "$1" >/dev/null 2>&1; then
        echo "[OK] $1: $(command -v "$1")"
    else
        echo "[MISSING] $1"
        FAILED=1
    fi
}

echo "======================================"
echo " UNCOMPILE WINDOWS TOOLCHAIN CHECK"
echo "======================================"

echo
echo "--- Environment ---"
uname -a
echo "PATH=$PATH"

echo
echo "--- Build tools ---"
check_tool g++
check_tool cmake
check_tool ninja

if ! command -v g++ >/dev/null 2>&1; then
    echo "[FAILED] Install a supported C++ compiler first."
    exit 1
fi

CXX="$(command -v g++)"

echo
echo "--- Compiler version ---"
"$CXX" --version

echo
echo "--- C++20 standard library ---"

cat > "$TMP_DIR/cxx20.cpp" <<'CPP'
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <string>
#include <vector>

static_assert(__cplusplus >= 202002L);

int main() {
    std::vector<std::string> values;
    std::size_t count = values.size();
    return static_cast<int>(count);
}
CPP

if "$CXX" -std=c++20 -fsyntax-only "$TMP_DIR/cxx20.cpp"; then
    echo "[OK] C++20 standard headers resolve."
else
    echo "[FAILED] C++20 standard library check."
    FAILED=1
fi

echo
echo "--- GoogleTest headers ---"

cat > "$TMP_DIR/gtest.cpp" <<'CPP'
#include <gtest/gtest.h>

TEST(ToolchainCheck, GoogleTestAvailable) {
    EXPECT_TRUE(true);
}
CPP

if "$CXX" -std=c++20 -fsyntax-only "$TMP_DIR/gtest.cpp"; then
    echo "[OK] GoogleTest headers resolve."
else
    echo "[MISSING] GoogleTest headers or include configuration."
    FAILED=1
fi

echo
echo "--- CMake compiler detection ---"

if command -v cmake >/dev/null 2>&1; then
    cat > "$TMP_DIR/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(UncompileToolchainCheck LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_executable(toolchain_check cxx20.cpp)
CMAKE

    if cmake -S "$TMP_DIR" -B "$TMP_DIR/build" \
        -DCMAKE_CXX_COMPILER="$CXX" &&
       cmake --build "$TMP_DIR/build"; then
        echo "[OK] CMake compiler detection and build."
    else
        echo "[FAILED] CMake configuration or build."
        FAILED=1
    fi
else
    echo "[SKIPPED] CMake unavailable."
fi

echo
echo "======================================"

if [ "$FAILED" -eq 0 ]; then
    echo "ALL TOOLCHAIN CHECKS PASSED"
else
    echo "TOOLCHAIN PROBLEMS DETECTED"
    exit 1
fi
