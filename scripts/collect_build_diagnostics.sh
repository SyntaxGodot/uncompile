#!/usr/bin/env bash
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

section() {
    echo
    echo "=========================================="
    echo "$1"
    echo "=========================================="
}

show_file() {
    if [ -f "$1" ]; then
        echo
        echo "--- $1 ---"
        sed -n '1,260p' "$1"
    else
        echo "[MISSING] $1"
    fi
}

section "ENVIRONMENT"
uname -a
echo "PATH=$PATH"

section "AVAILABLE COMPILERS"
for TOOL in g++ clang++ c++ cl cmake ninja make; do
    if command -v "$TOOL" >/dev/null 2>&1; then
        echo "$TOOL: $(command -v "$TOOL")"
    else
        echo "$TOOL: unavailable"
    fi
done

section "COMPILER INFORMATION"
if command -v g++ >/dev/null 2>&1; then
    g++ --version
elif command -v clang++ >/dev/null 2>&1; then
    clang++ --version
elif command -v cl >/dev/null 2>&1; then
    cl
fi

section "ROOT CMAKE"
show_file CMakeLists.txt

section "CORE CMAKE"
show_file core_cpp/CMakeLists.txt

section "TEST CMAKE"
show_file core_cpp/tests/CMakeLists.txt

section "GOOGLETEST CONFIGURATION"
grep -R -n -E 'FetchContent|find_package.*GTest|GTest::|gtest_discover_tests|BUILD_TESTING' \
    CMakeLists.txt core_cpp 2>/dev/null || true

section "C++ STANDARD CONFIGURATION"
grep -R -n -E 'CXX_STANDARD|std=c\+\+|cxx_std_' \
    CMakeLists.txt core_cpp 2>/dev/null || true

section "EXISTING BUILD CACHE"
for CACHE in build/CMakeCache.txt core_cpp/build/CMakeCache.txt; do
    if [ -f "$CACHE" ]; then
        echo "--- $CACHE ---"
        grep -E 'CMAKE_CXX_COMPILER:|CMAKE_GENERATOR:|GTest|BUILD_TESTING' "$CACHE" || true
    fi
done

section "GIT STATUS"
git status --short

section "DIAGNOSTICS COMPLETE"
