#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT/build-pe-imports"

cd "$ROOT"

for tool in cmake; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool is not installed or is not on PATH."
        exit 2
    fi
done

echo "===== Compiler availability ====="

if command -v clang++ >/dev/null 2>&1; then
    clang++ --version | head -n 1
elif command -v g++ >/dev/null 2>&1; then
    g++ --version | head -n 1
elif command -v cl >/dev/null 2>&1; then
    echo "MSVC compiler detected."
else
    echo "ERROR: No supported C++ compiler found."
    echo "Install a C++23-capable compiler and configure its environment."
    exit 2
fi

echo
echo "===== Configure ====="

cmake -S "$ROOT" -B "$BUILD_DIR" \
    -DUNCOMPILE_BUILD_PYTHON=OFF \
    -DUNCOMPILE_FETCH_DEPENDENCIES=OFF \
    -DUNCOMPILE_BUILD_TESTS=ON

echo
echo "===== Build PE import tests ====="

cmake --build "$BUILD_DIR" \
    --target uncompile_pe_imports_tests \
    --parallel 1

echo
echo "===== Run PE import tests ====="

ctest --test-dir "$BUILD_DIR" \
    -R '^uncompile_pe_imports_tests$' \
    --output-on-failure

echo
echo "PE import test run completed successfully."
