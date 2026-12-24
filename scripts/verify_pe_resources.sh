#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${UNCOMPILE_BUILD_DIR:-$ROOT/build/pe-resource-verification}"
BUILD_TYPE="${CMAKE_BUILD_TYPE:-Debug}"

cd "$ROOT"

fail() {
    echo
    echo "[FAILED] $1" >&2
    exit 1
}

echo "=== PE RESOURCE VERIFICATION ==="
echo "Repository: $ROOT"
echo "Build directory: $BUILD_DIR"
echo "Build type: $BUILD_TYPE"

for tool in cmake ctest; do
    command -v "$tool" >/dev/null 2>&1 ||
        fail "Required tool '$tool' was not found in PATH."
done

if ! command -v ninja >/dev/null 2>&1 &&
   ! command -v make >/dev/null 2>&1; then
    echo "[WARNING] Neither Ninja nor Make was found."
    echo "CMake may still select another available generator."
fi

[ -f CMakeLists.txt ] ||
    fail "Root CMakeLists.txt is missing."

[ -f core_cpp/CMakeLists.txt ] ||
    fail "core_cpp/CMakeLists.txt is missing."

[ -f core_cpp/tests/CMakeLists.txt ] ||
    fail "core_cpp/tests/CMakeLists.txt is missing."

echo
echo "--- Configure ---"
cmake -S . -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
    -DBUILD_TESTING=ON ||
    fail "CMake configuration failed."

echo
echo "--- Build ---"
cmake --build "$BUILD_DIR" --parallel "${BUILD_JOBS:-2}" ||
    fail "Native build failed."

echo
echo "--- Run PE resource tests ---"
ctest --test-dir "$BUILD_DIR" \
    --output-on-failure \
    -R 'pe_resource' ||
    fail "One or more PE resource tests failed."

echo
echo "[SUCCESS] PE resource verification completed."
