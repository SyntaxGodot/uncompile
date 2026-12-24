#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_DIR="$ROOT/core_cpp/tests"
CMAKE_FILE="$TEST_DIR/CMakeLists.txt"

cd "$ROOT"

[ -d "$TEST_DIR" ] || {
    echo "[FAILED] Missing test directory."
    exit 1
}

[ -f "$CMAKE_FILE" ] || {
    echo "[FAILED] Missing tests CMakeLists.txt."
    exit 1
}

FAILED=0
COUNT=0

echo "=== PE RESOURCE TEST NAMING AUDIT ==="

for TEST_FILE in "$TEST_DIR"/pe_resource_*_tests.cpp; do
    [ -f "$TEST_FILE" ] || continue

    COUNT=$((COUNT + 1))
    BASE="$(basename "$TEST_FILE" .cpp)"
    TARGET="uncompile_${BASE}"

    echo
    echo "File: $BASE"

    if grep -Eq 'TEST(_F|_P)?[[:space:]]*\(' "$TEST_FILE"; then
        echo "[OK] GoogleTest test declaration found"
    else
        echo "[WARNING] No GoogleTest declaration found"
    fi

    if grep -Fq "$TARGET" "$CMAKE_FILE"; then
        echo "[OK] CMake target found: $TARGET"
    else
        echo "[MISSING] CMake target: $TARGET"
        FAILED=1
    fi

    if grep -Fq "$BASE.cpp" "$CMAKE_FILE"; then
        echo "[OK] Source filename referenced in CMake"
    else
        echo "[MISSING] Source filename not referenced in CMake"
        FAILED=1
    fi

    if grep -q 'namespace uncompile::tests' "$TEST_FILE"; then
        echo "[OK] Test namespace follows project convention"
    else
        echo "[WARNING] Test namespace differs from project convention"
    fi
done

echo
echo "Test files inspected: $COUNT"

if [ "$COUNT" -eq 0 ]; then
    echo "[FAILED] No PE resource test files found."
    exit 1
fi

if [ "$FAILED" -ne 0 ]; then
    echo "[FAILED] Test naming or registration issues found."
    exit 1
fi

echo "[SUCCESS] PE resource test naming audit completed."
