#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_CMAKE="$ROOT/core_cpp/CMakeLists.txt"
TEST_CMAKE="$ROOT/core_cpp/tests/CMakeLists.txt"

cd "$ROOT"

[ -f "$CORE_CMAKE" ] || {
    echo "[FAILED] Missing core_cpp/CMakeLists.txt"
    exit 1
}

[ -f "$TEST_CMAKE" ] || {
    echo "[FAILED] Missing core_cpp/tests/CMakeLists.txt"
    exit 1
}

SOURCES=(
    pe_rva_mapper.cpp
    pe_resource_data.cpp
    pe_resource_tree.cpp
    pe_resource_extractor.cpp
    pe_resource_reader.cpp
    pe_resource_index.cpp
    pe_resource_validator.cpp
    pe_resource_report.cpp
    pe_resource_json.cpp
    pe_resource_statistics.cpp
    pe_resource_filter.cpp
    pe_resource_pipeline.cpp
)

TESTS=(
    pe_resource_pipeline_tests.cpp
    pe_resource_data_tests.cpp
    pe_resource_tree_tests.cpp
    pe_rva_mapper_tests.cpp
    pe_resource_json_tests.cpp
    pe_resource_statistics_tests.cpp
    pe_resource_filter_tests.cpp
    pe_resource_report_tests.cpp
    pe_resource_validator_tests.cpp
    pe_resource_extractor_tests.cpp
    pe_resource_reader_tests.cpp
    pe_resource_index_tests.cpp
)

FAILED=0

echo "=== PE RESOURCE CMAKE CONSISTENCY ==="

echo
echo "--- Source registrations ---"
for SOURCE in "${SOURCES[@]}"; do
    SOURCE_PATH="core_cpp/src/$SOURCE"
    COUNT="$(grep -F -o "$SOURCE" "$CORE_CMAKE" | wc -l | tr -d ' ')"

    if [ ! -f "$SOURCE_PATH" ]; then
        echo "[MISSING FILE] $SOURCE_PATH"
        FAILED=1
    elif [ "$COUNT" -eq 1 ]; then
        echo "[OK] $SOURCE"
    elif [ "$COUNT" -eq 0 ]; then
        echo "[UNREGISTERED] $SOURCE"
        FAILED=1
    else
        echo "[DUPLICATE] $SOURCE ($COUNT references)"
        FAILED=1
    fi
done

echo
echo "--- Test registrations ---"
for TEST in "${TESTS[@]}"; do
    TEST_PATH="core_cpp/tests/$TEST"
    TARGET="uncompile_${TEST%.cpp}"
    COUNT="$(grep -F -o "$TARGET" "$TEST_CMAKE" | wc -l | tr -d ' ')"

    if [ ! -f "$TEST_PATH" ]; then
        echo "[MISSING FILE] $TEST_PATH"
        FAILED=1
    elif [ "$COUNT" -eq 1 ]; then
        echo "[OK] $TARGET"
    elif [ "$COUNT" -eq 0 ]; then
        echo "[UNREGISTERED] $TARGET"
        FAILED=1
    else
        echo "[DUPLICATE] $TARGET ($COUNT references)"
        FAILED=1
    fi
done

echo
echo "--- Test subdirectory registration ---"
if grep -Eq 'add_subdirectory[[:space:]]*\([[:space:]]*tests[[:space:]]*\)' "$CORE_CMAKE"; then
    echo "[OK] tests subdirectory is registered"
else
    echo "[UNREGISTERED] add_subdirectory(tests)"
    FAILED=1
fi

echo
if [ "$FAILED" -ne 0 ]; then
    echo "[FAILED] CMake consistency issues found."
    exit 1
fi

echo "[SUCCESS] All checked files have exactly one expected registration."
