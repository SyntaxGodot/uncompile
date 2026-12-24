#!/usr/bin/env bash
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1

echo "=== UNCOMPILE PE RESOURCE AUDIT ==="

INCLUDE_DIR="core_cpp/include/uncompile"
SOURCE_DIR="core_cpp/src"
TEST_DIR="core_cpp/tests"

HEADERS=(
  pe_rva_mapper
  pe_resource_data
  pe_resource_tree
  pe_resource_extractor
  pe_resource_reader
  pe_resource_index
  pe_resource_validator
  pe_resource_report
  pe_resource_json
  pe_resource_statistics
  pe_resource_filter
  pe_resource_pipeline
)

SOURCES=(
  pe_rva_mapper
  pe_resource_data
  pe_resource_tree
  pe_resource_extractor
  pe_resource_reader
  pe_resource_index
  pe_resource_validator
  pe_resource_report
  pe_resource_json
  pe_resource_statistics
  pe_resource_filter
  pe_resource_pipeline
)

TESTS=(
  pe_resource_pipeline_tests
  pe_resource_data_tests
  pe_resource_tree_tests
  pe_rva_mapper_tests
  pe_resource_json_tests
  pe_resource_statistics_tests
  pe_resource_filter_tests
  pe_resource_report_tests
  pe_resource_validator_tests
  pe_resource_extractor_tests
  pe_resource_reader_tests
  pe_resource_index_tests
)

check_file() {
    if [ -f "$1" ]; then
        printf '[OK]      %s\n' "$1"
    else
        printf '[MISSING] %s\n' "$1"
    fi
}

echo
echo "--- Headers ---"
for name in "${HEADERS[@]}"; do
    check_file "$INCLUDE_DIR/$name.hpp"
done

echo
echo "--- Sources ---"
for name in "${SOURCES[@]}"; do
    check_file "$SOURCE_DIR/$name.cpp"
done

echo
echo "--- Tests ---"
for name in "${TESTS[@]}"; do
    check_file "$TEST_DIR/$name.cpp"
done

echo
echo "--- CMake registrations ---"

for name in "${SOURCES[@]}"; do
    if grep -q "$name.cpp" core_cpp/CMakeLists.txt; then
        printf '[REGISTERED] source %s.cpp\n' "$name"
    else
        printf '[NOT REGISTERED] source %s.cpp\n' "$name"
    fi
done

for name in "${TESTS[@]}"; do
    target="uncompile_${name}"
    count="$(grep -c "$target" "$TEST_DIR/CMakeLists.txt" || true)"
    if [ "$count" -eq 1 ]; then
        printf '[REGISTERED] test %s\n' "$target"
    elif [ "$count" -gt 1 ]; then
        printf '[DUPLICATE] test %s (%s occurrences)\n' "$target" "$count"
    else
        printf '[NOT REGISTERED] test %s\n' "$target"
    fi
done

echo
echo "--- Duplicate CMake source references ---"
grep -oE 'pe_[A-Za-z0-9_]+\.cpp' core_cpp/CMakeLists.txt \
    | sort | uniq -cd || true

echo
echo "--- Git working tree ---"
git status --short

echo
echo "Audit complete. This script does not modify source files."
