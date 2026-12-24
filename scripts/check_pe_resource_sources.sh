#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INCLUDE_DIR="$ROOT/core_cpp/include"
SOURCE_DIR="$ROOT/core_cpp/src"
TMP_DIR="$(mktemp -d)"

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== PE RESOURCE SOURCE SYNTAX CHECK ==="

if command -v clang++ >/dev/null 2>&1; then
    CXX="$(command -v clang++)"
elif command -v g++ >/dev/null 2>&1; then
    CXX="$(command -v g++)"
elif command -v c++ >/dev/null 2>&1; then
    CXX="$(command -v c++)"
else
    echo "[FAILED] No C++ compiler found." >&2
    exit 1
fi

echo "Compiler: $CXX"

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

FAILED=0

for SOURCE in "${SOURCES[@]}"; do
    FULL_PATH="$SOURCE_DIR/$SOURCE"

    if [ ! -f "$FULL_PATH" ]; then
        echo "[MISSING] $SOURCE"
        FAILED=1
        continue
    fi

    echo
    echo "Checking $SOURCE"

    if "$CXX" -std=c++20 \
        -fsyntax-only \
        -I"$INCLUDE_DIR" \
        "$FULL_PATH"; then
        echo "[OK] $SOURCE"
    else
        echo "[FAILED] $SOURCE"
        FAILED=1
    fi
done

if [ "$FAILED" -ne 0 ]; then
    echo
    echo "Source syntax checks failed."
    exit 1
fi

echo
echo "[SUCCESS] All listed source files passed syntax checks."
