#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INCLUDE_DIR="$ROOT/core_cpp/include"
HEADER_DIR="$INCLUDE_DIR/uncompile"
TMP_DIR="$(mktemp -d)"

cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== PE RESOURCE HEADER SELF-CONTAINMENT CHECK ==="

if command -v clang++ >/dev/null 2>&1; then
    CXX="$(command -v clang++)"
elif command -v g++ >/dev/null 2>&1; then
    CXX="$(command -v g++)"
elif command -v c++ >/dev/null 2>&1; then
    CXX="$(command -v c++)"
else
    echo "[FAILED] No C++ compiler found (clang++, g++, c++)." >&2
    exit 1
fi

echo "Compiler: $CXX"

HEADERS=(
    pe_rva_mapper.hpp
    pe_resource_data.hpp
    pe_resource_tree.hpp
    pe_resource_extractor.hpp
    pe_resource_reader.hpp
    pe_resource_index.hpp
    pe_resource_validator.hpp
    pe_resource_report.hpp
    pe_resource_json.hpp
    pe_resource_statistics.hpp
    pe_resource_filter.hpp
    pe_resource_pipeline.hpp
)

FAILED=0

for HEADER in "${HEADERS[@]}"; do
    FULL_PATH="$HEADER_DIR/$HEADER"

    if [ ! -f "$FULL_PATH" ]; then
        echo "[MISSING] $HEADER"
        FAILED=1
        continue
    fi

    UNIT="$TMP_DIR/header_check.cpp"

    printf '#include "uncompile/%s"\nint main() { return 0; }\n' \
        "$HEADER" > "$UNIT"

    echo
    echo "Checking $HEADER"

    if "$CXX" -std=c++20 \
        -fsyntax-only \
        -I"$INCLUDE_DIR" \
        "$UNIT"; then
        echo "[OK] $HEADER"
    else
        echo "[FAILED] $HEADER"
        FAILED=1
    fi
done

if [ "$FAILED" -ne 0 ]; then
    echo
    echo "Header checks failed. Review the compiler diagnostics above."
    exit 1
fi

echo
echo "[SUCCESS] All listed headers compiled independently."
