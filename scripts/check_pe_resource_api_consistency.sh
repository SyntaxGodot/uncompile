#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HEADER_DIR="$ROOT/core_cpp/include/uncompile"
SOURCE_DIR="$ROOT/core_cpp/src"

cd "$ROOT"

MODULES=(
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

FAILED=0
CHECKED=0

echo "=== PE RESOURCE API CONSISTENCY AUDIT ==="

for MODULE in "${MODULES[@]}"; do
    HEADER="$HEADER_DIR/$MODULE.hpp"
    SOURCE="$SOURCE_DIR/$MODULE.cpp"

    echo
    echo "--- $MODULE ---"

    if [ ! -f "$HEADER" ]; then
        echo "[MISSING HEADER] $HEADER"
        FAILED=1
        continue
    fi

    if [ ! -f "$SOURCE" ]; then
        echo "[MISSING SOURCE] $SOURCE"
        FAILED=1
        continue
    fi

    # Extract project-defined class and struct names.
    while IFS= read -r SYMBOL; do
        [ -n "$SYMBOL" ] || continue
        CHECKED=$((CHECKED + 1))

        if grep -Fq "$SYMBOL" "$SOURCE"; then
            echo "[FOUND] $SYMBOL"
        else
            echo "[NOT FOUND IN SOURCE] $SYMBOL"
            FAILED=1
        fi
    done < <(
        grep -Eo '\b(class|struct)[[:space:]]+[A-Za-z_][A-Za-z0-9_]*' "$HEADER" \
        | sed -E 's/^(class|struct)[[:space:]]+//g' \
        | sort -u
    )

    # Check that source includes its corresponding public header.
    if grep -Fq "\"uncompile/$MODULE.hpp\"" "$SOURCE"; then
        echo "[OK] Corresponding public header included"
    else
        echo "[WARNING] Corresponding public header include not found"
    fi
done

echo
echo "Symbols checked: $CHECKED"

if [ "$FAILED" -ne 0 ]; then
    echo "[FAILED] API consistency issues detected."
    exit 1
fi

echo "[SUCCESS] Basic API symbol consistency checks passed."
