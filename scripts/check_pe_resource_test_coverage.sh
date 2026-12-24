#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_DIR="$ROOT/core_cpp/tests"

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

TOTAL=0
PRESENT=0
WITH_CASES=0
MISSING=0

echo "=== PE RESOURCE TEST COVERAGE AUDIT ==="

for MODULE in "${MODULES[@]}"; do
    TEST="$TEST_DIR/${MODULE}_tests.cpp"
    TOTAL=$((TOTAL + 1))

    if [ ! -f "$TEST" ]; then
        echo "[MISSING] $MODULE"
        MISSING=$((MISSING + 1))
        continue
    fi

    PRESENT=$((PRESENT + 1))
    CASES="$(grep -Ec '^[[:space:]]*TEST(_F|_P)?[[:space:]]*\(' "$TEST" || true)"

    if [ "$CASES" -gt 0 ]; then
        WITH_CASES=$((WITH_CASES + 1))
        echo "[TESTED] $MODULE ($CASES test declarations)"
    else
        echo "[EMPTY] $MODULE (no GoogleTest declarations)"
    fi
done

echo
echo "Modules: $TOTAL"
echo "Test files present: $PRESENT"
echo "Files containing test cases: $WITH_CASES"
echo "Missing test files: $MISSING"

if [ "$MISSING" -gt 0 ]; then
    echo "[WARNING] Some modules have no corresponding test file."
fi

if [ "$PRESENT" -eq "$TOTAL" ] && [ "$WITH_CASES" -eq "$TOTAL" ]; then
    echo "[SUCCESS] Every listed module has a test file with test declarations."
else
    echo "[INCOMPLETE] Test coverage audit found gaps."
fi
