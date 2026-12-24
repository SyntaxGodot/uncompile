#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INCLUDE_ROOT="$ROOT/core_cpp/include"
RESOURCE_HEADER="$INCLUDE_ROOT/uncompile"
RESOURCE_SOURCE="$ROOT/core_cpp/src"

cd "$ROOT"

FAILED=0
SCANNED=0

echo "=== PE RESOURCE INCLUDE GRAPH AUDIT ==="

for FILE in "$RESOURCE_HEADER"/pe_resource_*.hpp \
            "$RESOURCE_HEADER"/pe_rva_mapper.hpp \
            "$RESOURCE_SOURCE"/pe_resource_*.cpp \
            "$RESOURCE_SOURCE"/pe_rva_mapper.cpp; do

    [ -f "$FILE" ] || continue
    SCANNED=$((SCANNED + 1))

    echo
    echo "Scanning: ${FILE#"$ROOT/"}"

    while IFS= read -r INCLUDE; do
        [ -n "$INCLUDE" ] || continue

        case "$INCLUDE" in
            uncompile/*)
                TARGET="$INCLUDE_ROOT/$INCLUDE"
                if [ -f "$TARGET" ]; then
                    echo "[OK] $INCLUDE"
                else
                    echo "[MISSING] $INCLUDE"
                    FAILED=1
                fi
                ;;
            *)
                # Standard-library and third-party includes are not resolved here.
                ;;
        esac
    done < <(
        sed -nE 's/^[[:space:]]*#[[:space:]]*include[[:space:]]*"([^"]+)".*/\1/p' "$FILE"
    )
done

echo
echo "Files scanned: $SCANNED"

if [ "$SCANNED" -eq 0 ]; then
    echo "[FAILED] No PE resource source files found."
    exit 1
fi

if [ "$FAILED" -ne 0 ]; then
    echo "[FAILED] Missing project-local include dependencies found."
    exit 1
fi

echo "[SUCCESS] All discovered project-local includes exist."
