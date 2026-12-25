# PE Import Test Fixtures

This document defines the intended layout for synthetic PE import fixtures.

## General layout

The fixtures should use a minimal PE image with:

- DOS header and PE signature.
- COFF header.
- PE32 or PE32+ optional header.
- One section mapping the import data into the file.
- Import data directory pointing to an import descriptor array.
- A null import descriptor terminating the descriptor array.

## RVA mapping

For a section with:

- `VirtualAddress = 0x1000`
- `PointerToRawData = 0x200`

the mapping for an RVA in the raw-backed section is:

`file_offset = 0x200 + (RVA - 0x1000)`

The fixture must ensure that every referenced RVA maps to valid file bytes.

## Import descriptor

Each standard import descriptor occupies 20 bytes:

| Offset | Field | Size |
|---:|---|---:|
| 0 | OriginalFirstThunk | 4 |
| 4 | TimeDateStamp | 4 |
| 8 | ForwarderChain | 4 |
| 12 | Name RVA | 4 |
| 16 | FirstThunk | 4 |

A zero-filled descriptor terminates the descriptor table.

## PE32 thunk entries

PE32 uses 4-byte thunk entries.

- Bit 31 indicates an ordinal import.
- Otherwise, the value is an RVA to an import-by-name structure.
- A zero entry terminates the thunk table.

## PE32+ thunk entries

PE32+ uses 8-byte thunk entries.

- Bit 63 indicates an ordinal import.
- Otherwise, the value is an RVA to an import-by-name structure.
- A zero entry terminates the thunk table.

## Import-by-name structure

| Offset | Field | Size |
|---:|---|---:|
| 0 | Hint | 2 |
| 2 | Function name | Null-terminated |

## Test requirements

The regression suite should eventually cover:

1. Empty input.
2. Missing import directory.
3. Invalid import directory RVA.
4. Truncated import descriptor.
5. PE32 named import.
6. PE32 ordinal import.
7. PE32+ named import.
8. PE32+ ordinal import.
9. Unterminated thunk table.
10. Invalid DLL name.
11. Invalid imported function name.
12. Duplicate library behavior.
13. Configured resource limits.
14. `parse_symbols = false`.

All fixture offsets and RVAs must be checked against the actual PE parser and PE utility APIs before the tests are considered valid.
