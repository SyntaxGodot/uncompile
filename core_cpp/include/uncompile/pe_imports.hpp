#pragma once

#include "uncompile/pe_parser.hpp"
#include "uncompile/pe_utils.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEImportErrorCode {
    InvalidImage,
    MissingImportDirectory,
    InvalidDirectory,
    InvalidDescriptor,
    InvalidThunk,
    InvalidName,
    AddressTranslationFailed,
    UnterminatedTable,
    ResourceLimitExceeded,
    UnsupportedFormat
};

struct PEImportError {
    PEImportErrorCode code{
        PEImportErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

enum class PEImportSymbolType {
    Name,
    Ordinal
};

/// Represents one imported function or symbol.
struct PEImportSymbol {
    PEImportSymbolType type{PEImportSymbolType::Name};

    /// Imported function name, empty for ordinal imports.
    std::string name;

    /// Ordinal value when type == Ordinal.
    std::uint16_t ordinal{0};

    /// Hint value from IMAGE_IMPORT_BY_NAME.
    std::uint16_t hint{0};

    /// RVA of the corresponding IAT entry.
    std::uint64_t iat_rva{0};

    /// RVA of the corresponding lookup-table entry.
    std::uint64_t lookup_rva{0};

    /// Raw thunk value from the lookup table.
    std::uint64_t raw_value{0};

    [[nodiscard]]
    bool imported_by_ordinal() const noexcept {
        return type == PEImportSymbolType::Ordinal;
    }

    [[nodiscard]]
    bool imported_by_name() const noexcept {
        return type == PEImportSymbolType::Name;
    }
};

/// Represents one imported DLL and its imported symbols.
struct PEImportLibrary {
    std::string name;

    /// Original First Thunk RVA.
    std::uint64_t original_first_thunk{0};

    /// Import Name Table RVA.
    std::uint64_t import_lookup_table_rva{0};

    /// Import Address Table RVA.
    std::uint64_t import_address_table_rva{0};

    /// Forwarder chain value from the descriptor.
    std::uint32_t forwarder_chain{0};

    /// Timestamp from the import descriptor.
    std::uint32_t timestamp{0};

    std::vector<PEImportSymbol> symbols;

    [[nodiscard]]
    std::size_t symbol_count() const noexcept {
        return symbols.size();
    }
};

/// Configuration and safety limits for import parsing.
struct PEImportParserOptions {
    std::size_t max_libraries{4096};

    std::size_t max_symbols_per_library{65536};

    std::size_t max_total_symbols{250000};

    std::size_t max_string_length{4096};

    /// Maximum number of bytes inspected for a descriptor table.
    std::size_t max_descriptor_bytes{1024 * 1024};

    /// Maximum number of bytes inspected for thunk tables.
    std::size_t max_thunk_bytes{16 * 1024 * 1024};

    bool parse_symbols{true};

    bool reject_duplicate_libraries{false};
};

/// Complete import information extracted from a PE image.
struct PEImportTable {
    std::vector<PEImportLibrary> libraries;

    std::uint64_t directory_rva{0};

    std::uint64_t directory_size{0};

    std::size_t total_symbols{0};

    [[nodiscard]]
    std::size_t library_count() const noexcept {
        return libraries.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return libraries.empty();
    }
};

/// Parses the standard PE Import Directory.
///
/// The parser requires both the parsed PE metadata and the original
/// file bytes because import RVAs must be translated into file offsets.
class PEImportParser {
public:
    explicit PEImportParser(
        PEImportParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEImportTable, PEImportError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::string, PEImportError>
    read_string(
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint64_t rva
    ) const;

    [[nodiscard]]
    std::expected<PEImportLibrary, PEImportError>
    parse_library(
        const PEImage& image,
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint64_t descriptor_offset,
        std::size_t& total_symbols
    ) const;

    [[nodiscard]]
    std::expected<std::vector<PEImportSymbol>, PEImportError>
    parse_thunks(
        const PEImage& image,
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint64_t lookup_table_rva,
        std::uint64_t iat_rva,
        std::size_t& total_symbols
    ) const;

    PEImportParserOptions options_;
};

} // namespace uncompile
