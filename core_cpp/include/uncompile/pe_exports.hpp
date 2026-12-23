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

enum class PEExportErrorCode {
    InvalidImage,
    MissingExportDirectory,
    InvalidDirectory,
    InvalidExportDirectory,
    InvalidAddressTable,
    InvalidNamePointerTable,
    InvalidOrdinalTable,
    InvalidExportName,
    InvalidForwarder,
    AddressTranslationFailed,
    UnterminatedString,
    ResourceLimitExceeded,
    UnsupportedFormat
};

struct PEExportError {
    PEExportErrorCode code{
        PEExportErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

enum class PEExportType {
    Function,
    Data,
    Forwarder,
    Unknown
};

/// Represents one exported symbol.
struct PEExportSymbol {
    /// Export name; empty for ordinal-only exports.
    std::string name;

    /// Public ordinal assigned by the export directory.
    std::uint32_t ordinal{0};

    /// Index into the Export Address Table.
    std::uint32_t address_table_index{0};

    /// RVA stored in the Export Address Table.
    std::uint64_t function_rva{0};

    /// Forwarder string, for example "KERNELBASE.CreateFileW".
    std::string forwarder;

    PEExportType type{PEExportType::Unknown};

    /// True if this export has a name-table entry.
    bool has_name{false};

    [[nodiscard]]
    bool is_forwarded() const noexcept {
        return type == PEExportType::Forwarder;
    }

    [[nodiscard]]
    bool is_ordinal_only() const noexcept {
        return !has_name;
    }
};

/// Represents the parsed PE export directory.
struct PEExportDirectory {
    std::uint32_t characteristics{0};

    std::uint32_t timestamp{0};

    std::uint16_t major_version{0};

    std::uint16_t minor_version{0};

    std::string module_name;

    std::uint32_t ordinal_base{0};

    std::uint32_t address_table_entries{0};

    std::uint32_t name_pointer_count{0};

    std::uint64_t export_address_table_rva{0};

    std::uint64_t name_pointer_table_rva{0};

    std::uint64_t ordinal_table_rva{0};

    std::vector<PEExportSymbol> symbols;

    [[nodiscard]]
    std::size_t symbol_count() const noexcept {
        return symbols.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return symbols.empty();
    }
};

/// Resource limits and parser behavior.
struct PEExportParserOptions {
    std::size_t max_exports{250000};

    std::size_t max_named_exports{250000};

    std::size_t max_string_length{4096};

    std::size_t max_table_bytes{64 * 1024 * 1024};

    bool parse_names{true};

    bool parse_forwarders{true};

    bool include_ordinal_only_exports{true};

    /// Reject name ordinal indexes outside the address table.
    bool strict_ordinal_indexes{true};
};

/// Parses the PE Export Directory and its associated tables.
class PEExportParser {
public:
    explicit PEExportParser(
        PEExportParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEExportDirectory, PEExportError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::string, PEExportError>
    read_string(
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint64_t rva,
        PEExportErrorCode error_code
    ) const;

    [[nodiscard]]
    std::expected<std::vector<std::uint32_t>, PEExportError>
    read_u32_table(
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint64_t table_rva,
        std::size_t count
    ) const;

    [[nodiscard]]
    std::expected<std::vector<std::uint16_t>, PEExportError>
    read_u16_table(
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint64_t table_rva,
        std::size_t count
    ) const;

    PEExportParserOptions options_;
};

} // namespace uncompile
