#pragma once

#include "uncompile/pe_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEDelayImportErrorCode {
    InvalidImage,
    MissingDelayImportDirectory,
    InvalidDirectory,
    InvalidDescriptor,
    InvalidDescriptorAttributes,
    InvalidDllName,
    InvalidThunkTable,
    InvalidImportName,
    InvalidOrdinal,
    AddressTranslationFailed,
    ResourceLimitExceeded
};

struct PEDelayImportError {
    PEDelayImportErrorCode code{
        PEDelayImportErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

enum class PEDelayImportSymbolType {
    Unknown,
    Named,
    Ordinal
};

struct PEDelayImportSymbol {
    PEDelayImportSymbolType type{
        PEDelayImportSymbolType::Unknown
    };

    std::string name;

    std::uint16_t hint{0};

    std::uint16_t ordinal{0};

    std::uint64_t lookup_value{0};

    std::uint64_t iat_rva{0};

    [[nodiscard]]
    bool is_named() const noexcept {
        return type == PEDelayImportSymbolType::Named;
    }

    [[nodiscard]]
    bool is_ordinal() const noexcept {
        return type == PEDelayImportSymbolType::Ordinal;
    }
};

struct PEDelayImportLibrary {
    std::string name;

    std::uint32_t attributes{0};

    std::uint32_t descriptor_rva{0};

    std::uint32_t name_rva{0};

    std::uint32_t module_handle_rva{0};

    std::uint32_t iat_rva{0};

    std::uint32_t lookup_table_rva{0};

    std::uint32_t bound_iat_rva{0};

    std::uint32_t unload_iat_rva{0};

    std::uint32_t timestamp{0};

    bool uses_rva_addresses{true};

    std::vector<PEDelayImportSymbol> symbols;

    [[nodiscard]]
    std::size_t symbol_count() const noexcept {
        return symbols.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return symbols.empty();
    }
};

struct PEDelayImportParserOptions {
    std::size_t max_libraries{4096};

    std::size_t max_symbols_per_library{65536};

    std::size_t max_total_symbols{250000};

    std::size_t max_string_length{4096};

    bool parse_symbols{true};

    bool reject_invalid_descriptors{true};
};

struct PEDelayImportTable {
    std::vector<PEDelayImportLibrary> libraries;

    std::uint64_t directory_rva{0};

    std::uint64_t directory_size{0};

    [[nodiscard]]
    std::size_t library_count() const noexcept {
        return libraries.size();
    }

    [[nodiscard]]
    std::size_t total_symbol_count() const noexcept {
        std::size_t total = 0;

        for (const auto& library : libraries) {
            total += library.symbols.size();
        }

        return total;
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return libraries.empty();
    }
};

class PEDelayImportParser {
public:
    explicit PEDelayImportParser(
        PEDelayImportParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEDelayImportTable, PEDelayImportError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::string, PEDelayImportError>
    read_string(
        std::span<const std::byte> file_data,
        std::uint64_t offset,
        std::uint64_t limit
    ) const;

    [[nodiscard]]
    std::expected<std::uint64_t, PEDelayImportError>
    resolve_address(
        const PEImage& image,
        std::uint32_t address,
        bool uses_rva
    ) const;

    [[nodiscard]]
    std::expected<std::vector<PEDelayImportSymbol>, PEDelayImportError>
    parse_thunks(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint32_t lookup_table_rva,
        std::uint32_t iat_rva,
        bool uses_rva,
        std::size_t remaining_symbol_budget
    ) const;

    PEDelayImportParserOptions options_;
};

} // namespace uncompile
