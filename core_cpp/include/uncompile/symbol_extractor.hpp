#pragma once

#include "uncompile/elf_parser.hpp"
#include "uncompile/pe_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

namespace uncompile {

enum class SymbolKind : std::uint8_t {
    Unknown,
    Function,
    Object,
    Import,
    Export,
    Section,
    File,
    Debug
};

enum class SymbolBinding : std::uint8_t {
    Unknown,
    Local,
    Global,
    Weak
};

enum class SymbolVisibility : std::uint8_t {
    Unknown,
    Default,
    Internal,
    Hidden,
    Protected
};

enum class SymbolSource : std::uint8_t {
    Unknown,
    ELFStaticSymbolTable,
    ELFDynamicSymbolTable,
    PEExportDirectory,
    PEImportDirectory,
    PESectionMetadata
};

enum class SymbolConfidence : std::uint8_t {
    Low,
    Medium,
    High
};

enum class SymbolExtractionErrorCode : std::uint8_t {
    InvalidInput,
    InvalidOptions,
    UnsupportedFormat,
    MalformedSymbol,
    ExtractionLimitExceeded
};

struct UnifiedSymbol {
    std::string name;
    std::string decorated_name;

    SymbolKind kind{SymbolKind::Unknown};
    SymbolBinding binding{SymbolBinding::Unknown};
    SymbolVisibility visibility{SymbolVisibility::Unknown};
    SymbolSource source{SymbolSource::Unknown};
    SymbolConfidence confidence{SymbolConfidence::Low};

    std::uint64_t address{0};
    std::uint64_t size{0};

    std::uint32_t section_index{0};
    std::uint32_t ordinal{0};

    bool is_defined{false};
    bool is_imported{false};
    bool is_exported{false};
};

struct SymbolExtractionError {
    SymbolExtractionErrorCode code{
        SymbolExtractionErrorCode::InvalidInput
    };

    std::size_t offset{0};
    std::string message;
};

struct SymbolExtractorOptions {
    std::size_t maximum_symbols{250000};

    bool include_functions{true};
    bool include_objects{true};
    bool include_local_symbols{true};
    bool include_section_symbols{false};

    bool include_undefined_symbols{true};
    bool include_imports{true};
    bool include_exports{true};

    bool deduplicate_by_name_and_address{true};
};

class SymbolExtractor {
public:
    explicit SymbolExtractor(
        SymbolExtractorOptions options = {}
    ) noexcept;

    [[nodiscard]]
    const SymbolExtractorOptions& options() const noexcept;

    [[nodiscard]]
    std::expected<std::vector<UnifiedSymbol>, SymbolExtractionError>
    extract(const ELFImage& image) const;

    [[nodiscard]]
    std::expected<std::vector<UnifiedSymbol>, SymbolExtractionError>
    extract(const PEImage& image) const;

private:
    SymbolExtractorOptions options_;
};

[[nodiscard]]
const char* to_string(SymbolKind kind) noexcept;

[[nodiscard]]
const char* to_string(SymbolBinding binding) noexcept;

[[nodiscard]]
const char* to_string(SymbolVisibility visibility) noexcept;

[[nodiscard]]
const char* to_string(SymbolSource source) noexcept;

[[nodiscard]]
const char* to_string(SymbolConfidence confidence) noexcept;

[[nodiscard]]
const char* to_string(SymbolExtractionErrorCode code) noexcept;

} // namespace uncompile
