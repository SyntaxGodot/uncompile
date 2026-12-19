#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// Binary format from which a symbol was extracted.
enum class SymbolBinaryFormat : std::uint8_t {
    ELF,
    PE,
    Unknown
};

/// Classification of a binary symbol.
enum class SymbolType : std::uint8_t {
    NoType,
    Object,
    Function,
    Section,
    File,
    Common,
    TLS,
    Import,
    Export,
    Forwarder,
    Unknown
};

/// Linkage or binding associated with a symbol.
enum class SymbolBinding : std::uint8_t {
    Local,
    Global,
    Weak,
    Unique,
    Unknown
};

/// Visibility associated with a symbol.
enum class SymbolVisibility : std::uint8_t {
    Default,
    Internal,
    Hidden,
    Protected,
    Unknown
};

/// A normalized symbol extracted from a binary.
struct ExtractedSymbol {
    /// Original symbol name.
    std::string name;

    /// Demangled name when available.
    std::string demangled_name;

    /// Virtual address or relative symbol value.
    std::uint64_t address{0};

    /// Symbol size in bytes, if known.
    std::uint64_t size{0};

    /// Section index, if applicable.
    std::uint32_t section_index{0};

    /// Raw symbol-table index.
    std::uint32_t table_index{0};

    /// Symbol classification.
    SymbolType type{SymbolType::Unknown};

    /// Symbol linkage.
    SymbolBinding binding{SymbolBinding::Unknown};

    /// Symbol visibility.
    SymbolVisibility visibility{SymbolVisibility::Unknown};

    /// Originating binary format.
    SymbolBinaryFormat format{SymbolBinaryFormat::Unknown};

    /// True when the symbol is undefined in this binary.
    bool undefined{false};

    /// True when the symbol is exported or externally visible.
    bool exported{false};

    /// True when the symbol is imported from another module.
    bool imported{false};
};

/// Error categories for symbol extraction.
enum class SymbolExtractionErrorCode : std::uint8_t {
    InvalidInput,
    UnsupportedFormat,
    MalformedTable,
    InvalidStringTable,
    ResourceLimitExceeded
};

/// Error information returned by symbol extraction.
struct SymbolExtractionError {
    SymbolExtractionErrorCode code{
        SymbolExtractionErrorCode::InvalidInput
    };

    std::string message;
};

/// Extraction configuration.
struct SymbolExtractorOptions {
    /// Extract local symbols.
    bool include_local{true};

    /// Extract global symbols.
    bool include_global{true};

    /// Extract weak symbols.
    bool include_weak{true};

    /// Include symbols with empty names.
    bool include_unnamed{false};

    /// Include undefined symbols.
    bool include_undefined{true};

    /// Maximum number of symbols returned.
    std::size_t maximum_symbols{1'000'000};

    /// Attempt C++ name demangling.
    bool demangle_cpp{true};
};

/// Extracts and normalizes symbols from supported binary formats.
class SymbolExtractor {
public:
    /// Construct an extractor with the supplied options.
    explicit SymbolExtractor(SymbolExtractorOptions options = {});

    /// Extract symbols from an ELF binary.
    [[nodiscard]]
    std::expected<
        std::vector<ExtractedSymbol>,
        SymbolExtractionError
    > extract_elf(std::span<const std::byte> data) const;

    /// Extract symbols from a PE binary.
    [[nodiscard]]
    std::expected<
        std::vector<ExtractedSymbol>,
        SymbolExtractionError
    > extract_pe(std::span<const std::byte> data) const;

    /// Return the active extraction options.
    [[nodiscard]]
    const SymbolExtractorOptions& options() const noexcept;

private:
    SymbolExtractorOptions options_;
};

/// Convert a symbol type to a readable name.
[[nodiscard]]
const char* to_string(SymbolType type) noexcept;

/// Convert a symbol binding to a readable name.
[[nodiscard]]
const char* to_string(SymbolBinding binding) noexcept;

/// Convert a symbol visibility to a readable name.
[[nodiscard]]
const char* to_string(SymbolVisibility visibility) noexcept;

} // namespace uncompile
