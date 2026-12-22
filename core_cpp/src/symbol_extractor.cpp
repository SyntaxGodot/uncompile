#include "uncompile/symbol_extractor.hpp"

#include <algorithm>
#include <utility>

namespace uncompile {
namespace {

SymbolExtractionError make_error(
    SymbolExtractionErrorCode code,
    std::size_t offset,
    std::string message
) {
    return {code, offset, std::move(message)};
}

SymbolKind map_elf_symbol_kind(std::uint8_t type) noexcept {
    switch (type) {
        case 0:
            return SymbolKind::Unknown;
        case 1:
            return SymbolKind::Object;
        case 2:
            return SymbolKind::Function;
        case 3:
            return SymbolKind::Section;
        case 4:
            return SymbolKind::File;
        case 6:
            return SymbolKind::Object;
        case 10:
            return SymbolKind::Function;
        default:
            return SymbolKind::Unknown;
    }
}

SymbolBinding map_elf_binding(std::uint8_t binding) noexcept {
    switch (binding) {
        case 0:
            return SymbolBinding::Local;
        case 1:
            return SymbolBinding::Global;
        case 2:
            return SymbolBinding::Weak;
        default:
            return SymbolBinding::Unknown;
    }
}

SymbolVisibility map_elf_visibility(
    std::uint8_t visibility
) noexcept {
    switch (visibility & 0x03U) {
        case 0:
            return SymbolVisibility::Default;
        case 1:
            return SymbolVisibility::Internal;
        case 2:
            return SymbolVisibility::Hidden;
        case 3:
            return SymbolVisibility::Protected;
    }

    return SymbolVisibility::Unknown;
}

bool is_symbol_kind_enabled(
    SymbolKind kind,
    const SymbolExtractorOptions& options
) noexcept {
    switch (kind) {
        case SymbolKind::Function:
            return options.include_functions;

        case SymbolKind::Object:
            return options.include_objects;

        case SymbolKind::Section:
            return options.include_section_symbols;

        case SymbolKind::Unknown:
        case SymbolKind::Import:
        case SymbolKind::Export:
        case SymbolKind::File:
        case SymbolKind::Debug:
            return true;
    }

    return false;
}

bool is_duplicate(
    const UnifiedSymbol& left,
    const UnifiedSymbol& right
) noexcept {
    return left.name == right.name &&
           left.address == right.address &&
           left.kind == right.kind;
}

void sort_and_deduplicate(
    std::vector<UnifiedSymbol>& symbols,
    bool enabled
) {
    std::sort(
        symbols.begin(),
        symbols.end(),
        [](const UnifiedSymbol& left, const UnifiedSymbol& right) {
            if (left.address != right.address) {
                return left.address < right.address;
            }

            if (left.name != right.name) {
                return left.name < right.name;
            }

            return left.kind < right.kind;
        }
    );

    if (!enabled) {
        return;
    }

    symbols.erase(
        std::unique(
            symbols.begin(),
            symbols.end(),
            is_duplicate
        ),
        symbols.end()
    );
}

} // namespace

SymbolExtractor::SymbolExtractor(
    SymbolExtractorOptions options
) noexcept
    : options_(std::move(options)) {}

const SymbolExtractorOptions&
SymbolExtractor::options() const noexcept {
    return options_;
}

std::expected<std::vector<UnifiedSymbol>, SymbolExtractionError>
SymbolExtractor::extract(const ELFImage& image) const {
    if (options_.maximum_symbols == 0) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::InvalidOptions,
            0,
            "maximum_symbols must be greater than zero."
        ));
    }

    std::vector<UnifiedSymbol> result;
    result.reserve(std::min(
        image.symbols.size(),
        options_.maximum_symbols
    ));

    for (const auto& source : image.symbols) {
        const SymbolKind kind = map_elf_symbol_kind(source.type);
        const SymbolBinding binding = map_elf_binding(source.binding);

        const bool defined = source.section_index != 0;
        const bool imported = !defined;
        const bool exported =
            defined && binding != SymbolBinding::Local;

        if (!is_symbol_kind_enabled(kind, options_)) {
            continue;
        }

        if (binding == SymbolBinding::Local &&
            !options_.include_local_symbols) {
            continue;
        }

        if (imported &&
            !options_.include_undefined_symbols &&
            !options_.include_imports) {
            continue;
        }

        if (imported && !options_.include_imports) {
            continue;
        }

        if (exported && !options_.include_exports) {
            continue;
        }

        if (result.size() >= options_.maximum_symbols) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::ExtractionLimitExceeded,
                result.size(),
                "Maximum symbol extraction limit exceeded."
            ));
        }

        UnifiedSymbol symbol;
        symbol.name = source.name;
        symbol.decorated_name = source.name;

        symbol.kind = kind;
        symbol.binding = binding;
        symbol.visibility = map_elf_visibility(source.visibility);

        // The current ELFImage model does not retain the originating
        // symbol-table section, so provenance cannot be determined.
        symbol.source = SymbolSource::Unknown;

        symbol.confidence = source.name.empty()
            ? SymbolConfidence::Low
            : SymbolConfidence::High;

        symbol.address = source.value;
        symbol.size = source.size;
        symbol.section_index = source.section_index;

        symbol.is_defined = defined;
        symbol.is_imported = imported;
        symbol.is_exported = exported;

        result.push_back(std::move(symbol));
    }

    sort_and_deduplicate(
        result,
        options_.deduplicate_by_name_and_address
    );

    return result;
}

std::expected<std::vector<UnifiedSymbol>, SymbolExtractionError>
SymbolExtractor::extract(const PEImage&) const {
    return std::unexpected(make_error(
        SymbolExtractionErrorCode::UnsupportedFormat,
        0,
        "PE symbol extraction requires parsed import/export records. "
        "The current PEImage interface does not expose those records. "
        "PE support will be implemented after extending PEParser."
    ));
}

const char* to_string(SymbolKind kind) noexcept {
    switch (kind) {
        case SymbolKind::Unknown: return "unknown";
        case SymbolKind::Function: return "function";
        case SymbolKind::Object: return "object";
        case SymbolKind::Import: return "import";
        case SymbolKind::Export: return "export";
        case SymbolKind::Section: return "section";
        case SymbolKind::File: return "file";
        case SymbolKind::Debug: return "debug";
    }

    return "unknown";
}

const char* to_string(SymbolBinding binding) noexcept {
    switch (binding) {
        case SymbolBinding::Unknown: return "unknown";
        case SymbolBinding::Local: return "local";
        case SymbolBinding::Global: return "global";
        case SymbolBinding::Weak: return "weak";
    }

    return "unknown";
}

const char* to_string(SymbolVisibility visibility) noexcept {
    switch (visibility) {
        case SymbolVisibility::Unknown: return "unknown";
        case SymbolVisibility::Default: return "default";
        case SymbolVisibility::Internal: return "internal";
        case SymbolVisibility::Hidden: return "hidden";
        case SymbolVisibility::Protected: return "protected";
    }

    return "unknown";
}

const char* to_string(SymbolSource source) noexcept {
    switch (source) {
        case SymbolSource::Unknown: return "unknown";
        case SymbolSource::ELFStaticSymbolTable:
            return "elf-static-symbol-table";
        case SymbolSource::ELFDynamicSymbolTable:
            return "elf-dynamic-symbol-table";
        case SymbolSource::PEExportDirectory:
            return "pe-export-directory";
        case SymbolSource::PEImportDirectory:
            return "pe-import-directory";
        case SymbolSource::PESectionMetadata:
            return "pe-section-metadata";
    }

    return "unknown";
}

const char* to_string(SymbolConfidence confidence) noexcept {
    switch (confidence) {
        case SymbolConfidence::Low: return "low";
        case SymbolConfidence::Medium: return "medium";
        case SymbolConfidence::High: return "high";
    }

    return "low";
}

const char* to_string(SymbolExtractionErrorCode code) noexcept {
    switch (code) {
        case SymbolExtractionErrorCode::InvalidInput:
            return "invalid-input";
        case SymbolExtractionErrorCode::InvalidOptions:
            return "invalid-options";
        case SymbolExtractionErrorCode::UnsupportedFormat:
            return "unsupported-format";
        case SymbolExtractionErrorCode::MalformedSymbol:
            return "malformed-symbol";
        case SymbolExtractionErrorCode::ExtractionLimitExceeded:
            return "extraction-limit-exceeded";
    }

    return "unknown";
}

} // namespace uncompile
