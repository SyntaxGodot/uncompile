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
    return SymbolExtractionError{
        code,
        offset,
        std::move(message)
    };
}

SymbolKind map_elf_symbol_kind(std::uint8_t type) noexcept {
    switch (type) {
        case 1:
            return SymbolKind::Object;
        case 2:
            return SymbolKind::Function;
        case 3:
            return SymbolKind::Section;
        case 4:
            return SymbolKind::File;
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
    switch (visibility) {
        case 0:
            return SymbolVisibility::Default;
        case 1:
            return SymbolVisibility::Internal;
        case 2:
            return SymbolVisibility::Hidden;
        case 3:
            return SymbolVisibility::Protected;
        default:
            return SymbolVisibility::Unknown;
    }
}

bool should_include(
    const ELFSymbol& symbol,
    const SymbolExtractorOptions& options
) noexcept {
    const auto kind = map_elf_symbol_kind(symbol.type);

    if (kind == SymbolKind::Function && !options.include_functions) {
        return false;
    }

    if (kind == SymbolKind::Object && !options.include_objects) {
        return false;
    }

    if (kind == SymbolKind::Section && !options.include_section_symbols) {
        return false;
    }

    if (symbol.binding == 0 && !options.include_local_symbols) {
        return false;
    }

    const bool undefined = symbol.section_index == 0;

    if (undefined && !options.include_undefined_symbols &&
        !options.include_imports) {
        return false;
    }

    if (!undefined && symbol.binding != 0 &&
        !options.include_exports) {
        return false;
    }

    return true;
}

bool is_duplicate(
    const UnifiedSymbol& left,
    const UnifiedSymbol& right
) noexcept {
    return left.name == right.name &&
           left.address == right.address &&
           left.kind == right.kind;
}

void deduplicate(
    std::vector<UnifiedSymbol>& symbols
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
            SymbolExtractionErrorCode::InvalidInput,
            0,
            "Maximum symbol count must be greater than zero."
        ));
    }

    std::vector<UnifiedSymbol> result;
    result.reserve(std::min(
        image.symbols.size(),
        options_.maximum_symbols
    ));

    for (const auto& source : image.symbols) {
        if (!should_include(source, options_)) {
            continue;
        }

        if (result.size() >= options_.maximum_symbols) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::ExtractionLimitExceeded,
                result.size(),
                "Symbol extraction limit exceeded."
            ));
        }

        UnifiedSymbol symbol;

        symbol.name = source.name;
        symbol.decorated_name = source.name;
        symbol.kind = map_elf_symbol_kind(source.type);
        symbol.binding = map_elf_binding(source.binding);
        symbol.visibility = map_elf_visibility(source.visibility);

        // ELFImage currently flattens .symtab and .dynsym into one
        // collection. Preserve unknown provenance instead of guessing.
        symbol.source = SymbolSource::Unknown;
        symbol.confidence = source.name.empty()
            ? SymbolConfidence::Low
            : SymbolConfidence::High;

        symbol.address = source.value;
        symbol.size = source.size;
        symbol.section_index = source.section_index;

        symbol.is_defined = source.section_index != 0;
        symbol.is_imported = !symbol.is_defined;
        symbol.is_exported =
            symbol.is_defined &&
            symbol.binding != SymbolBinding::Local;

        if (symbol.is_imported && !options_.include_imports) {
            continue;
        }

        if (symbol.is_exported && !options_.include_exports) {
            continue;
        }

        result.push_back(std::move(symbol));
    }

    if (options_.deduplicate_by_name_and_address) {
        deduplicate(result);
    }

    return result;
}

std::expected<std::vector<UnifiedSymbol>, SymbolExtractionError>
SymbolExtractor::extract(const PEImage&) const {
    return std::unexpected(make_error(
        SymbolExtractionErrorCode::UnsupportedFormat,
        0,
        "PE import/export extraction is not yet available. "
        "The current PEImage interface does not expose parsed "
        "import/export entries or the original binary data. "
        "Extend PEParser and PEImage before enabling PE symbols."
    ));
}

const char* to_string(SymbolKind kind) noexcept {
    switch (kind) {
        case SymbolKind::Unknown:
            return "unknown";
        case SymbolKind::Function:
            return "function";
        case SymbolKind::Object:
            return "object";
        case SymbolKind::Import:
            return "import";
        case SymbolKind::Export:
            return "export";
        case SymbolKind::Section:
            return "section";
        case SymbolKind::File:
            return "file";
        case SymbolKind::Debug:
            return "debug";
    }

    return "unknown";
}

const char* to_string(SymbolBinding binding) noexcept {
    switch (binding) {
        case SymbolBinding::Unknown:
            return "unknown";
        case SymbolBinding::Local:
            return "local";
        case SymbolBinding::Global:
            return "global";
        case SymbolBinding::Weak:
            return "weak";
    }

    return "unknown";
}

const char* to_string(SymbolVisibility visibility) noexcept {
    switch (visibility) {
        case SymbolVisibility::Unknown:
            return "unknown";
        case SymbolVisibility::Default:
            return "default";
        case SymbolVisibility::Internal:
            return "internal";
        case SymbolVisibility::Hidden:
            return "hidden";
        case SymbolVisibility::Protected:
            return "protected";
    }

    return "unknown";
}

const char* to_string(SymbolSource source) noexcept {
    switch (source) {
        case SymbolSource::Unknown:
            return "unknown";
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
        case SymbolConfidence::Low:
            return "low";
        case SymbolConfidence::Medium:
            return "medium";
        case SymbolConfidence::High:
            return "high";
    }

    return "low";
}

} // namespace uncompile
