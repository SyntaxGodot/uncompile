#include "uncompile/symbol_extractor.hpp"

#include "uncompile/elf_parser.hpp"
#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#if defined(__GNUG__)
#include <cxxabi.h>
#endif

namespace uncompile {
namespace {

constexpr std::uint32_t kPeExportDirectoryIndex = 0;
constexpr std::uint32_t kElfShnUndefined = 0;
constexpr std::uint8_t kElfStbLocal = 0;
constexpr std::uint8_t kElfStbGlobal = 1;
constexpr std::uint8_t kElfStbWeak = 2;
constexpr std::uint8_t kElfStbGnuUnique = 10;

constexpr std::uint8_t kElfSttObject = 1;
constexpr std::uint8_t kElfSttFunction = 2;
constexpr std::uint8_t kElfSttSection = 3;
constexpr std::uint8_t kElfSttFile = 4;
constexpr std::uint8_t kElfSttCommon = 5;
constexpr std::uint8_t kElfSttTls = 6;

constexpr std::uint8_t kElfStvInternal = 1;
constexpr std::uint8_t kElfStvHidden = 2;
constexpr std::uint8_t kElfStvProtected = 3;

constexpr std::uint32_t kPeOrdinalFlag32 = 0x80000000U;
constexpr std::uint64_t kPeOrdinalFlag64 = 0x8000000000000000ULL;

std::string demangle_name(const std::string& name, bool enabled) {
    if (!enabled || name.empty()) {
        return {};
    }

#if defined(__GNUG__)
    int status = -1;
    std::unique_ptr<char, decltype(&std::free)> result(
        abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &status),
        &std::free
    );

    if (status == 0 && result) {
        return result.get();
    }
#endif

    return {};
}

SymbolBinding elf_binding(std::uint8_t info) noexcept {
    switch (info >> 4) {
        case kElfStbLocal:
            return SymbolBinding::Local;
        case kElfStbGlobal:
            return SymbolBinding::Global;
        case kElfStbWeak:
        case kElfStbGnuUnique:
            return SymbolBinding::Weak;
        default:
            return SymbolBinding::Unknown;
    }
}

SymbolType elf_type(std::uint8_t info) noexcept {
    switch (info & 0x0f) {
        case 0:
            return SymbolType::NoType;
        case kElfSttObject:
            return SymbolType::Object;
        case kElfSttFunction:
            return SymbolType::Function;
        case kElfSttSection:
            return SymbolType::Section;
        case kElfSttFile:
            return SymbolType::File;
        case kElfSttCommon:
            return SymbolType::Common;
        case kElfSttTls:
            return SymbolType::TLS;
        default:
            return SymbolType::Unknown;
    }
}

SymbolVisibility elf_visibility(std::uint8_t other) noexcept {
    switch (other & 0x03) {
        case 0:
            return SymbolVisibility::Default;
        case kElfStvInternal:
            return SymbolVisibility::Internal;
        case kElfStvHidden:
            return SymbolVisibility::Hidden;
        case kElfStvProtected:
            return SymbolVisibility::Protected;
        default:
            return SymbolVisibility::Unknown;
    }
}

bool keep_symbol(
    const ExtractedSymbol& symbol,
    const SymbolExtractorOptions& options
) noexcept {
    if (!options.include_unnamed && symbol.name.empty()) {
        return false;
    }

    if (!options.include_undefined && symbol.undefined) {
        return false;
    }

    switch (symbol.binding) {
        case SymbolBinding::Local:
            return options.include_local;
        case SymbolBinding::Global:
            return options.include_global;
        case SymbolBinding::Weak:
            return options.include_weak;
        default:
            return true;
    }
}

SymbolExtractionError make_error(
    SymbolExtractionErrorCode code,
    std::string message
) {
    return SymbolExtractionError{
        .code = code,
        .message = std::move(message)
    };
}

template <typename T>
bool read_le(
    std::span<const std::byte> data,
    std::uint64_t offset,
    T& value
) noexcept {
    static_assert(std::is_unsigned_v<T>);

    if (offset > data.size() ||
        sizeof(T) > data.size() - static_cast<std::size_t>(offset)) {
        return false;
    }

    T result = 0;

    for (std::size_t index = 0; index < sizeof(T); ++index) {
        result |= static_cast<T>(
            std::to_integer<std::uint8_t>(
                data[static_cast<std::size_t>(offset) + index]
            )
        ) << (index * 8);
    }

    value = result;
    return true;
}

bool read_c_string(
    std::span<const std::byte> data,
    std::uint64_t offset,
    std::string& value,
    std::size_t maximum_length = 4096
) {
    if (offset >= data.size()) {
        return false;
    }

    value.clear();

    const auto start = static_cast<std::size_t>(offset);
    const auto limit = std::min(
        data.size(),
        start + std::min(maximum_length, data.size() - start)
    );

    for (std::size_t index = start; index < limit; ++index) {
        const auto character =
            std::to_integer<unsigned char>(data[index]);

        if (character == 0) {
            return true;
        }

        value.push_back(static_cast<char>(character));
    }

    return false;
}

} // namespace

SymbolExtractor::SymbolExtractor(SymbolExtractorOptions options)
    : options_(std::move(options)) {
    options_.maximum_symbols = std::max<std::size_t>(
        1,
        options_.maximum_symbols
    );
}

std::expected<
    std::vector<ExtractedSymbol>,
    SymbolExtractionError
>
SymbolExtractor::extract_elf(std::span<const std::byte> data) const {
    ELFParser parser;
    const auto parsed = parser.parse(data);

    if (!parsed) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::MalformedTable,
            parsed.error().message
        ));
    }

    std::vector<ExtractedSymbol> result;
    result.reserve(std::min(
        parsed->symbols.size(),
        options_.maximum_symbols
    ));

    std::uint32_t index = 0;

    for (const auto& symbol : parsed->symbols) {
        if (result.size() >= options_.maximum_symbols) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::ResourceLimitExceeded,
                "ELF symbol count exceeds the configured maximum."
            ));
        }

        ExtractedSymbol normalized{};
        normalized.name = symbol.name;
        normalized.demangled_name = demangle_name(
            symbol.name,
            options_.demangle_cpp
        );
        normalized.address = symbol.value;
        normalized.size = symbol.size;
        normalized.section_index = symbol.section_index;
        normalized.table_index = index++;
        normalized.type = elf_type(symbol.info);
        normalized.binding = elf_binding(symbol.info);
        normalized.visibility = elf_visibility(symbol.other);
        normalized.format = SymbolBinaryFormat::ELF;
        normalized.undefined =
            symbol.section_index == kElfShnUndefined;
        normalized.exported =
            !normalized.undefined &&
            normalized.binding != SymbolBinding::Local;

        if (keep_symbol(normalized, options_)) {
            result.push_back(std::move(normalized));
        }
    }

    return result;
}

std::expected<
    std::vector<ExtractedSymbol>,
    SymbolExtractionError
>
SymbolExtractor::extract_pe(std::span<const std::byte> data) const {
    PEParser parser;
    const auto parsed = parser.parse(data);

    if (!parsed) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::MalformedTable,
            parsed.error().message
        ));
    }

    std::vector<ExtractedSymbol> result;

    if (parsed->optional_header.data_directories.size() <=
        kPeExportDirectoryIndex) {
        return result;
    }

    const auto& export_directory =
        parsed->optional_header.data_directories[kPeExportDirectoryIndex];

    if (export_directory.virtual_address == 0 ||
        export_directory.size == 0) {
        return result;
    }

    const auto rva_to_offset = [&parsed](
        std::uint32_t rva,
        std::uint32_t size
    ) -> std::optional<std::uint64_t> {
        for (const auto& section : parsed->sections) {
            const std::uint64_t section_start =
                section.virtual_address;

            const std::uint64_t section_extent = std::max<std::uint64_t>(
                section.virtual_size,
                section.raw_data_size
            );

            if (rva < section_start ||
                static_cast<std::uint64_t>(rva) - section_start >=
                    section_extent) {
                continue;
            }

            const std::uint64_t delta =
                static_cast<std::uint64_t>(rva) - section_start;

            if (delta > section.raw_data_size ||
                size > section.raw_data_size - delta) {
                return std::nullopt;
            }

            return static_cast<std::uint64_t>(section.raw_data_pointer) +
                delta;
        }

        return std::nullopt;
    };

    const auto directory_offset = rva_to_offset(
        export_directory.virtual_address,
        40
    );

    if (!directory_offset) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::MalformedTable,
            "PE export directory RVA is invalid."
        ));
    }

    std::uint32_t name_rva = 0;
    std::uint32_t ordinal_base = 0;
    std::uint32_t function_count = 0;
    std::uint32_t name_count = 0;
    std::uint32_t functions_rva = 0;
    std::uint32_t names_rva = 0;
    std::uint32_t ordinals_rva = 0;

    const auto base = *directory_offset;

    if (!read_le(data, base + 16, ordinal_base) ||
        !read_le(data, base + 20, function_count) ||
        !read_le(data, base + 24, name_count) ||
        !read_le(data, base + 28, functions_rva) ||
        !read_le(data, base + 32, names_rva) ||
        !read_le(data, base + 36, ordinals_rva)) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::MalformedTable,
            "Unable to read PE export directory fields."
        ));
    }

    (void)name_rva;

    if (function_count > options_.maximum_symbols ||
        name_count > options_.maximum_symbols) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::ResourceLimitExceeded,
            "PE export table exceeds the configured symbol limit."
        ));
    }

    const auto function_table = rva_to_offset(
        functions_rva,
        function_count * 4U
    );

    const auto name_table = rva_to_offset(
        names_rva,
        name_count * 4U
    );

    const auto ordinal_table = rva_to_offset(
        ordinals_rva,
        name_count * 2U
    );

    if ((function_count != 0 && !function_table) ||
        (name_count != 0 &&
         (!name_table || !ordinal_table))) {
        return std::unexpected(make_error(
            SymbolExtractionErrorCode::MalformedTable,
            "PE export arrays reference invalid RVAs."
        ));
    }

    result.reserve(name_count);

    for (std::uint32_t index = 0;
         index < name_count;
         ++index) {
        std::uint32_t symbol_name_rva = 0;
        std::uint16_t ordinal_index = 0;

        if (!read_le(
                data,
                *name_table + static_cast<std::uint64_t>(index) * 4,
                symbol_name_rva) ||
            !read_le(
                data,
                *ordinal_table + static_cast<std::uint64_t>(index) * 2,
                ordinal_index)) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::MalformedTable,
                "Unable to read PE export name or ordinal."
            ));
        }

        if (ordinal_index >= function_count) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::MalformedTable,
                "PE export ordinal references an invalid function index."
            ));
        }

        std::string symbol_name;
        const auto string_offset = rva_to_offset(symbol_name_rva, 1);

        if (!string_offset ||
            !read_c_string(data, *string_offset, symbol_name)) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::InvalidStringTable,
                "PE export name is not a valid terminated string."
            ));
        }

        std::uint32_t function_rva = 0;

        if (!read_le(
                data,
                *function_table +
                    static_cast<std::uint64_t>(ordinal_index) * 4,
                function_rva)) {
            return std::unexpected(make_error(
                SymbolExtractionErrorCode::MalformedTable,
                "Unable to read PE export function RVA."
            ));
        }

        ExtractedSymbol symbol{};
        symbol.name = std::move(symbol_name);
        symbol.demangled_name = demangle_name(
            symbol.name,
            options_.demangle_cpp
        );
        symbol.address = function_rva;
        symbol.table_index = ordinal_index;
        symbol.type = SymbolType::Export;
        symbol.binding = SymbolBinding::Global;
        symbol.visibility = SymbolVisibility::Default;
        symbol.format = SymbolBinaryFormat::PE;
        symbol.exported = true;

        if (function_rva >= export_directory.virtual_address &&
            static_cast<std::uint64_t>(function_rva) <
                static_cast<std::uint64_t>(
                    export_directory.virtual_address
                ) + export_directory.size) {
            symbol.type = SymbolType::Forwarder;
        }

        if (keep_symbol(symbol, options_)) {
            result.push_back(std::move(symbol));
        }
    }

    return result;
}

const SymbolExtractorOptions& SymbolExtractor::options() const noexcept {
    return options_;
}

const char* to_string(SymbolType type) noexcept {
    switch (type) {
        case SymbolType::NoType: return "no-type";
        case SymbolType::Object: return "object";
        case SymbolType::Function: return "function";
        case SymbolType::Section: return "section";
        case SymbolType::File: return "file";
        case SymbolType::Common: return "common";
        case SymbolType::TLS: return "tls";
        case SymbolType::Import: return "import";
        case SymbolType::Export: return "export";
        case SymbolType::Forwarder: return "forwarder";
        default: return "unknown";
    }
}

const char* to_string(SymbolBinding binding) noexcept {
    switch (binding) {
        case SymbolBinding::Local: return "local";
        case SymbolBinding::Global: return "global";
        case SymbolBinding::Weak: return "weak";
        default: return "unknown";
    }
}

const char* to_string(SymbolVisibility visibility) noexcept {
    switch (visibility) {
        case SymbolVisibility::Default: return "default";
        case SymbolVisibility::Internal: return "internal";
        case SymbolVisibility::Hidden: return "hidden";
        case SymbolVisibility::Protected: return "protected";
        default: return "unknown";
    }
}

} // namespace uncompile
