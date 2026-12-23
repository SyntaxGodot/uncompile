#include "uncompile/pe_delay_imports.hpp"

#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t DELAY_IMPORT_DIRECTORY_INDEX = 13;
constexpr std::size_t DELAY_IMPORT_DESCRIPTOR_SIZE = 32;

constexpr std::uint32_t DELAY_IMPORT_ATTRIBUTE_RVA = 0x1;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

[[nodiscard]]
std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8)
    );
}

[[nodiscard]]
std::uint32_t read_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint32_t value = 0;

    for (std::size_t i = 0; i < 4; ++i) {
        value |=
            static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(data[offset + i])
            ) << (i * 8);
    }

    return value;
}

[[nodiscard]]
std::uint64_t read_u64(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint64_t value = 0;

    for (std::size_t i = 0; i < 8; ++i) {
        value |=
            static_cast<std::uint64_t>(
                std::to_integer<std::uint8_t>(data[offset + i])
            ) << (i * 8);
    }

    return value;
}

[[nodiscard]]
PEDelayImportError make_error(
    PEDelayImportErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PEDelayImportError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

[[nodiscard]]
bool is_zero_descriptor(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    for (std::size_t i = 0; i < DELAY_IMPORT_DESCRIPTOR_SIZE; ++i) {
        if (data[offset + i] != std::byte{0}) {
            return false;
        }
    }

    return true;
}

} // namespace

PEDelayImportParser::PEDelayImportParser(
    PEDelayImportParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::string, PEDelayImportError>
PEDelayImportParser::read_string(
    std::span<const std::byte> file_data,
    std::uint64_t offset,
    std::uint64_t limit
) const {
    if (offset >= file_data.size() || limit > file_data.size()) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::InvalidDllName,
            offset,
            "String offset is outside the input file."
        ));
    }

    if (offset >= limit) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::InvalidDllName,
            offset,
            "String has no available bytes."
        ));
    }

    const std::uint64_t available = limit - offset;

    const std::uint64_t scan_length = std::min<std::uint64_t>(
        available,
        options_.max_string_length
    );

    std::string result;
    result.reserve(static_cast<std::size_t>(
        std::min<std::uint64_t>(scan_length, 512)
    ));

    for (std::uint64_t i = 0; i < scan_length; ++i) {
        const auto character = std::to_integer<std::uint8_t>(
            file_data[static_cast<std::size_t>(offset + i)]
        );

        if (character == 0) {
            if (result.empty()) {
                return std::unexpected(make_error(
                    PEDelayImportErrorCode::InvalidDllName,
                    offset,
                    "String is empty."
                ));
            }

            return result;
        }

        result.push_back(static_cast<char>(character));
    }

    return std::unexpected(make_error(
        PEDelayImportErrorCode::InvalidDllName,
        offset,
        "String is not null-terminated within the configured limit."
    ));
}

std::expected<std::uint64_t, PEDelayImportError>
PEDelayImportParser::resolve_address(
    const PEImage& image,
    std::uint32_t address,
    bool uses_rva
) const {
    if (address == 0) {
        return std::uint64_t{0};
    }

    if (uses_rva) {
        return static_cast<std::uint64_t>(address);
    }

    PEUtils utils(image);

    auto translated = utils.virtual_address_to_rva(address);

    if (!translated) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::AddressTranslationFailed,
            address,
            "Unable to translate legacy delay-import VA into an RVA."
        ));
    }

    if (*translated > std::numeric_limits<std::uint32_t>::max()) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::AddressTranslationFailed,
            address,
            "Translated delay-import RVA exceeds the PE address width."
        ));
    }

    return *translated;
}

std::expected<std::vector<PEDelayImportSymbol>, PEDelayImportError>
PEDelayImportParser::parse_thunks(
    const PEImage& image,
    std::span<const std::byte> file_data,
    std::uint32_t lookup_table_rva,
    std::uint32_t iat_rva,
    bool uses_rva,
    std::size_t remaining_symbol_budget
) const {
    if (lookup_table_rva == 0) {
        return std::vector<PEDelayImportSymbol>{};
    }

    const bool is_pe32_plus =
        image.optional_header.magic == 0x20B;

    const std::size_t thunk_width = is_pe32_plus ? 8 : 4;

    const std::uint64_t ordinal_flag = is_pe32_plus
        ? 0x8000000000000000ULL
        : 0x80000000ULL;

    const std::uint64_t ordinal_mask = 0xFFFFULL;

    auto lookup_rva_result = resolve_address(
        image,
        lookup_table_rva,
        uses_rva
    );

    if (!lookup_rva_result) {
        return std::unexpected(lookup_rva_result.error());
    }

    const std::uint64_t lookup_rva = *lookup_rva_result;

    PEUtils utils(image);

    auto lookup_offset_result =
        utils.rva_to_file_offset(lookup_rva);

    if (!lookup_offset_result) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::AddressTranslationFailed,
            lookup_rva,
            "Unable to resolve delay-import lookup table."
        ));
    }

    const std::uint64_t lookup_offset = *lookup_offset_result;

    std::uint64_t iat_offset = 0;
    bool has_iat = false;

    if (iat_rva != 0) {
        auto iat_rva_result = resolve_address(
            image,
            iat_rva,
            uses_rva
        );

        if (!iat_rva_result) {
            return std::unexpected(iat_rva_result.error());
        }

        auto translated = utils.rva_to_file_offset(
            *iat_rva_result
        );

        if (translated) {
            iat_offset = *translated;
            has_iat = true;
        }
    }

    std::vector<PEDelayImportSymbol> symbols;

    const std::size_t maximum_symbols = std::min(
        options_.max_symbols_per_library,
        remaining_symbol_budget
    );

    symbols.reserve(std::min<std::size_t>(
        maximum_symbols,
        256
    ));

    for (std::size_t index = 0;
         index < maximum_symbols;
         ++index) {

        if (index >
            std::numeric_limits<std::uint64_t>::max() / thunk_width) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidThunkTable,
                lookup_rva,
                "Thunk-table offset overflow."
            ));
        }

        const std::uint64_t delta =
            static_cast<std::uint64_t>(index) * thunk_width;

        if (!range_fits(
                lookup_offset + delta,
                thunk_width,
                file_data.size())) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidThunkTable,
                lookup_offset + delta,
                "Lookup thunk exceeds the input file."
            ));
        }

        const std::size_t entry_offset =
            static_cast<std::size_t>(lookup_offset + delta);

        const std::uint64_t value = is_pe32_plus
            ? read_u64(file_data, entry_offset)
            : read_u32(file_data, entry_offset);

        if (value == 0) {
            return symbols;
        }

        PEDelayImportSymbol symbol;
        symbol.lookup_value = value;

        if (has_iat) {
            if (!range_fits(
                    iat_offset + delta,
                    thunk_width,
                    file_data.size())) {
                return std::unexpected(make_error(
                    PEDelayImportErrorCode::InvalidThunkTable,
                    iat_offset + delta,
                    "IAT entry exceeds the input file."
                ));
            }

            symbol.iat_rva =
                *resolve_address(image, iat_rva, uses_rva) + delta;
        }

        if ((value & ordinal_flag) != 0) {
            symbol.type = PEDelayImportSymbolType::Ordinal;
            symbol.ordinal = static_cast<std::uint16_t>(
                value & ordinal_mask
            );

            symbols.push_back(std::move(symbol));
            continue;
        }

        if (value > std::numeric_limits<std::uint32_t>::max()) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidImportName,
                value,
                "Import-by-name reference exceeds the PE32 address width."
            ));
        }

        auto name_rva_result = resolve_address(
            image,
            static_cast<std::uint32_t>(value),
            uses_rva
        );

        if (!name_rva_result) {
            return std::unexpected(name_rva_result.error());
        }

        auto name_offset_result =
            utils.rva_to_file_offset(*name_rva_result);

        if (!name_offset_result) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::AddressTranslationFailed,
                *name_rva_result,
                "Unable to resolve import-by-name record."
            ));
        }

        const std::uint64_t name_offset = *name_offset_result;

        if (!range_fits(name_offset, 2, file_data.size())) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidImportName,
                name_offset,
                "Import-by-name hint is truncated."
            ));
        }

        symbol.hint = read_u16(
            file_data,
            static_cast<std::size_t>(name_offset)
        );

        auto name_result = read_string(
            file_data,
            name_offset + 2,
            file_data.size()
        );

        if (!name_result) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidImportName,
                name_offset + 2,
                name_result.error().message
            ));
        }

        symbol.type = PEDelayImportSymbolType::Named;
        symbol.name = std::move(*name_result);

        symbols.push_back(std::move(symbol));
    }

    return std::unexpected(make_error(
        PEDelayImportErrorCode::ResourceLimitExceeded,
        lookup_rva,
        "Delay-import thunk table exceeded the configured symbol limit."
    ));
}

std::expected<PEDelayImportTable, PEDelayImportError>
PEDelayImportParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::InvalidImage,
            0,
            "Cannot parse delay imports from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        DELAY_IMPORT_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::MissingDelayImportDirectory,
            DELAY_IMPORT_DIRECTORY_INDEX,
            "PE image has no delay-import directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            DELAY_IMPORT_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 || directory.size == 0) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::MissingDelayImportDirectory,
            directory.virtual_address,
            "PE delay-import directory is empty."
        ));
    }

    if (directory.size < DELAY_IMPORT_DESCRIPTOR_SIZE) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::InvalidDirectory,
            directory.virtual_address,
            "Delay-import directory is smaller than one descriptor."
        ));
    }

    PEUtils utils(image);

    auto directory_offset_result =
        utils.rva_to_file_offset(directory.virtual_address);

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to translate delay-import directory RVA."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    if (!range_fits(
            directory_offset,
            directory.size,
            file_data.size())) {
        return std::unexpected(make_error(
            PEDelayImportErrorCode::InvalidDirectory,
            directory_offset,
            "Delay-import directory exceeds the input file."
        ));
    }

    PEDelayImportTable result;
    result.directory_rva = directory.virtual_address;
    result.directory_size = directory.size;

    std::size_t total_symbols = 0;

    const std::size_t maximum_descriptors =
        static_cast<std::size_t>(
            directory.size / DELAY_IMPORT_DESCRIPTOR_SIZE
        );

    for (std::size_t index = 0;
         index < maximum_descriptors;
         ++index) {

        const std::uint64_t descriptor_offset =
            directory_offset +
            index * DELAY_IMPORT_DESCRIPTOR_SIZE;

        const std::size_t offset =
            static_cast<std::size_t>(descriptor_offset);

        if (!range_fits(
                descriptor_offset,
                DELAY_IMPORT_DESCRIPTOR_SIZE,
                file_data.size())) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidDescriptor,
                descriptor_offset,
                "Delay-import descriptor is truncated."
            ));
        }

        if (is_zero_descriptor(file_data, offset)) {
            return result;
        }

        if (result.libraries.size() >= options_.max_libraries) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::ResourceLimitExceeded,
                descriptor_offset,
                "Delay-import library limit exceeded."
            ));
        }

        const std::uint32_t attributes =
            read_u32(file_data, offset);

        const bool uses_rva =
            (attributes & DELAY_IMPORT_ATTRIBUTE_RVA) != 0;

        if ((attributes & ~DELAY_IMPORT_ATTRIBUTE_RVA) != 0) {
            if (options_.reject_invalid_descriptors) {
                return std::unexpected(make_error(
                    PEDelayImportErrorCode::InvalidDescriptorAttributes,
                    descriptor_offset,
                    "Delay-import descriptor contains unsupported attribute bits."
                ));
            }
        }

        const std::uint32_t raw_name =
            read_u32(file_data, offset + 4);

        const std::uint32_t raw_module_handle =
            read_u32(file_data, offset + 8);

        const std::uint32_t raw_iat =
            read_u32(file_data, offset + 12);

        const std::uint32_t raw_lookup =
            read_u32(file_data, offset + 16);

        const std::uint32_t raw_bound_iat =
            read_u32(file_data, offset + 20);

        const std::uint32_t raw_unload_iat =
            read_u32(file_data, offset + 24);

        const std::uint32_t timestamp =
            read_u32(file_data, offset + 28);

        auto name_rva_result =
            resolve_address(image, raw_name, uses_rva);

        if (!name_rva_result || *name_rva_result == 0) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::InvalidDllName,
                raw_name,
                "Delay-import descriptor has an invalid DLL-name address."
            ));
        }

        auto name_offset_result =
            utils.rva_to_file_offset(*name_rva_result);

        if (!name_offset_result) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::AddressTranslationFailed,
                *name_rva_result,
                "Unable to resolve delay-import DLL name."
            ));
        }

        auto library_name_result = read_string(
            file_data,
            *name_offset_result,
            file_data.size()
        );

        if (!library_name_result) {
            return std::unexpected(library_name_result.error());
        }

        auto module_handle_result =
            resolve_address(image, raw_module_handle, uses_rva);

        auto iat_result =
            resolve_address(image, raw_iat, uses_rva);

        auto lookup_result =
            resolve_address(image, raw_lookup, uses_rva);

        auto bound_iat_result =
            resolve_address(image, raw_bound_iat, uses_rva);

        auto unload_iat_result =
            resolve_address(image, raw_unload_iat, uses_rva);

        if (!module_handle_result || !iat_result ||
            !lookup_result || !bound_iat_result ||
            !unload_iat_result) {
            return std::unexpected(make_error(
                PEDelayImportErrorCode::AddressTranslationFailed,
                descriptor_offset,
                "Unable to translate one or more delay-import descriptor addresses."
            ));
        }

        if (options_.parse_symbols && *lookup_result != 0) {
            const std::size_t remaining_budget =
                options_.max_total_symbols -
                std::min(total_symbols, options_.max_total_symbols);

            auto symbols_result = parse_thunks(
                image,
                file_data,
                raw_lookup,
                raw_iat,
                uses_rva,
                remaining_budget
            );

            if (!symbols_result) {
                return std::unexpected(symbols_result.error());
            }

            total_symbols += symbols_result->size();

            PEDelayImportLibrary library;

            library.name = std::move(*library_name_result);
            library.attributes = attributes;
            library.descriptor_rva = static_cast<std::uint32_t>(
                directory.virtual_address +
                index * DELAY_IMPORT_DESCRIPTOR_SIZE
            );
            library.name_rva = static_cast<std::uint32_t>(
                *name_rva_result
            );
            library.module_handle_rva = static_cast<std::uint32_t>(
                *module_handle_result
            );
            library.iat_rva = static_cast<std::uint32_t>(*iat_result);
            library.lookup_table_rva = static_cast<std::uint32_t>(
                *lookup_result
            );
            library.bound_iat_rva = static_cast<std::uint32_t>(
                *bound_iat_result
            );
            library.unload_iat_rva = static_cast<std::uint32_t>(
                *unload_iat_result
            );
            library.timestamp = timestamp;
            library.uses_rva_addresses = uses_rva;
            library.symbols = std::move(*symbols_result);

            result.libraries.push_back(std::move(library));
        } else {
            PEDelayImportLibrary library;

            library.name = std::move(*library_name_result);
            library.attributes = attributes;
            library.descriptor_rva = static_cast<std::uint32_t>(
                directory.virtual_address +
                index * DELAY_IMPORT_DESCRIPTOR_SIZE
            );
            library.name_rva = static_cast<std::uint32_t>(
                *name_rva_result
            );
            library.module_handle_rva = static_cast<std::uint32_t>(
                *module_handle_result
            );
            library.iat_rva = static_cast<std::uint32_t>(*iat_result);
            library.lookup_table_rva = static_cast<std::uint32_t>(
                *lookup_result
            );
            library.bound_iat_rva = static_cast<std::uint32_t>(
                *bound_iat_result
            );
            library.unload_iat_rva = static_cast<std::uint32_t>(
                *unload_iat_result
            );
            library.timestamp = timestamp;
            library.uses_rva_addresses = uses_rva;

            result.libraries.push_back(std::move(library));
        }
    }

    return std::unexpected(make_error(
        PEDelayImportErrorCode::InvalidDirectory,
        directory_offset,
        "Delay-import directory has no terminating null descriptor."
    ));
}

} // namespace uncompile
