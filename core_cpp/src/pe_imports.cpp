
#include "uncompile/pe_imports.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t IMPORT_DIRECTORY_INDEX = 1;
constexpr std::size_t IMPORT_DESCRIPTOR_SIZE = 20;

constexpr std::uint16_t PE32_MAGIC = 0x010B;
constexpr std::uint16_t PE32_PLUS_MAGIC = 0x020B;

constexpr std::uint64_t PE32_ORDINAL_FLAG = 0x80000000ULL;
constexpr std::uint64_t PE64_ORDINAL_FLAG = 0x8000000000000000ULL;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t length,
    std::uint64_t total
) noexcept {
    return offset <= total && length <= total - offset;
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
PEImportError make_error(
    PEImportErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PEImportError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

[[nodiscard]]
bool is_pe32_plus(const PEImage& image) noexcept {
    return image.optional_header.magic == PE32_PLUS_MAGIC;
}

[[nodiscard]]
bool is_supported_pe_magic(const PEImage& image) noexcept {
    return image.optional_header.magic == PE32_MAGIC ||
           image.optional_header.magic == PE32_PLUS_MAGIC;
}

} // namespace

PEImportParser::PEImportParser(
    PEImportParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::string, PEImportError>
PEImportParser::read_string(
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint64_t rva
) const {
    auto offset_result = utils.rva_to_file_offset(rva);

    if (!offset_result) {
        return std::unexpected(make_error(
            PEImportErrorCode::AddressTranslationFailed,
            rva,
            "Unable to translate import string RVA: " +
                offset_result.error().message
        ));
    }

    const std::uint64_t offset = *offset_result;

    if (offset >= file_data.size()) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidName,
            rva,
            "Import string begins outside the input file."
        ));
    }

    const std::size_t available =
        file_data.size() - static_cast<std::size_t>(offset);

    const std::size_t limit =
        std::min(available, options_.max_string_length);

    std::string result;
    result.reserve(std::min<std::size_t>(limit, 128));

    for (std::size_t i = 0; i < limit; ++i) {
        const auto character =
            std::to_integer<unsigned char>(
                file_data[static_cast<std::size_t>(offset) + i]
            );

        if (character == 0) {
            return result;
        }

        result.push_back(static_cast<char>(character));
    }

    return std::unexpected(make_error(
        PEImportErrorCode::InvalidName,
        rva,
        "Import string is not null-terminated within the configured limit."
    ));
}

std::expected<std::vector<PEImportSymbol>, PEImportError>
PEImportParser::parse_thunks(
    const PEImage& image,
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint64_t lookup_table_rva,
    std::uint64_t iat_rva,
    std::size_t& total_symbols
) const {
    if (lookup_table_rva == 0 || iat_rva == 0) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidThunk,
            lookup_table_rva,
            "Import lookup table or IAT RVA is zero."
        ));
    }

    const bool pe64 = is_pe32_plus(image);
    const std::size_t thunk_width = pe64 ? 8 : 4;
    const std::uint64_t ordinal_flag =
        pe64 ? PE64_ORDINAL_FLAG : PE32_ORDINAL_FLAG;

    const std::size_t maximum =
        std::min(
            options_.max_symbols_per_library,
            options_.max_total_symbols -
                std::min(total_symbols, options_.max_total_symbols)
        );

    const std::size_t byte_limit =
        options_.max_thunk_bytes / thunk_width;

    const std::size_t symbol_limit =
        std::min(maximum, byte_limit);

    std::vector<PEImportSymbol> symbols;
    symbols.reserve(std::min<std::size_t>(symbol_limit, 256));

    for (std::size_t index = 0; index < symbol_limit; ++index) {
        const std::uint64_t delta =
            static_cast<std::uint64_t>(index) * thunk_width;

        if (lookup_table_rva >
                std::numeric_limits<std::uint64_t>::max() - delta ||
            iat_rva >
                std::numeric_limits<std::uint64_t>::max() - delta) {
            return std::unexpected(make_error(
                PEImportErrorCode::InvalidThunk,
                lookup_table_rva,
                "Thunk RVA arithmetic overflow."
            ));
        }

        const std::uint64_t lookup_rva =
            lookup_table_rva + delta;

        const std::uint64_t current_iat_rva =
            iat_rva + delta;

        auto lookup_offset_result =
            utils.rva_to_file_offset(lookup_rva);

        if (!lookup_offset_result) {
            return std::unexpected(make_error(
                PEImportErrorCode::AddressTranslationFailed,
                lookup_rva,
                "Unable to translate import lookup thunk."
            ));
        }

        const std::uint64_t lookup_offset =
            *lookup_offset_result;

        if (!range_fits(
                lookup_offset,
                thunk_width,
                file_data.size())) {
            return std::unexpected(make_error(
                PEImportErrorCode::InvalidThunk,
                lookup_rva,
                "Thunk entry extends beyond the input file."
            ));
        }

        const std::size_t file_position =
            static_cast<std::size_t>(lookup_offset);

        const std::uint64_t value =
            pe64
                ? read_u64(file_data, file_position)
                : read_u32(file_data, file_position);

        // A zero thunk terminates the lookup table.
        if (value == 0) {
            return symbols;
        }

        PEImportSymbol symbol;
        symbol.lookup_rva = lookup_rva;
        symbol.iat_rva = current_iat_rva;
        symbol.raw_value = value;

        if ((value & ordinal_flag) != 0) {
            symbol.type = PEImportSymbolType::Ordinal;
            symbol.ordinal = static_cast<std::uint16_t>(
                value & 0xFFFFULL
            );
        } else {
            symbol.type = PEImportSymbolType::Name;

            // The non-ordinal thunk value is an RVA to
            // IMAGE_IMPORT_BY_NAME.
            const std::uint64_t name_rva = value;

            auto name_offset_result =
                utils.rva_to_file_offset(name_rva);

            if (!name_offset_result) {
                return std::unexpected(make_error(
                    PEImportErrorCode::AddressTranslationFailed,
                    name_rva,
                    "Unable to translate IMAGE_IMPORT_BY_NAME RVA."
                ));
            }

            const std::uint64_t name_offset =
                *name_offset_result;

            if (!range_fits(name_offset, 2, file_data.size())) {
                return std::unexpected(make_error(
                    PEImportErrorCode::InvalidName,
                    name_rva,
                    "Import hint is outside the input file."
                ));
            }

            symbol.hint = read_u16(
                file_data,
                static_cast<std::size_t>(name_offset)
            );

            if (name_rva >
                std::numeric_limits<std::uint64_t>::max() - 2) {
                return std::unexpected(make_error(
                    PEImportErrorCode::InvalidName,
                    name_rva,
                    "Import name RVA overflow."
                ));
            }

            auto name_result = read_string(
                utils,
                file_data,
                name_rva + 2
            );

            if (!name_result) {
                return std::unexpected(name_result.error());
            }

            symbol.name = std::move(*name_result);
        }

        symbols.push_back(std::move(symbol));
        ++total_symbols;
    }

    return std::unexpected(make_error(
        PEImportErrorCode::ResourceLimitExceeded,
        lookup_table_rva,
        "Thunk table exceeded the configured symbol or byte limit."
    ));
}

std::expected<PEImportLibrary, PEImportError>
PEImportParser::parse_library(
    const PEImage& image,
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint64_t descriptor_offset,
    std::size_t& total_symbols
) const {
    if (!range_fits(
            descriptor_offset,
            IMPORT_DESCRIPTOR_SIZE,
            file_data.size())) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidDescriptor,
            descriptor_offset,
            "Import descriptor extends beyond the input file."
        ));
    }

    const std::size_t offset =
        static_cast<std::size_t>(descriptor_offset);

    const std::uint32_t original_first_thunk =
        read_u32(file_data, offset);

    const std::uint32_t timestamp =
        read_u32(file_data, offset + 4);

    const std::uint32_t forwarder_chain =
        read_u32(file_data, offset + 8);

    const std::uint32_t name_rva =
        read_u32(file_data, offset + 12);

    const std::uint32_t first_thunk =
        read_u32(file_data, offset + 16);

    if (name_rva == 0 || first_thunk == 0) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidDescriptor,
            descriptor_offset,
            "Import descriptor is missing its DLL name or IAT RVA."
        ));
    }

    auto dll_name_result = read_string(
        utils,
        file_data,
        name_rva
    );

    if (!dll_name_result) {
        return std::unexpected(dll_name_result.error());
    }

    PEImportLibrary library;
    library.name = std::move(*dll_name_result);
    library.original_first_thunk = original_first_thunk;
    library.import_lookup_table_rva =
        original_first_thunk != 0
            ? original_first_thunk
            : first_thunk;
    library.import_address_table_rva = first_thunk;
    library.forwarder_chain = forwarder_chain;
    library.timestamp = timestamp;

    if (options_.parse_symbols) {
        auto symbols_result = parse_thunks(
            image,
            utils,
            file_data,
            library.import_lookup_table_rva,
            library.import_address_table_rva,
            total_symbols
        );

        if (!symbols_result) {
            return std::unexpected(symbols_result.error());
        }

        library.symbols = std::move(*symbols_result);
    }

    return library;
}

std::expected<PEImportTable, PEImportError>
PEImportParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidImage,
            0,
            "Cannot parse imports from an empty file."
        ));
    }

    if (!is_supported_pe_magic(image)) {
        return std::unexpected(make_error(
            PEImportErrorCode::UnsupportedFormat,
            0,
            "Unsupported PE optional-header magic."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        IMPORT_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PEImportErrorCode::MissingImportDirectory,
            IMPORT_DIRECTORY_INDEX,
            "The PE image does not contain an import data directory."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            IMPORT_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 ||
        directory.size == 0) {
        return std::unexpected(make_error(
            PEImportErrorCode::MissingImportDirectory,
            directory.virtual_address,
            "The PE import directory is empty."
        ));
    }

    PEImportTable table;
    table.directory_rva = directory.virtual_address;
    table.directory_size = directory.size;

    PEUtils utils(image);

    auto directory_offset_result =
        utils.rva_to_file_offset(directory.virtual_address);

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PEImportErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to translate the import directory RVA."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    const std::uint64_t available_directory_bytes =
        std::min<std::uint64_t>(
            directory.size,
            options_.max_descriptor_bytes
        );

    if (!range_fits(
            directory_offset,
            available_directory_bytes,
            file_data.size())) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidDirectory,
            directory.virtual_address,
            "Import directory exceeds the available file data."
        ));
    }

    const std::size_t descriptor_limit =
        static_cast<std::size_t>(
            available_directory_bytes / IMPORT_DESCRIPTOR_SIZE
        );

    if (descriptor_limit == 0) {
        return std::unexpected(make_error(
            PEImportErrorCode::InvalidDirectory,
            directory.virtual_address,
            "Import directory is too small for a descriptor."
        ));
    }

    std::size_t total_symbols = 0;
    bool found_terminator = false;

    for (std::size_t index = 0;
         index < descriptor_limit;
         ++index) {

        const std::uint64_t descriptor_delta =
            static_cast<std::uint64_t>(index) *
            IMPORT_DESCRIPTOR_SIZE;

        const std::uint64_t descriptor_offset =
            directory_offset + descriptor_delta;

        if (!range_fits(
                descriptor_offset,
                IMPORT_DESCRIPTOR_SIZE,
                file_data.size())) {
            return std::unexpected(make_error(
                PEImportErrorCode::InvalidDescriptor,
                descriptor_offset,
                "Import descriptor is outside the input file."
            ));
        }

        const std::size_t position =
            static_cast<std::size_t>(descriptor_offset);

        const bool is_terminator =
            read_u32(file_data, position) == 0 &&
            read_u32(file_data, position + 4) == 0 &&
            read_u32(file_data, position + 8) == 0 &&
            read_u32(file_data, position + 12) == 0 &&
            read_u32(file_data, position + 16) == 0;

        if (is_terminator) {
            found_terminator = true;
            break;
        }

        if (table.libraries.size() >= options_.max_libraries) {
            return std::unexpected(make_error(
                PEImportErrorCode::ResourceLimitExceeded,
                descriptor_offset,
                "Import library count exceeded the configured limit."
            ));
        }

        auto library_result = parse_library(
            image,
            utils,
            file_data,
            descriptor_offset,
            total_symbols
        );

        if (!library_result) {
            return std::unexpected(library_result.error());
        }

        if (options_.reject_duplicate_libraries) {
            const bool duplicate = std::any_of(
                table.libraries.begin(),
                table.libraries.end(),
                [&](const PEImportLibrary& existing) {
                    return existing.name == library_result->name;
                }
            );

            if (duplicate) {
                return std::unexpected(make_error(
                    PEImportErrorCode::InvalidDescriptor,
                    descriptor_offset,
                    "Duplicate imported DLL descriptor encountered."
                ));
            }
        }

        table.libraries.push_back(
            std::move(*library_result)
        );
    }

    if (!found_terminator) {
        return std::unexpected(make_error(
            PEImportErrorCode::UnterminatedTable,
            directory.virtual_address,
            "Import descriptor table has no null terminator within its bounds."
        ));
    }

    table.total_symbols = total_symbols;
    return table;
}

} // namespace uncompile
