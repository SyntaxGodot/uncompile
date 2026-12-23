#include "uncompile/pe_exports.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace uncompile {
namespace {

constexpr std::size_t EXPORT_DIRECTORY_INDEX = 0;
constexpr std::size_t EXPORT_DIRECTORY_SIZE = 40;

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
PEExportError make_error(
    PEExportErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PEExportError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

} // namespace

PEExportParser::PEExportParser(
    PEExportParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::string, PEExportError>
PEExportParser::read_string(
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint64_t rva,
    PEExportErrorCode error_code
) const {
    auto offset_result = utils.rva_to_file_offset(rva);

    if (!offset_result) {
        return std::unexpected(make_error(
            PEExportErrorCode::AddressTranslationFailed,
            rva,
            "Unable to translate export string RVA: " +
                offset_result.error().message
        ));
    }

    const std::uint64_t offset = *offset_result;

    if (offset >= file_data.size()) {
        return std::unexpected(make_error(
            error_code,
            rva,
            "Export string starts outside the input file."
        ));
    }

    const std::size_t available =
        file_data.size() - static_cast<std::size_t>(offset);

    const std::size_t limit =
        std::min(available, options_.max_string_length);

    std::string result;
    result.reserve(std::min<std::size_t>(limit, 128));

    for (std::size_t i = 0; i < limit; ++i) {
        const auto value = std::to_integer<std::uint8_t>(
            file_data[static_cast<std::size_t>(offset) + i]
        );

        if (value == 0) {
            return result;
        }

        result.push_back(static_cast<char>(value));
    }

    return std::unexpected(make_error(
        error_code,
        rva,
        "Export string is not null-terminated within the configured limit."
    ));
}

std::expected<std::vector<std::uint32_t>, PEExportError>
PEExportParser::read_u32_table(
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint64_t table_rva,
    std::size_t count
) const {
    if (count > options_.max_exports) {
        return std::unexpected(make_error(
            PEExportErrorCode::ResourceLimitExceeded,
            table_rva,
            "32-bit export table exceeds the configured entry limit."
        ));
    }

    if (count > options_.max_table_bytes / sizeof(std::uint32_t)) {
        return std::unexpected(make_error(
            PEExportErrorCode::ResourceLimitExceeded,
            table_rva,
            "32-bit export table exceeds the configured byte limit."
        ));
    }

    if (count == 0) {
        return std::vector<std::uint32_t>{};
    }

    const std::uint64_t byte_count =
        static_cast<std::uint64_t>(count) * sizeof(std::uint32_t);

    if (!utils.is_valid_rva_range(table_rva, byte_count)) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidAddressTable,
            table_rva,
            "32-bit export table is not fully file-backed."
        ));
    }

    auto offset_result = utils.rva_to_file_offset(table_rva);

    if (!offset_result) {
        return std::unexpected(make_error(
            PEExportErrorCode::AddressTranslationFailed,
            table_rva,
            "Unable to translate 32-bit export table RVA."
        ));
    }

    const std::uint64_t offset = *offset_result;

    if (!range_fits(offset, byte_count, file_data.size())) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidAddressTable,
            table_rva,
            "32-bit export table exceeds the input file."
        ));
    }

    std::vector<std::uint32_t> result;
    result.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t position =
            static_cast<std::size_t>(offset) +
            i * sizeof(std::uint32_t);

        result.push_back(read_u32(file_data, position));
    }

    return result;
}

std::expected<std::vector<std::uint16_t>, PEExportError>
PEExportParser::read_u16_table(
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint64_t table_rva,
    std::size_t count
) const {
    if (count > options_.max_named_exports) {
        return std::unexpected(make_error(
            PEExportErrorCode::ResourceLimitExceeded,
            table_rva,
            "Ordinal table exceeds the configured entry limit."
        ));
    }

    if (count > options_.max_table_bytes / sizeof(std::uint16_t)) {
        return std::unexpected(make_error(
            PEExportErrorCode::ResourceLimitExceeded,
            table_rva,
            "Ordinal table exceeds the configured byte limit."
        ));
    }

    if (count == 0) {
        return std::vector<std::uint16_t>{};
    }

    const std::uint64_t byte_count =
        static_cast<std::uint64_t>(count) * sizeof(std::uint16_t);

    if (!utils.is_valid_rva_range(table_rva, byte_count)) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidOrdinalTable,
            table_rva,
            "Ordinal table is not fully file-backed."
        ));
    }

    auto offset_result = utils.rva_to_file_offset(table_rva);

    if (!offset_result) {
        return std::unexpected(make_error(
            PEExportErrorCode::AddressTranslationFailed,
            table_rva,
            "Unable to translate ordinal table RVA."
        ));
    }

    const std::uint64_t offset = *offset_result;

    if (!range_fits(offset, byte_count, file_data.size())) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidOrdinalTable,
            table_rva,
            "Ordinal table exceeds the input file."
        ));
    }

    std::vector<std::uint16_t> result;
    result.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t position =
            static_cast<std::size_t>(offset) +
            i * sizeof(std::uint16_t);

        result.push_back(read_u16(file_data, position));
    }

    return result;
}

std::expected<PEExportDirectory, PEExportError>
PEExportParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidImage,
            0,
            "Cannot parse exports from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        EXPORT_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PEExportErrorCode::MissingExportDirectory,
            EXPORT_DIRECTORY_INDEX,
            "The PE image has no export data-directory entry."
        ));
    }

    const auto& data_directory =
        image.optional_header.data_directories[
            EXPORT_DIRECTORY_INDEX
        ];

    if (data_directory.virtual_address == 0 ||
        data_directory.size == 0) {
        return std::unexpected(make_error(
            PEExportErrorCode::MissingExportDirectory,
            data_directory.virtual_address,
            "The PE export directory is empty."
        ));
    }

    if (data_directory.size < EXPORT_DIRECTORY_SIZE) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidDirectory,
            data_directory.virtual_address,
            "Export directory is smaller than IMAGE_EXPORT_DIRECTORY."
        ));
    }

    PEUtils utils(image);

    if (!utils.is_valid_rva_range(
            data_directory.virtual_address,
            EXPORT_DIRECTORY_SIZE)) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidDirectory,
            data_directory.virtual_address,
            "Export directory is not fully file-backed."
        ));
    }

    auto directory_offset_result =
        utils.rva_to_file_offset(data_directory.virtual_address);

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PEExportErrorCode::AddressTranslationFailed,
            data_directory.virtual_address,
            "Unable to translate export directory RVA."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    if (!range_fits(
            directory_offset,
            EXPORT_DIRECTORY_SIZE,
            file_data.size())) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidDirectory,
            data_directory.virtual_address,
            "Export directory exceeds the input file."
        ));
    }

    const std::size_t offset =
        static_cast<std::size_t>(directory_offset);

    PEExportDirectory result;

    result.characteristics = read_u32(file_data, offset);
    result.timestamp = read_u32(file_data, offset + 4);
    result.major_version = read_u16(file_data, offset + 8);
    result.minor_version = read_u16(file_data, offset + 10);

    const std::uint32_t module_name_rva =
        read_u32(file_data, offset + 12);

    result.ordinal_base = read_u32(file_data, offset + 16);
    result.address_table_entries = read_u32(file_data, offset + 20);
    result.name_pointer_count = read_u32(file_data, offset + 24);

    result.export_address_table_rva =
        read_u32(file_data, offset + 28);

    result.name_pointer_table_rva =
        read_u32(file_data, offset + 32);

    result.ordinal_table_rva =
        read_u32(file_data, offset + 36);

    if (result.address_table_entries > options_.max_exports ||
        result.name_pointer_count > options_.max_named_exports) {
        return std::unexpected(make_error(
            PEExportErrorCode::ResourceLimitExceeded,
            data_directory.virtual_address,
            "Export counts exceed configured parser limits."
        ));
    }

    if (result.name_pointer_count > result.address_table_entries) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidOrdinalTable,
            result.name_pointer_table_rva,
            "Named export count exceeds the address-table entry count."
        ));
    }

    if (result.address_table_entries != 0 &&
        result.export_address_table_rva == 0) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidAddressTable,
            result.export_address_table_rva,
            "Export Address Table RVA is zero."
        ));
    }

    if (result.name_pointer_count != 0 &&
        (result.name_pointer_table_rva == 0 ||
         result.ordinal_table_rva == 0)) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidNamePointerTable,
            result.name_pointer_table_rva,
            "Export name or ordinal table RVA is zero."
        ));
    }

    if (module_name_rva != 0) {
        auto module_name_result = read_string(
            utils,
            file_data,
            module_name_rva,
            PEExportErrorCode::InvalidExportName
        );

        if (!module_name_result) {
            return std::unexpected(module_name_result.error());
        }

        result.module_name = std::move(*module_name_result);
    }

    auto address_table_result = read_u32_table(
        utils,
        file_data,
        result.export_address_table_rva,
        result.address_table_entries
    );

    if (!address_table_result) {
        auto error = address_table_result.error();
        error.code = PEExportErrorCode::InvalidAddressTable;
        return std::unexpected(std::move(error));
    }

    std::vector<std::uint32_t> name_rvas;
    std::vector<std::uint16_t> name_ordinals;

    if (options_.parse_names && result.name_pointer_count != 0) {
        auto names_result = read_u32_table(
            utils,
            file_data,
            result.name_pointer_table_rva,
            result.name_pointer_count
        );

        if (!names_result) {
            auto error = names_result.error();
            error.code = PEExportErrorCode::InvalidNamePointerTable;
            return std::unexpected(std::move(error));
        }

        auto ordinals_result = read_u16_table(
            utils,
            file_data,
            result.ordinal_table_rva,
            result.name_pointer_count
        );

        if (!ordinals_result) {
            return std::unexpected(ordinals_result.error());
        }

        name_rvas = std::move(*names_result);
        name_ordinals = std::move(*ordinals_result);
    }

    if (result.address_table_entries == 0) {
        return result;
    }

    if (result.ordinal_base >
        std::numeric_limits<std::uint32_t>::max() -
            (result.address_table_entries - 1)) {
        return std::unexpected(make_error(
            PEExportErrorCode::InvalidExportDirectory,
            result.ordinal_base,
            "Export ordinal range overflows a 32-bit ordinal."
        ));
    }

    result.symbols.resize(result.address_table_entries);

    for (std::size_t index = 0;
         index < result.address_table_entries;
         ++index) {
        const std::uint32_t function_rva =
            (*address_table_result)[index];

        auto& symbol = result.symbols[index];

        symbol.ordinal =
            result.ordinal_base + static_cast<std::uint32_t>(index);

        symbol.address_table_index =
            static_cast<std::uint32_t>(index);

        symbol.function_rva = function_rva;

        if (function_rva == 0) {
            symbol.type = PEExportType::Unknown;
            continue;
        }

        const std::uint64_t export_start =
            data_directory.virtual_address;

        const std::uint64_t export_size =
            data_directory.size;

        const bool in_export_directory =
            function_rva >= export_start &&
            static_cast<std::uint64_t>(function_rva) - export_start <
                export_size;

        if (in_export_directory && options_.parse_forwarders) {
            auto forwarder_result = read_string(
                utils,
                file_data,
                function_rva,
                PEExportErrorCode::InvalidForwarder
            );

            if (!forwarder_result) {
                return std::unexpected(forwarder_result.error());
            }

            symbol.forwarder = std::move(*forwarder_result);
            symbol.type = PEExportType::Forwarder;
        } else {
            symbol.type = PEExportType::Unknown;
        }
    }

    if (options_.parse_names) {
        for (std::size_t i = 0; i < name_rvas.size(); ++i) {
            const std::uint16_t address_index = name_ordinals[i];

            if (address_index >= result.symbols.size()) {
                if (options_.strict_ordinal_indexes) {
                    return std::unexpected(make_error(
                        PEExportErrorCode::InvalidOrdinalTable,
                        result.ordinal_table_rva,
                        "Name ordinal index references outside the Export Address Table."
                    ));
                }

                continue;
            }

            auto name_result = read_string(
                utils,
                file_data,
                name_rvas[i],
                PEExportErrorCode::InvalidExportName
            );

            if (!name_result) {
                return std::unexpected(name_result.error());
            }

            auto& symbol = result.symbols[address_index];

            if (symbol.has_name) {
                return std::unexpected(make_error(
                    PEExportErrorCode::InvalidNamePointerTable,
                    name_rvas[i],
                    "Multiple export names reference the same EAT entry."
                ));
            }

            symbol.name = std::move(*name_result);
            symbol.has_name = true;
        }
    }

    if (!options_.include_ordinal_only_exports) {
        std::erase_if(
            result.symbols,
            [](const PEExportSymbol& symbol) {
                return !symbol.has_name;
            }
        );
    }

    return result;
}

} // namespace uncompile
