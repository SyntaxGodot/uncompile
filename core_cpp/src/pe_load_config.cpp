#include "uncompile/pe_load_config.hpp"

#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t LOAD_CONFIG_DIRECTORY_INDEX = 10;

constexpr std::uint32_t GUARD_CF_INSTRUMENTED = 0x00000100U;
constexpr std::uint32_t GUARD_CF_FUNCTION_TABLE_PRESENT = 0x00000400U;
constexpr std::uint32_t GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT = 0x00004000U;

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
PELoadConfigError make_error(
    PELoadConfigErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PELoadConfigError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

} // namespace

PELoadConfigParser::PELoadConfigParser(
    PELoadConfigParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::uint64_t, PELoadConfigError>
PELoadConfigParser::va_to_rva(
    const PEImage& image,
    std::uint64_t virtual_address
) const {
    if (virtual_address == 0) {
        return std::uint64_t{0};
    }

    PEUtils utils(image);
    auto result = utils.virtual_address_to_rva(virtual_address);

    if (!result) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::AddressTranslationFailed,
            virtual_address,
            "Unable to translate load-configuration virtual address."
        ));
    }

    return *result;
}

std::expected<std::uint64_t, PELoadConfigError>
PELoadConfigParser::va_to_file_offset(
    const PEImage& image,
    std::uint64_t virtual_address,
    std::uint64_t size
) const {
    auto rva_result = va_to_rva(image, virtual_address);

    if (!rva_result) {
        return std::unexpected(rva_result.error());
    }

    PEUtils utils(image);
    auto result = utils.rva_to_file_offset(*rva_result, size);

    if (!result) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::AddressTranslationFailed,
            virtual_address,
            "Load-configuration address is not backed by file data."
        ));
    }

    return *result;
}

PELoadConfigVersion PELoadConfigParser::classify_version(
    std::uint32_t declared_size,
    bool is_pe32_plus
) const noexcept {
    (void)is_pe32_plus;

    // These are approximate structure-generation milestones.
    // Size alone cannot reliably identify the target Windows version.
    if (declared_size >= 320) {
        return PELoadConfigVersion::Windows11;
    }

    if (declared_size >= 192) {
        return PELoadConfigVersion::Windows10;
    }

    if (declared_size >= 148) {
        return PELoadConfigVersion::Windows8;
    }

    if (declared_size >= 104) {
        return PELoadConfigVersion::Windows7;
    }

    if (declared_size >= 72) {
        return PELoadConfigVersion::WindowsVista;
    }

    if (declared_size >= 64) {
        return PELoadConfigVersion::WindowsXP;
    }

    return PELoadConfigVersion::Unknown;
}

std::expected<PELoadConfigTable, PELoadConfigError>
PELoadConfigParser::parse_table(
    const PEImage& image,
    std::span<const std::byte> file_data,
    std::uint64_t table_va,
    std::uint64_t entry_count,
    std::uint32_t entry_size,
    bool decode_rva_entries
) const {
    PELoadConfigTable result;

    result.virtual_address = table_va;
    result.entry_count = entry_count;
    result.entry_size = entry_size;
    result.present = table_va != 0 && entry_count != 0;

    if (!result.present) {
        return result;
    }

    if (entry_size == 0 ||
        entry_count > options_.max_table_entries ||
        entry_count >
            std::numeric_limits<std::uint64_t>::max() / entry_size) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::ResourceLimitExceeded,
            table_va,
            "Load-configuration table exceeds configured limits."
        ));
    }

    const std::uint64_t table_size =
        entry_count * entry_size;

    if (table_size > options_.max_table_size) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::ResourceLimitExceeded,
            table_va,
            "Load-configuration table is too large."
        ));
    }

    auto rva_result = va_to_rva(image, table_va);

    if (!rva_result) {
        return std::unexpected(rva_result.error());
    }

    result.rva = *rva_result;

    auto offset_result = va_to_file_offset(
        image,
        table_va,
        table_size
    );

    if (!offset_result) {
        if (options_.validate_table_addresses) {
            return std::unexpected(make_error(
                PELoadConfigErrorCode::InvalidTable,
                table_va,
                "Load-configuration table is not fully file-backed."
            ));
        }

        return result;
    }

    result.file_offset = *offset_result;

    if (!range_fits(
            result.file_offset,
            table_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::InvalidTable,
            result.file_offset,
            "Load-configuration table exceeds the file boundary."
        ));
    }

    result.file_backed = true;

    result.entries.reserve(
        static_cast<std::size_t>(entry_count)
    );

    for (std::uint64_t index = 0;
         index < entry_count;
         ++index) {

        const std::uint64_t entry_offset =
            result.file_offset +
            index * entry_size;

        const std::size_t offset =
            static_cast<std::size_t>(entry_offset);

        std::uint64_t value = 0;

        if (entry_size >= 8) {
            value = read_u64(file_data, offset);
        } else if (entry_size >= 4) {
            value = read_u32(file_data, offset);
        } else if (entry_size >= 2) {
            value = read_u16(file_data, offset);
        } else {
            value = std::to_integer<std::uint8_t>(
                file_data[offset]
            );
        }

        if (decode_rva_entries) {
            // Guard CF entries contain a 4-byte RVA followed by
            // optional metadata encoded in the remaining entry bits.
            value &= 0xFFFFFFFFULL;
        }

        result.entries.push_back(value);
    }

    return result;
}

std::expected<PELoadConfigDirectory, PELoadConfigError>
PELoadConfigParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::InvalidImage,
            0,
            "Cannot parse load configuration from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        LOAD_CONFIG_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::MissingDirectory,
            LOAD_CONFIG_DIRECTORY_INDEX,
            "PE image does not contain a load-configuration directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            LOAD_CONFIG_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 || directory.size == 0) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::MissingDirectory,
            directory.virtual_address,
            "PE load-configuration directory is absent."
        ));
    }

    const bool is_pe32_plus =
        image.optional_header.magic == 0x20B;

    const std::size_t minimum_size = 4;

    if (directory.size < minimum_size) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::InvalidDirectorySize,
            directory.virtual_address,
            "Load-configuration directory is too small to contain its Size field."
        ));
    }

    PEUtils utils(image);

    auto directory_offset_result = utils.rva_to_file_offset(
        directory.virtual_address,
        minimum_size
    );

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to map load-configuration directory."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    if (!range_fits(
            directory_offset,
            minimum_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::InvalidDirectory,
            directory_offset,
            "Load-configuration Size field exceeds file bounds."
        ));
    }

    const std::uint32_t declared_size = read_u32(
        file_data,
        static_cast<std::size_t>(directory_offset)
    );

    if (declared_size < minimum_size ||
        declared_size > directory.size) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::InvalidDirectorySize,
            directory.virtual_address,
            "Declared load-configuration size is inconsistent with its data directory."
        ));
    }

    auto full_directory_offset = utils.rva_to_file_offset(
        directory.virtual_address,
        declared_size
    );

    if (!full_directory_offset ||
        !range_fits(
            *full_directory_offset,
            declared_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PELoadConfigErrorCode::InvalidDirectory,
            directory.virtual_address,
            "Complete load-configuration structure is not file-backed."
        ));
    }

    const std::size_t base =
        static_cast<std::size_t>(*full_directory_offset);

    const std::size_t pointer_size =
        is_pe32_plus ? 8 : 4;

    PELoadConfigDirectory result;

    result.declared_size = declared_size;
    result.is_pe32_plus = is_pe32_plus;
    result.version = classify_version(
        declared_size,
        is_pe32_plus
    );

    const auto has = [&](std::size_t offset, std::size_t size) {
        return offset <= declared_size &&
               size <= declared_size - offset;
    };

    const auto read_pointer = [&](std::size_t offset) -> std::uint64_t {
        if (!has(offset, pointer_size)) {
            return 0;
        }

        return is_pe32_plus
            ? read_u64(file_data, base + offset)
            : read_u32(file_data, base + offset);
    };

    const auto read_dword = [&](std::size_t offset) -> std::uint32_t {
        return has(offset, 4)
            ? read_u32(file_data, base + offset)
            : 0;
    };

    const auto read_word = [&](std::size_t offset) -> std::uint16_t {
        return has(offset, 2)
            ? read_u16(file_data, base + offset)
            : 0;
    };

    result.time_date_stamp = read_dword(4);
    result.major_version = read_word(8);
    result.minor_version = read_word(10);
    result.global_flags_clear = read_dword(12);
    result.global_flags_set = read_dword(16);
    result.critical_section_default_timeout = read_dword(20);

    std::size_t offset = is_pe32_plus ? 24 : 24;

    if (is_pe32_plus) {
        result.decommit_free_block_threshold =
            read_pointer(offset);
        offset += 8;

        result.decommit_total_free_threshold =
            read_pointer(offset);
        offset += 8;

        result.lock_prefix_table_pointer =
            0;
        result.maximum_allocation_size =
            static_cast<std::uint32_t>(
                read_pointer(offset)
            );
        offset += 8;

        result.virtual_memory_threshold =
            static_cast<std::uint32_t>(
                read_pointer(offset)
            );
        offset += 8;

        result.process_affinity_mask =
            static_cast<std::uint32_t>(
                read_pointer(offset)
            );
        offset += 8;

        result.process_heap_flags = read_dword(offset);
        offset += 4;

        result.csd_version = read_word(offset);
        offset += 2;

        result.dependent_load_flags = read_word(offset);
        offset += 2;

        result.edit_list = read_pointer(offset);
        offset += 8;

        result.security_cookie = read_pointer(offset);
        offset += 8;

        result.seh_table_pointer = read_pointer(offset);
        offset += 8;

        result.seh_table_count = read_pointer(offset);
        offset += 8;

        result.guard_cf_check_function_pointer =
            read_pointer(offset);
        offset += 8;

        result.guard_cf_dispatch_function_pointer =
            read_pointer(offset);
        offset += 8;

        result.guard_cf_function_table_pointer =
            read_pointer(offset);
        offset += 8;

        result.guard_cf_function_count =
            read_pointer(offset);
        offset += 8;

        result.guard_flags = read_dword(offset);
        offset += 4;
    } else {
        result.decommit_free_block_threshold =
            read_dword(offset);
        offset += 4;

        result.decommit_total_free_threshold =
            read_dword(offset);
        offset += 4;

        result.maximum_allocation_size =
            read_dword(offset);
        offset += 4;

        result.virtual_memory_threshold =
            read_dword(offset);
        offset += 4;

        result.process_affinity_mask =
            read_dword(offset);
        offset += 4;

        result.process_heap_flags =
            read_dword(offset);
        offset += 4;

        result.csd_version = read_word(offset);
        offset += 2;

        result.dependent_load_flags = read_word(offset);
        offset += 2;

        result.edit_list = read_pointer(offset);
        offset += 4;

        result.security_cookie = read_pointer(offset);
        offset += 4;

        result.seh_table_pointer = read_pointer(offset);
        offset += 4;

        result.seh_table_count = read_pointer(offset);
        offset += 4;

        result.guard_cf_check_function_pointer =
            read_pointer(offset);
        offset += 4;

        result.guard_cf_dispatch_function_pointer =
            read_pointer(offset);
        offset += 4;

        result.guard_cf_function_table_pointer =
            read_pointer(offset);
        offset += 4;

        result.guard_cf_function_count =
            read_pointer(offset);
        offset += 4;

        result.guard_flags = read_dword(offset);
        offset += 4;
    }

    // Fields introduced after the original load-configuration layout.
    result.guard_metadata.check_function_pointer =
        result.guard_cf_check_function_pointer;

    result.guard_metadata.dispatch_function_pointer =
        result.guard_cf_dispatch_function_pointer;

    result.guard_metadata.function_table_pointer =
        result.guard_cf_function_table_pointer;

    result.guard_metadata.function_table_count =
        result.guard_cf_function_count;

    result.guard_metadata.guard_flags =
        result.guard_flags;

    result.guard_metadata.control_flow_guard_enabled =
        (result.guard_flags & GUARD_CF_INSTRUMENTED) != 0;

    result.guard_metadata.export_suppression_enabled =
        (result.guard_flags &
         GUARD_CF_EXPORT_SUPPRESSION_INFO_PRESENT) != 0;

    result.guard_metadata.security_cookie_present =
        result.security_cookie != 0;

    result.guard_metadata.address_taken_iat_table_pointer =
        read_pointer(is_pe32_plus ? 160 : 104);

    result.guard_metadata.address_taken_iat_table_count =
        read_pointer(is_pe32_plus ? 168 : 108);

    result.guard_metadata.long_jump_table_pointer =
        read_pointer(is_pe32_plus ? 176 : 112);

    result.guard_metadata.long_jump_table_count =
        read_pointer(is_pe32_plus ? 184 : 116);

    result.guard_metadata.dynamic_value_relocation_table =
        read_pointer(is_pe32_plus ? 192 : 120);

    result.guard_metadata.hybrid_metadata_pointer =
        read_pointer(is_pe32_plus ? 200 : 124);

    result.guard_metadata.address_taken_iat_table_present =
        result.guard_metadata.address_taken_iat_table_pointer != 0 &&
        result.guard_metadata.address_taken_iat_table_count != 0;

    result.guard_metadata.long_jump_table_present =
        result.guard_metadata.long_jump_table_pointer != 0 &&
        result.guard_metadata.long_jump_table_count != 0;

    result.guard_metadata.guard_function_table_entry_size =
        4 + ((result.guard_flags >> 28) & 0xF);

    if (result.security_cookie != 0) {
        auto cookie_rva = va_to_rva(
            image,
            result.security_cookie
        );

        if (cookie_rva) {
            result.security_cookie_rva = *cookie_rva;
            result.security_cookie_address =
                result.security_cookie;
        } else {
            result.warnings.emplace_back(
                "Security-cookie pointer could not be translated."
            );
        }
    }

    if (result.guard_flags & GUARD_CF_FUNCTION_TABLE_PRESENT) {
        if (result.guard_cf_function_table_pointer == 0 ||
            result.guard_cf_function_count == 0) {
            result.warnings.emplace_back(
                "CFG function-table flag is set but its pointer or count is zero."
            );
        }
    }

    if (options_.parse_seh_table &&
        result.seh_table_pointer != 0 &&
        result.seh_table_count != 0) {

        auto table = parse_table(
            image,
            file_data,
            result.seh_table_pointer,
            result.seh_table_count,
            4,
            true
        );

        if (!table) {
            return std::unexpected(table.error());
        }

        result.seh_handlers = std::move(*table);
    }

    if (options_.parse_guard_cf_table &&
        result.guard_cf_function_table_pointer != 0 &&
        result.guard_cf_function_count != 0) {

        auto table = parse_table(
            image,
            file_data,
            result.guard_cf_function_table_pointer,
            result.guard_cf_function_count,
            result.guard_metadata.guard_function_table_entry_size,
            true
        );

        if (!table) {
            return std::unexpected(table.error());
        }

        result.guard_cf_functions = std::move(*table);
    }

    if (options_.parse_address_taken_iat_table &&
        result.guard_metadata.address_taken_iat_table_present) {

        auto table = parse_table(
            image,
            file_data,
            result.guard_metadata.address_taken_iat_table_pointer,
            result.guard_metadata.address_taken_iat_table_count,
            4,
            true
        );

        if (!table) {
            return std::unexpected(table.error());
        }

        result.guard_address_taken_iat_entries =
            std::move(*table);
    }

    if (options_.parse_long_jump_table &&
        result.guard_metadata.long_jump_table_present) {

        auto table = parse_table(
            image,
            file_data,
            result.guard_metadata.long_jump_table_pointer,
            result.guard_metadata.long_jump_table_count,
            4,
            true
        );

        if (!table) {
            return std::unexpected(table.error());
        }

        result.guard_long_jump_targets =
            std::move(*table);
    }

    return result;
}

} // namespace uncompile
