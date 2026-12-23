#include "uncompile/pe_clr.hpp"

#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t CLR_DIRECTORY_INDEX = 14;
constexpr std::uint32_t CLR_HEADER_MIN_SIZE = 72;
constexpr std::uint32_t METADATA_SIGNATURE = 0x424A5342;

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
PECLRError make_error(
    PECLRErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PECLRError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

[[nodiscard]]
std::string read_ascii(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length
) {
    std::string result;
    result.reserve(length);

    for (std::size_t i = 0; i < length; ++i) {
        const auto value =
            std::to_integer<unsigned char>(data[offset + i]);

        result.push_back(
            value >= 0x20 && value <= 0x7E
                ? static_cast<char>(value)
                : '?'
        );
    }

    return result;
}

} // namespace

PECLRParser::PECLRParser(
    PECLRParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::uint64_t, PECLRError>
PECLRParser::rva_to_file_offset(
    const PEImage& image,
    std::uint64_t rva,
    std::uint64_t size
) const {
    PEUtils utils(image);

    auto result = utils.rva_to_file_offset(rva, size);

    if (!result) {
        return std::unexpected(make_error(
            PECLRErrorCode::AddressTranslationFailed,
            rva,
            "Unable to translate CLR RVA into a complete file-backed range."
        ));
    }

    return *result;
}

PECLRMetadataStreamKind PECLRParser::classify_stream(
    const std::string& name
) const noexcept {
    if (name == "#~") {
        return PECLRMetadataStreamKind::Tables;
    }

    if (name == "#-") {
        return PECLRMetadataStreamKind::TablesCompressed;
    }

    if (name == "#Strings") {
        return PECLRMetadataStreamKind::Strings;
    }

    if (name == "#US") {
        return PECLRMetadataStreamKind::UserStrings;
    }

    if (name == "#Blob") {
        return PECLRMetadataStreamKind::Blob;
    }

    if (name == "#GUID") {
        return PECLRMetadataStreamKind::Guid;
    }

    if (name == "#Pdb") {
        return PECLRMetadataStreamKind::Pdb;
    }

    if (name == "#JTD") {
        return PECLRMetadataStreamKind::Jtd;
    }

    return PECLRMetadataStreamKind::Unknown;
}

std::expected<PECLRMetadataRoot, PECLRError>
PECLRParser::parse_metadata_root(
    const PEImage& image,
    std::span<const std::byte> file_data,
    std::uint32_t metadata_rva,
    std::uint32_t metadata_size
) const {
    if (metadata_size < 20 ||
        metadata_size > options_.max_metadata_size) {
        return std::unexpected(make_error(
            metadata_size > options_.max_metadata_size
                ? PECLRErrorCode::ResourceLimitExceeded
                : PECLRErrorCode::InvalidMetadata,
            metadata_rva,
            "CLR metadata size is invalid or exceeds configured limits."
        ));
    }

    auto offset_result = rva_to_file_offset(
        image,
        metadata_rva,
        metadata_size
    );

    if (!offset_result) {
        return std::unexpected(offset_result.error());
    }

    const std::uint64_t file_offset = *offset_result;

    if (!range_fits(
            file_offset,
            metadata_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidMetadata,
            file_offset,
            "CLR metadata extends beyond the input file."
        ));
    }

    const std::size_t base =
        static_cast<std::size_t>(file_offset);

    const std::size_t end =
        base + metadata_size;

    if (read_u32(file_data, base) != METADATA_SIGNATURE) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidMetadataRoot,
            metadata_rva,
            "CLR metadata root does not contain the BSJB signature."
        ));
    }

    PECLRMetadataRoot result;

    result.signature = METADATA_SIGNATURE;
    result.major_version = read_u16(file_data, base + 4);
    result.minor_version = read_u16(file_data, base + 6);
    result.reserved = read_u32(file_data, base + 8);
    result.version_length = read_u32(file_data, base + 12);
    result.file_offset = file_offset;
    result.total_size = metadata_size;

    if (result.version_length > options_.max_version_string_size) {
        return std::unexpected(make_error(
            PECLRErrorCode::ResourceLimitExceeded,
            metadata_rva + 12,
            "CLR metadata version string exceeds configured limits."
        ));
    }

    std::size_t cursor = base + 16;

    if (!range_fits(
            cursor,
            result.version_length,
            end)) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidMetadataRoot,
            cursor,
            "CLR metadata version string exceeds metadata bounds."
        ));
    }

    if (options_.extract_stream_names) {
        std::size_t version_length = result.version_length;

        while (version_length > 0 &&
               file_data[cursor + version_length - 1] ==
                   std::byte{0}) {
            --version_length;
        }

        result.version_string = read_ascii(
            file_data,
            cursor,
            version_length
        );
    }

    cursor += result.version_length;

    // The version string is padded to a four-byte boundary.
    const std::size_t relative_cursor = cursor - base;

    const std::size_t padding =
        (4 - (relative_cursor % 4)) % 4;

    if (!range_fits(cursor, padding + 4, end)) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidMetadataRoot,
            cursor,
            "Metadata stream header is truncated."
        ));
    }

    cursor += padding;

    result.flags = read_u16(file_data, cursor);
    result.stream_count = read_u16(file_data, cursor + 2);
    cursor += 4;

    if (result.stream_count > options_.max_streams) {
        return std::unexpected(make_error(
            PECLRErrorCode::ResourceLimitExceeded,
            cursor,
            "CLR metadata contains too many streams."
        ));
    }

    result.streams.reserve(result.stream_count);

    for (std::uint16_t index = 0;
         index < result.stream_count;
         ++index) {

        if (!range_fits(cursor, 8, end)) {
            return std::unexpected(make_error(
                PECLRErrorCode::InvalidMetadataStream,
                cursor,
                "Metadata stream header is truncated."
            ));
        }

        PECLRMetadataStream stream;

        stream.offset = read_u32(file_data, cursor);
        stream.size = read_u32(file_data, cursor + 4);
        cursor += 8;

        if (options_.extract_stream_names) {
            bool terminated = false;

            for (std::size_t name_index = 0;
                 name_index < 32;
                 ++name_index) {

                if (!range_fits(cursor, 1, end)) {
                    return std::unexpected(make_error(
                        PECLRErrorCode::InvalidMetadataStream,
                        cursor,
                        "Metadata stream name exceeds metadata bounds."
                    ));
                }

                const auto character =
                    std::to_integer<unsigned char>(
                        file_data[cursor]
                    );

                ++cursor;

                if (character == 0) {
                    terminated = true;
                    break;
                }

                stream.name.push_back(
                    static_cast<char>(character)
                );
            }

            if (!terminated) {
                return std::unexpected(make_error(
                    PECLRErrorCode::InvalidMetadataStream,
                    cursor,
                    "Metadata stream name is not null-terminated within 32 bytes."
                ));
            }
        } else {
            // Stream names are null-terminated and padded to four bytes.
            bool terminated = false;

            for (std::size_t name_index = 0;
                 name_index < 32;
                 ++name_index) {

                if (!range_fits(cursor, 1, end)) {
                    return std::unexpected(make_error(
                        PECLRErrorCode::InvalidMetadataStream,
                        cursor,
                        "Metadata stream name exceeds metadata bounds."
                    ));
                }

                const auto character =
                    std::to_integer<unsigned char>(
                        file_data[cursor]
                    );

                ++cursor;

                if (character == 0) {
                    terminated = true;
                    break;
                }
            }

            if (!terminated) {
                return std::unexpected(make_error(
                    PECLRErrorCode::InvalidMetadataStream,
                    cursor,
                    "Metadata stream name is not null-terminated."
                ));
            }
        }

        const std::size_t relative_name_end =
            cursor - base;

        const std::size_t name_padding =
            (4 - (relative_name_end % 4)) % 4;

        if (!range_fits(cursor, name_padding, end)) {
            return std::unexpected(make_error(
                PECLRErrorCode::InvalidMetadataStream,
                cursor,
                "Metadata stream-name padding exceeds metadata bounds."
            ));
        }

        cursor += name_padding;

        stream.kind = classify_stream(stream.name);

        const std::uint64_t relative_stream_offset =
            stream.offset;

        if (!range_fits(
                relative_stream_offset,
                stream.size,
                metadata_size)) {
            if (options_.validate_stream_ranges) {
                return std::unexpected(make_error(
                    PECLRErrorCode::InvalidMetadataStream,
                    stream.offset,
                    "Metadata stream range exceeds the metadata root."
                ));
            }

            result.streams.push_back(std::move(stream));
            continue;
        }

        stream.file_offset =
            file_offset + relative_stream_offset;

        stream.valid = true;

        result.streams.push_back(std::move(stream));
    }

    result.valid = true;
    return result;
}

std::expected<PECLRAssembly, PECLRError>
PECLRParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidImage,
            0,
            "Cannot parse CLR metadata from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        CLR_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PECLRErrorCode::MissingDirectory,
            CLR_DIRECTORY_INDEX,
            "PE image does not contain a CLR directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            CLR_DIRECTORY_INDEX
        ];

    PECLRAssembly result;

    result.clr_directory_rva =
        directory.virtual_address;

    result.clr_directory_size =
        directory.size;

    if (directory.virtual_address == 0 ||
        directory.size == 0) {
        return result;
    }

    if (directory.size < CLR_HEADER_MIN_SIZE) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidDirectory,
            directory.virtual_address,
            "CLR directory is smaller than the standard 72-byte header."
        ));
    }

    auto header_offset_result = rva_to_file_offset(
        image,
        directory.virtual_address,
        CLR_HEADER_MIN_SIZE
    );

    if (!header_offset_result) {
        return std::unexpected(header_offset_result.error());
    }

    const std::uint64_t header_offset =
        *header_offset_result;

    if (!range_fits(
            header_offset,
            CLR_HEADER_MIN_SIZE,
            file_data.size())) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidHeader,
            header_offset,
            "CLR header exceeds input-file boundaries."
        ));
    }

    const std::size_t base =
        static_cast<std::size_t>(header_offset);

    auto& header = result.header;

    header.cb = read_u32(file_data, base);
    header.major_runtime_version =
        read_u16(file_data, base + 4);

    header.minor_runtime_version =
        read_u16(file_data, base + 6);

    header.metadata_rva =
        read_u32(file_data, base + 8);

    header.metadata_size =
        read_u32(file_data, base + 12);

    header.flags =
        read_u32(file_data, base + 16);

    header.entry_point_token_or_rva =
        read_u32(file_data, base + 20);

    header.resources.rva =
        read_u32(file_data, base + 24);

    header.resources.size =
        read_u32(file_data, base + 28);

    header.strong_name_signature.rva =
        read_u32(file_data, base + 32);

    header.strong_name_signature.size =
        read_u32(file_data, base + 36);

    header.code_manager_table_rva =
        read_u32(file_data, base + 40);

    header.code_manager_table_size =
        read_u32(file_data, base + 44);

    header.vtable_fixups_rva =
        read_u32(file_data, base + 48);

    header.vtable_fixups_size =
        read_u32(file_data, base + 52);

    header.export_address_table_jumps_rva =
        read_u32(file_data, base + 56);

    header.export_address_table_jumps_size =
        read_u32(file_data, base + 60);

    header.managed_native_header_rva =
        read_u32(file_data, base + 64);

    header.managed_native_header_size =
        read_u32(file_data, base + 68);

    if (header.cb < CLR_HEADER_MIN_SIZE ||
        header.cb > directory.size) {
        return std::unexpected(make_error(
            PECLRErrorCode::InvalidHeader,
            directory.virtual_address,
            "CLR header declared size is invalid."
        ));
    }

    result.clr_header_file_offset = header_offset;

    // COR20_FLAGS:
    // ILONLY = 0x1
    // 32BITREQUIRED = 0x2
    // STRONGNAMESIGNED = 0x8
    // 32BITPREFERRED = 0x20000
    header.il_only = (header.flags & 0x00000001U) != 0;
    header.requires_32bit = (header.flags & 0x00000002U) != 0;
    header.strong_name_signed = (header.flags & 0x00000008U) != 0;
    header.prefers_32bit = (header.flags & 0x00020000U) != 0;

    header.native_entry_point =
        (header.flags & 0x00000010U) != 0;

    if (header.entry_point_token_or_rva == 0) {
        header.entry_point_kind =
            PECLREntryPointKind::None;
    } else if (header.native_entry_point) {
        header.entry_point_kind =
            PECLREntryPointKind::NativeRVA;
    } else {
        header.entry_point_kind =
            PECLREntryPointKind::ManagedToken;

        const std::uint32_t token =
            header.entry_point_token_or_rva;

        const std::uint8_t table_id =
            static_cast<std::uint8_t>(token >> 24);

        const std::uint32_t row_id =
            token & 0x00FFFFFFU;

        if (table_id == 0 || row_id == 0) {
            result.warnings.emplace_back(
                "Managed entry-point token has an invalid table or row identifier."
            );
        }
    }

    header.resources.present =
        header.resources.rva != 0 &&
        header.resources.size != 0;

    if (header.resources.present) {
        auto resource_offset = rva_to_file_offset(
            image,
            header.resources.rva,
            header.resources.size
        );

        if (resource_offset) {
            header.resources.file_offset =
                *resource_offset;

            header.resources.file_backed = true;
        } else {
            result.warnings.emplace_back(
                "Managed resources are not fully file-backed."
            );
        }
    }

    header.strong_name_signature.present =
        header.strong_name_signature.rva != 0 &&
        header.strong_name_signature.size != 0;

    if (header.strong_name_signature.present &&
        options_.validate_strong_name_signature) {

        auto signature_offset = rva_to_file_offset(
            image,
            header.strong_name_signature.rva,
            header.strong_name_signature.size
        );

        if (signature_offset) {
            header.strong_name_signature.file_offset =
                *signature_offset;

            header.strong_name_signature.file_backed = true;
        } else {
            result.warnings.emplace_back(
                "Strong-name signature is not fully file-backed."
            );
        }
    }

    header.valid = true;
    result.managed = true;

    if (options_.parse_metadata) {
        if (header.metadata_rva == 0 ||
            header.metadata_size == 0) {
            return std::unexpected(make_error(
                PECLRErrorCode::InvalidMetadata,
                header.metadata_rva,
                "Managed PE has no metadata directory."
            ));
        }

        auto metadata_result = parse_metadata_root(
            image,
            file_data,
            header.metadata_rva,
            header.metadata_size
        );

        if (!metadata_result) {
            return std::unexpected(metadata_result.error());
        }

        result.metadata =
            std::move(*metadata_result);

        result.metadata_valid =
            result.metadata.valid;
    }

    return result;
}

} // namespace uncompile
