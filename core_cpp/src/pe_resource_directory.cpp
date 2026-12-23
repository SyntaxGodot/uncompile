#include "uncompile/pe_resource_directory.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t kDosPeOffsetField = 0x3C;
constexpr std::size_t kResourceDirectoryHeaderSize = 16;
constexpr std::size_t kResourceDirectoryEntrySize = 8;
constexpr std::size_t kResourceDataEntrySize = 16;

constexpr std::uint32_t kNameStringFlag = 0x80000000U;
constexpr std::uint32_t kDirectoryFlag = 0x80000000U;
constexpr std::uint32_t kOffsetMask = 0x7FFFFFFFU;

constexpr std::uint32_t kResourceTypeMask = 0xFFFF0000U;

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (std::to_integer<std::uint8_t>(data[offset + 1]) << 8)
    );
}

std::uint32_t read_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return
        static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset])
        ) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 2])
        ) << 16) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 3])
        ) << 24);
}

bool range_valid(
    std::size_t offset,
    std::size_t length,
    std::size_t total
) noexcept {
    return offset <= total && length <= total - offset;
}

PEResourceError make_error(
    PEResourceErrorCode code,
    std::size_t offset,
    std::string message
) {
    PEResourceError result;
    result.code = code;
    result.file_offset = offset;
    result.message = std::move(message);
    return result;
}

/*
 * The resource data-directory RVA is stored in the optional header.
 * This helper locates the PE data-directory entry without assuming PE32
 * or PE32+ beyond their standard optional-header field offsets.
 *
 * Payload RVA mapping is intentionally separate and must use the
 * project's validated PE section mapper.
 */
struct ResourceLocation {
    std::uint32_t rva{0};
    std::uint32_t size{0};
    std::size_t directory_file_offset{0};
};

std::expected<ResourceLocation, PEResourceError>
locate_resource_directory(std::span<const std::byte> file) {
    if (!range_valid(kDosPeOffsetField, 4, file.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            kDosPeOffsetField,
            "DOS header is truncated"
        ));
    }

    const std::uint32_t pe_offset = read_u32(file, kDosPeOffsetField);

    if (!range_valid(pe_offset, 24, file.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            pe_offset,
            "PE signature or COFF header is truncated"
        ));
    }

    if (read_u32(file, pe_offset) != 0x00004550U) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            pe_offset,
            "Invalid PE signature"
        ));
    }

    const std::size_t optional_header_offset =
        static_cast<std::size_t>(pe_offset) + 24;

    const std::uint16_t optional_header_size =
        read_u16(file, static_cast<std::size_t>(pe_offset) + 20);

    if (!range_valid(
            optional_header_offset,
            optional_header_size,
            file.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            optional_header_offset,
            "Optional header exceeds file bounds"
        ));
    }

    if (optional_header_size < 2) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            optional_header_offset,
            "Optional header is too small"
        ));
    }

    const std::uint16_t magic =
        read_u16(file, optional_header_offset);

    std::size_t number_of_directories_offset = 0;
    std::size_t data_directory_offset = 0;

    if (magic == 0x10B) {
        number_of_directories_offset = 92;
        data_directory_offset = 96;
    } else if (magic == 0x20B) {
        number_of_directories_offset = 108;
        data_directory_offset = 112;
    } else {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            optional_header_offset,
            "Unsupported PE optional-header magic"
        ));
    }

    if (optional_header_size < number_of_directories_offset + 4) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            optional_header_offset,
            "Optional header does not contain NumberOfRvaAndSizes"
        ));
    }

    const std::uint32_t directory_count =
        read_u32(file, optional_header_offset +
                      number_of_directories_offset);

    constexpr std::uint32_t kResourceDirectoryIndex = 2;

    if (directory_count <= kResourceDirectoryIndex) {
        return std::unexpected(make_error(
            PEResourceErrorCode::MissingResourceDirectory,
            optional_header_offset + number_of_directories_offset,
            "PE image does not declare a resource data directory"
        ));
    }

    const std::size_t resource_directory_offset =
        optional_header_offset +
        data_directory_offset +
        static_cast<std::size_t>(kResourceDirectoryIndex) * 8;

    if (!range_valid(
            resource_directory_offset,
            8,
            optional_header_offset + optional_header_size)) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidData,
            resource_directory_offset,
            "Resource data-directory entry is outside optional header"
        ));
    }

    ResourceLocation location;
    location.rva = read_u32(file, resource_directory_offset);
    location.size = read_u32(file, resource_directory_offset + 4);
    location.directory_file_offset = resource_directory_offset;

    if (location.rva == 0 || location.size == 0) {
        return std::unexpected(make_error(
            PEResourceErrorCode::MissingResourceDirectory,
            resource_directory_offset,
            "Resource data directory has an empty RVA or size"
        ));
    }

    return location;
}

/*
 * This temporary mapper supports only an RVA that is directly backed
 * by the file at the same offset. It is NOT a general PE RVA mapper.
 *
 * It prevents unsafe reads until section-table-aware mapping is added.
 */
std::expected<std::size_t, PEResourceError>
map_resource_rva_direct(
    std::uint32_t rva,
    std::uint32_t length,
    std::size_t file_size
) {
    const std::size_t offset = static_cast<std::size_t>(rva);

    if (!range_valid(offset, length, file_size)) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidDataRva,
            offset,
            "Resource RVA is not directly backed by the file"
        ));
    }

    return offset;
}

} // namespace

PEResourceDirectoryParser::PEResourceDirectoryParser(
    PEResourceDirectoryOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEResourceDirectorySummary, PEResourceError>
PEResourceDirectoryParser::parse(
    const PEImage&,
    std::span<const std::byte> file_data
) const {
    auto location_result = locate_resource_directory(file_data);

    if (!location_result) {
        return std::unexpected(location_result.error());
    }

    const ResourceLocation location = *location_result;

    if (location.size > options_.max_total_resource_bytes) {
        return std::unexpected(make_error(
            PEResourceErrorCode::ResourceLimitExceeded,
            location.directory_file_offset,
            "Resource directory exceeds configured size limit"
        ));
    }

    auto root_offset_result = map_resource_rva_direct(
        location.rva,
        location.size,
        file_data.size()
    );

    if (!root_offset_result) {
        return std::unexpected(root_offset_result.error());
    }

    const std::size_t root_offset = *root_offset_result;
    const std::size_t root_size = location.size;

    std::unordered_set<std::uint32_t> visited_directories;
    std::unordered_set<std::uint64_t> seen_resources;

    std::size_t total_entries = 0;
    std::size_t total_name_bytes = 0;
    std::size_t total_payload_bytes = 0;

    PEResourceDirectorySummary summary;
    summary.directory_present = true;

    const auto root_relative_range = [&](std::uint32_t relative,
                                         std::size_t length) {
        return range_valid(
            static_cast<std::size_t>(relative),
            length,
            root_size
        );
    };

    const auto read_identifier =
        [&](std::uint32_t raw,
            std::size_t entry_offset)
            -> std::expected<PEResourceIdentifier, PEResourceError> {
        PEResourceIdentifier identifier;

        if ((raw & kNameStringFlag) == 0) {
            identifier.numeric_id = raw & 0xFFFFU;
            return identifier;
        }

        const std::uint32_t name_offset = raw & kOffsetMask;

        if (!root_relative_range(name_offset, 2)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::InvalidIdentifier,
                root_offset + entry_offset,
                "Resource name offset is outside directory bounds"
            ));
        }

        const std::size_t absolute_name_offset =
            root_offset + name_offset;

        const std::uint16_t character_count =
            read_u16(file_data, absolute_name_offset);

        if (character_count > options_.max_name_length) {
            return std::unexpected(make_error(
                PEResourceErrorCode::ResourceLimitExceeded,
                absolute_name_offset,
                "Resource name exceeds configured length limit"
            ));
        }

        const std::size_t byte_count =
            static_cast<std::size_t>(character_count) * 2;

        if (!root_relative_range(
                name_offset + 2,
                byte_count)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::InvalidIdentifier,
                absolute_name_offset,
                "Resource name string is truncated"
            ));
        }

        if (total_name_bytes >
            options_.max_total_name_bytes -
                std::min(options_.max_total_name_bytes, byte_count)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::ResourceLimitExceeded,
                absolute_name_offset,
                "Total resource name bytes exceed configured limit"
            ));
        }

        total_name_bytes += byte_count;

        identifier.is_string = true;
        identifier.name_string_offset = name_offset;
        identifier.name.reserve(character_count);

        for (std::size_t i = 0; i < character_count; ++i) {
            const std::uint16_t unit =
                read_u16(file_data, absolute_name_offset + 2 + i * 2);

            if (unit <= 0x7F) {
                identifier.name.push_back(static_cast<char>(unit));
            } else {
                identifier.name.push_back('?');
            }
        }

        return identifier;
    };

    std::function<std::expected<void, PEResourceError>(
        std::uint32_t,
        std::uint32_t,
        std::uint32_t,
        std::vector<PEResourceIdentifier>,
        std::uint32_t
    )> walk;

    walk = [&](std::uint32_t directory_relative,
               std::uint32_t depth,
               std::uint32_t resource_type,
               std::vector<PEResourceIdentifier> path,
               std::uint32_t parent_id)
        -> std::expected<void, PEResourceError> {
        if (depth > options_.max_tree_depth) {
            return std::unexpected(make_error(
                PEResourceErrorCode::ResourceLimitExceeded,
                root_offset + directory_relative,
                "Resource directory nesting exceeds configured depth"
            ));
        }

        if (!visited_directories.insert(directory_relative).second) {
            if (options_.reject_circular_references) {
                return std::unexpected(make_error(
                    PEResourceErrorCode::CircularDirectoryReference,
                    root_offset + directory_relative,
                    "Repeated resource directory offset detected"
                ));
            }

            return {};
        }

        if (!root_relative_range(
                directory_relative,
                kResourceDirectoryHeaderSize)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::TruncatedDirectory,
                root_offset + directory_relative,
                "Resource directory header is truncated"
            ));
        }

        const std::size_t directory_offset =
            root_offset + directory_relative;

        PEResourceDirectoryMetadata metadata;
        metadata.characteristics = read_u32(file_data, directory_offset);
        metadata.timestamp = read_u32(file_data, directory_offset + 4);
        metadata.major_version = read_u16(file_data, directory_offset + 8);
        metadata.minor_version = read_u16(file_data, directory_offset + 10);
        metadata.named_entry_count = read_u16(file_data, directory_offset + 12);
        metadata.id_entry_count = read_u16(file_data, directory_offset + 14);
        metadata.relative_offset = directory_relative;
        metadata.file_offset = directory_offset;

        const std::size_t entry_count =
            static_cast<std::size_t>(metadata.named_entry_count) +
            metadata.id_entry_count;

        if (entry_count > options_.max_entries ||
            total_entries > options_.max_entries - entry_count) {
            return std::unexpected(make_error(
                PEResourceErrorCode::ResourceLimitExceeded,
                directory_offset,
                "Resource directory entry count exceeds configured limit"
            ));
        }

        const std::size_t entries_size =
            entry_count * kResourceDirectoryEntrySize;

        if (!root_relative_range(
                directory_relative + kResourceDirectoryHeaderSize,
                entries_size)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::TruncatedEntry,
                directory_offset + kResourceDirectoryHeaderSize,
                "Resource directory entries are truncated"
            ));
        }

        total_entries += entry_count;
        summary.directories.push_back(metadata);

        for (std::size_t index = 0; index < entry_count; ++index) {
            const std::size_t entry_offset =
                directory_offset +
                kResourceDirectoryHeaderSize +
                index * kResourceDirectoryEntrySize;

            const std::uint32_t raw_name =
                read_u32(file_data, entry_offset);

            const std::uint32_t raw_target =
                read_u32(file_data, entry_offset + 4);

            auto identifier_result =
                read_identifier(raw_name, entry_offset);

            if (!identifier_result) {
                return std::unexpected(identifier_result.error());
            }

            PEResourceIdentifier identifier =
                std::move(*identifier_result);

            std::vector<PEResourceIdentifier> child_path = path;
            child_path.push_back(identifier);

            const bool is_directory =
                (raw_target & kDirectoryFlag) != 0;

            const std::uint32_t target_offset =
                raw_target & kOffsetMask;

            if (is_directory) {
                std::uint32_t next_type = resource_type;
                std::uint32_t next_parent_id = parent_id;

                if (depth == 0) {
                    if (identifier.is_string) {
                        if (!options_.include_named_resources) {
                            continue;
                        }
                    } else {
                        next_type = identifier.numeric_id;
                    }
                } else if (depth == 1) {
                    if (!identifier.is_string) {
                        next_parent_id = identifier.numeric_id;
                    }
                }

                auto child_result = walk(
                    target_offset,
                    depth + 1,
                    next_type,
                    std::move(child_path),
                    next_parent_id
                );

                if (!child_result) {
                    return std::unexpected(child_result.error());
                }

                continue;
            }

            if (!root_relative_range(
                    target_offset,
                    kResourceDataEntrySize)) {
                return std::unexpected(make_error(
                    PEResourceErrorCode::InvalidDataEntry,
                    root_offset + target_offset,
                    "Resource data-entry structure is outside directory bounds"
                ));
            }

            const std::size_t data_entry_offset =
                root_offset + target_offset;

            PEResourceEntry resource;
            resource.identifier = identifier;
            resource.raw_name_or_id = raw_name;
            resource.raw_offset_or_data = raw_target;
            resource.points_to_directory = false;
            resource.data_entry_relative_offset = target_offset;
            resource.resource_type = resource_type;
            resource.resource_id = parent_id;
            resource.identifier_path = child_path;

            if (depth >= 2 && !identifier.is_string) {
                resource.language_id =
                    static_cast<std::uint16_t>(identifier.numeric_id);
            }

            resource.data.data_rva =
                read_u32(file_data, data_entry_offset);
            resource.data.data_size =
                read_u32(file_data, data_entry_offset + 4);
            resource.data.code_page =
                read_u32(file_data, data_entry_offset + 8);
            resource.data.reserved =
                read_u32(file_data, data_entry_offset + 12);
            resource.data.file_offset = data_entry_offset;

            if (resource.data.data_size > options_.max_total_resource_bytes ||
                resource.data.data_size > options_.max_resource_size) {
                return std::unexpected(make_error(
                    PEResourceErrorCode::ResourceLimitExceeded,
                    data_entry_offset,
                    "Resource payload exceeds configured size limit"
                ));
            }

            if (total_payload_bytes >
                options_.max_total_resource_bytes -
                    std::min(
                        options_.max_total_resource_bytes,
                        static_cast<std::size_t>(resource.data.data_size))) {
                return std::unexpected(make_error(
                    PEResourceErrorCode::ResourceLimitExceeded,
                    data_entry_offset,
                    "Aggregate resource payload size exceeds configured limit"
                ));
            }

            auto payload_offset = map_resource_rva_direct(
                resource.data.data_rva,
                resource.data.data_size,
                file_data.size()
            );

            if (!payload_offset) {
                return std::unexpected(payload_offset.error());
            }

            resource.data.data_file_offset = *payload_offset;
            resource.data.valid = true;
            resource.valid = true;

            total_payload_bytes += resource.data.data_size;

            const std::uint64_t key =
                (static_cast<std::uint64_t>(resource.resource_type) << 32) |
                (static_cast<std::uint64_t>(resource.resource_id) << 16) |
                resource.language_id;

            if (!seen_resources.insert(key).second &&
                options_.reject_duplicate_entries) {
                return std::unexpected(make_error(
                    PEResourceErrorCode::DuplicateEntry,
                    data_entry_offset,
                    "Duplicate resource type, ID, and language tuple"
                ));
            }

            if (summary.resources.size() >= options_.max_resources) {
                return std::unexpected(make_error(
                    PEResourceErrorCode::ResourceLimitExceeded,
                    data_entry_offset,
                    "Resource count exceeds configured limit"
                ));
            }

            summary.resources.push_back(std::move(resource));
        }

        return {};
    };

    auto walk_result = walk(
        0,
        0,
        0,
        {},
        0
    );

    if (!walk_result) {
        return std::unexpected(walk_result.error());
    }

    summary.directory_count = summary.directories.size();
    summary.resource_count = summary.resources.size();
    summary.fully_parsed = true;

    summary.invalid_resource_count = static_cast<std::size_t>(
        std::count_if(
            summary.resources.begin(),
            summary.resources.end(),
            [](const PEResourceEntry& entry) {
                return !entry.valid;
            }
        )
    );

    return summary;
}

} // namespace uncompile
