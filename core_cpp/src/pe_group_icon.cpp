#include "uncompile/pe_group_icon.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t GROUP_HEADER_SIZE = 6;
constexpr std::size_t GROUP_ENTRY_SIZE = 14;
constexpr std::uint16_t ICON_RESOURCE_TYPE = 1;

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8U)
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
        ) << 8U) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 2])
        ) << 16U) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 3])
        ) << 24U);
}

PEGroupIconError make_error(
    PEGroupIconErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEGroupIconError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

} // namespace

PEGroupIconParser::PEGroupIconParser(
    PEGroupIconParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<PEGroupIconResource, PEGroupIconError>
PEGroupIconParser::parse_group_data(
    std::span<const std::byte> group_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (options_.max_entries_per_group == 0 ||
        options_.max_group_data_size < GROUP_HEADER_SIZE) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::ResourceLimitExceeded,
            0,
            "Group icon parser limits are invalid."
        ));
    }

    if (group_data.size() < GROUP_HEADER_SIZE) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::InvalidHeader,
            0,
            "Group icon resource is shorter than its six-byte header."
        ));
    }

    if (group_data.size() > options_.max_group_data_size) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::ResourceLimitExceeded,
            0,
            "Group icon resource exceeds the configured size limit."
        ));
    }

    PEGroupIconResource result;
    result.resource_id = resource_id;
    result.language_id = language_id;

    result.reserved = read_u16(group_data, 0);
    result.resource_type = read_u16(group_data, 2);
    result.image_count = read_u16(group_data, 4);

    if (result.reserved != 0) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::InvalidHeader,
            0,
            "Group icon reserved header field must be zero."
        ));
    }

    if (result.resource_type != ICON_RESOURCE_TYPE) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::InvalidResourceType,
            2,
            "Group icon resource type must equal 1."
        ));
    }

    if (result.image_count == 0 ||
        result.image_count > options_.max_entries_per_group) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::InvalidEntryCount,
            4,
            "Group icon image count is zero or exceeds the configured limit."
        ));
    }

    const std::size_t count = result.image_count;

    if (count >
        (std::numeric_limits<std::size_t>::max() -
         GROUP_HEADER_SIZE) / GROUP_ENTRY_SIZE) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::ResourceLimitExceeded,
            4,
            "Group icon entry-size calculation overflowed."
        ));
    }

    const std::size_t required_size =
        GROUP_HEADER_SIZE + count * GROUP_ENTRY_SIZE;

    if (required_size > group_data.size()) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::DataOutOfBounds,
            GROUP_HEADER_SIZE,
            "Group icon entries extend beyond the supplied resource data."
        ));
    }

    result.references.reserve(count);

    std::unordered_set<std::uint16_t> seen_ids;

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t offset =
            GROUP_HEADER_SIZE + i * GROUP_ENTRY_SIZE;

        PEGroupIconReference reference;

        const std::uint8_t raw_width =
            std::to_integer<std::uint8_t>(group_data[offset]);

        const std::uint8_t raw_height =
            std::to_integer<std::uint8_t>(group_data[offset + 1]);

        // In group icon resources, zero represents 256 pixels.
        reference.width = raw_width == 0 ? 256U : raw_width;
        reference.height = raw_height == 0 ? 256U : raw_height;

        reference.planes = read_u16(group_data, offset + 4);
        reference.bit_count = read_u16(group_data, offset + 6);
        reference.expected_size = read_u32(group_data, offset + 8);
        reference.image_id = read_u16(group_data, offset + 12);
        reference.language_id = language_id;

        bool valid = true;

        if (reference.image_id == 0) {
            reference.warnings.emplace_back(
                "Image resource identifier is zero."
            );
            valid = false;
        }

        if (reference.expected_size == 0) {
            reference.warnings.emplace_back(
                "Expected image size is zero."
            );
            valid = false;
        }

        if (reference.planes == 0 && reference.bit_count != 0) {
            reference.warnings.emplace_back(
                "Image planes are zero while bit depth is nonzero."
            );
            valid = false;
        }

        if (options_.detect_duplicate_references &&
            !seen_ids.insert(reference.image_id).second) {
            reference.warnings.emplace_back(
                "Duplicate image resource reference."
            );
        }

        // Resolution requires looking up RT_ICON resources in the PE
        // resource directory. Parsing the group alone cannot establish it.
        reference.resolved = false;
        reference.size_matches = false;

        if (valid) {
            result.references.push_back(std::move(reference));
        } else if (options_.include_invalid_entries) {
            result.references.push_back(std::move(reference));
        }
    }

    result.header_valid = true;
    result.references_complete =
        result.references.size() == result.image_count;

    if (!result.references_complete) {
        result.warnings.emplace_back(
            "One or more group entries failed validation."
        );
    }

    return result;
}

std::expected<PEGroupIconSummary, PEGroupIconError>
PEGroupIconParser::parse(
    const PEImage&,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::InvalidImage,
            0,
            "Cannot inspect group icons in an empty PE image."
        ));
    }

    if (options_.max_groups == 0 ||
        options_.max_entries_per_group == 0 ||
        options_.max_total_references == 0 ||
        options_.max_group_data_size == 0) {
        return std::unexpected(make_error(
            PEGroupIconErrorCode::ResourceLimitExceeded,
            0,
            "Group icon parser limits must all be greater than zero."
        ));
    }

    return std::unexpected(make_error(
        PEGroupIconErrorCode::ResourceDirectoryMissing,
        0,
        "PE resource enumeration is required to locate RT_GROUP_ICON entries."
    ));
}

} // namespace uncompile
