#include "uncompile/pe_group_cursor.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t kHeaderSize = 6;
constexpr std::size_t kEntrySize = 14;
constexpr std::uint16_t kResourceTypeCursor = 2;

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    const auto low = std::to_integer<std::uint8_t>(data[offset]);
    const auto high = std::to_integer<std::uint8_t>(data[offset + 1]);

    return static_cast<std::uint16_t>(
        low | (static_cast<std::uint16_t>(high) << 8U)
    );
}

std::uint32_t normalize_dimension(std::uint8_t value) noexcept {
    return value == 0 ? 256U : static_cast<std::uint32_t>(value);
}

} // namespace

PEGroupCursorParser::PEGroupCursorParser(
    PEGroupCursorParserOptions options
) noexcept
    : options_(options) {}

std::expected<PEGroupCursorResource, PEGroupCursorError>
PEGroupCursorParser::parse_group_data(
    std::span<const std::byte> group_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (group_data.size() > options_.max_resource_size) {
        return std::unexpected(PEGroupCursorError{
            PEGroupCursorErrorCode::ResourceLimitExceeded,
            0,
            "Group cursor resource exceeds configured size limit"
        });
    }

    if (group_data.size() < kHeaderSize) {
        return std::unexpected(PEGroupCursorError{
            PEGroupCursorErrorCode::TruncatedData,
            group_data.size(),
            "Group cursor header is truncated"
        });
    }

    PEGroupCursorResource group;
    group.resource_id = resource_id;
    group.language_id = language_id;

    group.reserved = read_u16(group_data, 0);
    group.resource_type = read_u16(group_data, 2);
    group.image_count = read_u16(group_data, 4);

    if (group.reserved != 0 ||
        group.resource_type != kResourceTypeCursor) {
        return std::unexpected(PEGroupCursorError{
            PEGroupCursorErrorCode::InvalidHeader,
            0,
            "Invalid group cursor header"
        });
    }

    const std::size_t count = group.image_count;

    if (count > options_.max_entries_per_group) {
        return std::unexpected(PEGroupCursorError{
            PEGroupCursorErrorCode::ResourceLimitExceeded,
            4,
            "Group cursor declares too many entries"
        });
    }

    if (count > (group_data.size() - kHeaderSize) / kEntrySize) {
        return std::unexpected(PEGroupCursorError{
            PEGroupCursorErrorCode::TruncatedData,
            kHeaderSize,
            "Group cursor entry array is truncated"
        });
    }

    const std::size_t expected_size =
        kHeaderSize + count * kEntrySize;

    if (group_data.size() != expected_size) {
        group.warnings.emplace_back(
            "Group cursor contains trailing bytes"
        );
    }

    group.entries.reserve(count);

    std::unordered_set<std::uint16_t> seen_ids;
    bool all_valid = true;

    for (std::size_t index = 0; index < count; ++index) {
        const std::size_t offset = kHeaderSize + index * kEntrySize;

        PEGroupCursorEntry entry;

        entry.width = std::to_integer<std::uint8_t>(group_data[offset]);
        entry.height = std::to_integer<std::uint8_t>(group_data[offset + 1]);
        entry.color_count = std::to_integer<std::uint8_t>(group_data[offset + 2]);
        entry.reserved = std::to_integer<std::uint8_t>(group_data[offset + 3]);

        entry.hotspot_x = read_u16(group_data, offset + 4);
        entry.hotspot_y = read_u16(group_data, offset + 6);
        entry.image_size = static_cast<std::uint32_t>(
            read_u16(group_data, offset + 8)
        );

        // GROUP_CURSOR uses a DWORD for image size, followed by a WORD
        // resource identifier. The full DWORD is decoded below.
        entry.image_size =
            static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(group_data[offset + 8])
            ) |
            (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(group_data[offset + 9])
            ) << 8U) |
            (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(group_data[offset + 10])
            ) << 16U) |
            (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(group_data[offset + 11])
            ) << 24U);

        entry.resource_id = read_u16(group_data, offset + 12);

        entry.normalized_width = normalize_dimension(entry.width);
        entry.normalized_height = normalize_dimension(entry.height);

        entry.dimensions_valid =
            entry.normalized_width <= options_.max_dimension &&
            entry.normalized_height <= options_.max_dimension;

        entry.hotspot_valid =
            entry.hotspot_x < entry.normalized_width &&
            entry.hotspot_y < entry.normalized_height;

        entry.valid = entry.dimensions_valid &&
                      entry.hotspot_valid &&
                      entry.reserved == 0 &&
                      entry.resource_id != 0 &&
                      entry.image_size != 0;

        if (!entry.dimensions_valid) {
            entry.warnings.emplace_back(
                "Cursor dimensions exceed configured limits"
            );
        }

        if (!entry.hotspot_valid) {
            entry.warnings.emplace_back(
                "Cursor hotspot lies outside the declared dimensions"
            );
        }

        if (entry.reserved != 0) {
            entry.warnings.emplace_back(
                "Cursor directory entry has a non-zero reserved field"
            );
        }

        if (entry.resource_id == 0) {
            entry.warnings.emplace_back(
                "Cursor image resource identifier is zero"
            );
        }

        if (entry.image_size == 0) {
            entry.warnings.emplace_back(
                "Cursor image size is zero"
            );
        }

        if (!seen_ids.insert(entry.resource_id).second) {
            entry.warnings.emplace_back(
                "Duplicate cursor image resource identifier"
            );

            if (options_.reject_duplicate_resource_ids) {
                entry.valid = false;
            }
        }

        if (options_.require_valid_dimensions &&
            !entry.dimensions_valid) {
            entry.valid = false;
        }

        if (!entry.valid) {
            all_valid = false;
        }

        if (options_.include_invalid_entries || entry.valid) {
            group.entries.push_back(std::move(entry));
        }
    }

    group.references_complete = group.entries.size() == count;
    group.valid = all_valid && group.references_complete;

    return group;
}

std::expected<PEGroupCursorSummary, PEGroupCursorError>
PEGroupCursorParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    (void)image;
    (void)file_data;

    return std::unexpected(PEGroupCursorError{
        PEGroupCursorErrorCode::ResourceDirectoryMissing,
        0,
        "PE group cursor resource enumeration is not yet connected"
    });
}

} // namespace uncompile
