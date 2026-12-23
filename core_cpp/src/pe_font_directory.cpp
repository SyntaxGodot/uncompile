#include "uncompile/pe_font_directory.hpp"

#include <algorithm>
#include <limits>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t FONT_DIRECTORY_ENTRY_SIZE = 2;
constexpr std::size_t LEGACY_FONT_HEADER_SIZE = 118;

bool contains(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length
) noexcept {
    return offset <= data.size() && length <= data.size() - offset;
}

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

bool valid_version(std::uint16_t version) noexcept {
    return version == 0x0200 || version == 0x0300;
}

PEFontDirectoryEntry parse_entry(
    std::span<const std::byte> data,
    std::uint16_t resource_id
) {
    PEFontDirectoryEntry entry;
    entry.font_resource_id = resource_id;

    if (data.size() < LEGACY_FONT_HEADER_SIZE) {
        entry.warnings.emplace_back(
            "Font-directory entry is smaller than the supported header"
        );
        return entry;
    }

    entry.version = read_u16(data, 0);
    entry.declared_size = read_u32(data, 2);

    if (!valid_version(entry.version)) {
        entry.warnings.emplace_back(
            "Unsupported font version"
        );
        return entry;
    }

    if (entry.declared_size < LEGACY_FONT_HEADER_SIZE) {
        entry.warnings.emplace_back(
            "Declared font size is smaller than the header"
        );
        return entry;
    }

    entry.font_type = read_u16(data, 6);
    entry.points = read_u16(data, 8);

    entry.vertical_resolution = read_u16(data, 10);
    entry.horizontal_resolution = read_u16(data, 12);

    entry.ascent = read_u16(data, 14);
    entry.internal_leading = read_u16(data, 16);
    entry.external_leading = read_u16(data, 18);

    entry.italic = std::to_integer<std::uint8_t>(data[20]);
    entry.underline = std::to_integer<std::uint8_t>(data[21]);
    entry.strikeout = std::to_integer<std::uint8_t>(data[22]);

    entry.weight = read_u16(data, 23);
    entry.character_set =
        std::to_integer<std::uint8_t>(data[25]);

    entry.pixel_width = read_u16(data, 26);
    entry.pixel_height = read_u16(data, 28);

    entry.pitch_and_family =
        std::to_integer<std::uint8_t>(data[30]);

    entry.first_character =
        std::to_integer<std::uint8_t>(data[31]);

    entry.last_character =
        std::to_integer<std::uint8_t>(data[32]);

    entry.default_character =
        std::to_integer<std::uint8_t>(data[33]);

    entry.break_character =
        std::to_integer<std::uint8_t>(data[34]);

    entry.width_bytes = read_u16(data, 35);

    entry.device_offset = read_u32(data, 37);
    entry.face_offset = read_u32(data, 41);

    entry.bits_pointer = read_u32(data, 45);
    entry.bits_offset = read_u32(data, 49);

    entry.character_range_valid =
        entry.first_character <= entry.last_character &&
        entry.default_character >= entry.first_character &&
        entry.default_character <= entry.last_character;

    if (!entry.character_range_valid) {
        entry.warnings.emplace_back(
            "Invalid character range or default character"
        );
    }

    if (entry.font_resource_id == 0) {
        entry.warnings.emplace_back(
            "Font resource identifier is zero"
        );
    }

    entry.valid =
        entry.font_resource_id != 0 &&
        entry.character_range_valid;

    return entry;
}

} // namespace

PEFontDirectoryParser::PEFontDirectoryParser(
    PEFontDirectoryParserOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEFontDirectoryResource, PEFontDirectoryError>
PEFontDirectoryParser::parse_directory_data(
    std::span<const std::byte> directory_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (directory_data.size() > options_.max_resource_size) {
        return std::unexpected(PEFontDirectoryError{
            PEFontDirectoryErrorCode::ResourceLimitExceeded,
            0,
            "Font directory exceeds configured size limit"
        });
    }

    if (directory_data.size() < 2) {
        return std::unexpected(PEFontDirectoryError{
            PEFontDirectoryErrorCode::TruncatedData,
            0,
            "Font directory does not contain an entry count"
        });
    }

    const std::uint16_t count = read_u16(directory_data, 0);

    if (count > options_.max_entries_per_directory ||
        count > options_.max_total_entries) {
        return std::unexpected(PEFontDirectoryError{
            PEFontDirectoryErrorCode::ResourceLimitExceeded,
            0,
            "Font directory entry count exceeds configured limits"
        });
    }

    const std::size_t available_entries =
        (directory_data.size() - 2) / FONT_DIRECTORY_ENTRY_SIZE;

    if (count > available_entries) {
        return std::unexpected(PEFontDirectoryError{
            PEFontDirectoryErrorCode::TruncatedData,
            2,
            "Font directory contains fewer identifiers than declared"
        });
    }

    PEFontDirectoryResource result;
    result.resource_id = resource_id;
    result.language_id = language_id;
    result.entry_count = count;
    result.header_valid = true;

    std::unordered_set<std::uint16_t> seen;

    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t offset =
            2 + i * FONT_DIRECTORY_ENTRY_SIZE;

        const std::uint16_t font_id =
            read_u16(directory_data, offset);

        PEFontDirectoryEntry entry;
        entry.font_resource_id = font_id;

        if (font_id == 0) {
            entry.warnings.emplace_back(
                "Font directory contains a zero resource identifier"
            );
            entry.valid = false;
        } else {
            entry.valid = true;
        }

        if (!seen.insert(font_id).second) {
            entry.warnings.emplace_back(
                "Duplicate font resource identifier"
            );

            if (options_.reject_duplicate_font_ids) {
                entry.valid = false;
            }
        }

        if (options_.include_invalid_entries || entry.valid) {
            result.entries.push_back(std::move(entry));
        }
    }

    result.entries_complete =
        result.entries.size() == count;

    result.valid = result.header_valid &&
        result.entries_complete;

    if (!result.entries_complete) {
        result.warnings.emplace_back(
            "One or more invalid entries were omitted"
        );
    }

    return result;
}

std::expected<PEFontDirectorySummary, PEFontDirectoryError>
PEFontDirectoryParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEFontDirectoryError{
        PEFontDirectoryErrorCode::ResourceDirectoryMissing,
        0,
        "PE RT_FONTDIR enumeration is not connected yet; "
        "use parse_directory_data() to parse an individual directory"
    });
}

} // namespace uncompile
