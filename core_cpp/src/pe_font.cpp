#include "uncompile/pe_font.hpp"

#include <algorithm>
#include <cctype>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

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

bool valid_font_version(std::uint16_t version) noexcept {
    return version == 0x0200 || version == 0x0300;
}

std::string read_ansi_string(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t maximum
) {
    std::string result;

    if (offset >= data.size()) {
        return result;
    }

    const std::size_t available =
        std::min(maximum, data.size() - offset);

    result.reserve(std::min<std::size_t>(available, 128));

    for (std::size_t i = 0; i < available; ++i) {
        const auto value =
            std::to_integer<std::uint8_t>(data[offset + i]);

        if (value == 0) {
            break;
        }

        result.push_back(static_cast<char>(value));
    }

    return result;
}

} // namespace

PEFontParser::PEFontParser(PEFontParserOptions options) noexcept
    : options_(std::move(options)) {}

std::expected<PEFontResource, PEFontError>
PEFontParser::parse_font_data(
    std::span<const std::byte> font_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (font_data.size() > options_.max_resource_size) {
        return std::unexpected(PEFontError{
            PEFontErrorCode::ResourceLimitExceeded,
            0,
            "Font resource exceeds configured size limit"
        });
    }

    // The legacy Windows FONT header begins with a 2-byte
    // version and a 4-byte declared resource size.
    constexpr std::size_t minimum_header_size = 118;

    if (font_data.size() < minimum_header_size) {
        return std::unexpected(PEFontError{
            PEFontErrorCode::TruncatedData,
            0,
            "Font resource is smaller than the supported legacy header"
        });
    }

    PEFontResource resource;
    resource.resource_id = resource_id;
    resource.language_id = language_id;

    PEFontInfo& font = resource.font;

    font.version = read_u16(font_data, 0);
    font.declared_size = read_u32(font_data, 2);

    if (!valid_font_version(font.version)) {
        return std::unexpected(PEFontError{
            PEFontErrorCode::UnsupportedFormat,
            0,
            "Unsupported legacy FONT resource version"
        });
    }

    if (font.declared_size < minimum_header_size ||
        font.declared_size > font_data.size()) {
        return std::unexpected(PEFontError{
            PEFontErrorCode::InvalidHeader,
            2,
            "Declared font resource size is invalid"
        });
    }

    font.font_type = read_u16(font_data, 6);
    font.points = read_u16(font_data, 8);

    font.vertical_resolution = read_u16(font_data, 10);
    font.horizontal_resolution = read_u16(font_data, 12);

    font.ascent = read_u16(font_data, 14);
    font.internal_leading = read_u16(font_data, 16);
    font.external_leading = read_u16(font_data, 18);

    font.italic = std::to_integer<std::uint8_t>(font_data[20]);
    font.underline = std::to_integer<std::uint8_t>(font_data[21]);
    font.strikeout = std::to_integer<std::uint8_t>(font_data[22]);

    font.weight = read_u16(font_data, 23);
    font.character_set =
        std::to_integer<std::uint8_t>(font_data[25]);

    font.pixel_width = read_u16(font_data, 26);
    font.pixel_height = read_u16(font_data, 28);

    font.pitch_and_family =
        std::to_integer<std::uint8_t>(font_data[30]);

    font.first_character =
        std::to_integer<std::uint8_t>(font_data[31]);

    font.last_character =
        std::to_integer<std::uint8_t>(font_data[32]);

    font.default_character =
        std::to_integer<std::uint8_t>(font_data[33]);

    font.break_character =
        std::to_integer<std::uint8_t>(font_data[34]);

    font.width_bytes = read_u16(font_data, 35);

    font.device_offset = read_u32(font_data, 37);
    font.face_offset = read_u32(font_data, 41);

    font.bits_pointer = read_u32(font_data, 45);
    font.bits_offset = read_u32(font_data, 49);

    font.reserved = read_u32(font_data, 53);

    // The legacy FONT resource header has a fixed layout.
    // Preserve the bytes even when a producer uses additional
    // or variant fields.
    font.header_valid = true;

    font.character_range_valid =
        font.first_character <= font.last_character &&
        font.default_character >= font.first_character &&
        font.default_character <= font.last_character;

    if (!font.character_range_valid) {
        font.warnings.emplace_back(
            "Character range or default character is inconsistent"
        );
    }

    const std::size_t declared_size =
        static_cast<std::size_t>(font.declared_size);

    font.offsets_valid = true;

    if (options_.validate_offsets) {
        if (font.face_offset != 0 &&
            font.face_offset >= declared_size) {
            font.offsets_valid = false;
            font.warnings.emplace_back(
                "Face-name offset lies outside declared resource"
            );
        }

        if (font.device_offset != 0 &&
            font.device_offset >= declared_size) {
            font.offsets_valid = false;
            font.warnings.emplace_back(
                "Device-name offset lies outside declared resource"
            );
        }

        if (font.bits_offset != 0 &&
            font.bits_offset >= declared_size) {
            font.offsets_valid = false;
            font.warnings.emplace_back(
                "Bitmap-data offset lies outside declared resource"
            );
        }
    }

    if (font.face_offset != 0 &&
        font.face_offset < declared_size &&
        font.face_offset >= minimum_header_size) {
        font.face_name = read_ansi_string(
            font_data.first(declared_size),
            font.face_offset,
            options_.max_face_name_length
        );

        if (font.face_name.empty()) {
            font.warnings.emplace_back(
                "Face-name offset does not point to a readable string"
            );
        }
    }

    if (font.points == 0) {
        font.warnings.emplace_back(
            "Font point size is zero"
        );
    }

    if (font.pixel_height == 0) {
        font.warnings.emplace_back(
            "Font pixel height is zero"
        );
    }

    if (font.weight > 1000) {
        font.warnings.emplace_back(
            "Font weight is outside the conventional range"
        );
    }

    font.valid =
        font.header_valid &&
        font.character_range_valid &&
        (!options_.validate_offsets || font.offsets_valid);

    if (options_.include_font_data) {
        resource.font_data.assign(
            font_data.begin(),
            font_data.begin() + static_cast<std::ptrdiff_t>(
                font.declared_size
            )
        );
    }

    resource.valid = font.valid;
    resource.warnings = font.warnings;

    return resource;
}

std::expected<PEFontSummary, PEFontError>
PEFontParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEFontError{
        PEFontErrorCode::ResourceDirectoryMissing,
        0,
        "PE RT_FONT resource enumeration is not connected yet; "
        "use parse_font_data() to parse an individual legacy FONT resource"
    });
}

} // namespace uncompile
