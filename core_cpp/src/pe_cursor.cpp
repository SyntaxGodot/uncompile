#include "uncompile/pe_cursor.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t kCursorHeaderSize = 4;
constexpr std::size_t kBmpInfoHeaderSize = 40;

constexpr std::uint8_t kPngSignature[8] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A
};

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    const auto a = std::to_integer<std::uint8_t>(data[offset]);
    const auto b = std::to_integer<std::uint8_t>(data[offset + 1]);

    return static_cast<std::uint16_t>(
        a | (static_cast<std::uint16_t>(b) << 8U)
    );
}

std::uint32_t read_le_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint32_t value = 0;

    for (unsigned int i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + i])
        ) << (i * 8U);
    }

    return value;
}

std::uint32_t read_be_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint32_t value = 0;

    for (unsigned int i = 0; i < 4; ++i) {
        value = (value << 8U) |
            std::to_integer<std::uint8_t>(data[offset + i]);
    }

    return value;
}

bool has_png_signature(std::span<const std::byte> data) noexcept {
    if (data.size() < sizeof(kPngSignature)) {
        return false;
    }

    for (std::size_t i = 0; i < sizeof(kPngSignature); ++i) {
        if (std::to_integer<std::uint8_t>(data[i]) != kPngSignature[i]) {
            return false;
        }
    }

    return true;
}

std::expected<void, PECursorError> parse_png_metadata(
    std::span<const std::byte> data,
    PECursorImageInfo& info,
    std::uint32_t max_dimension
) {
    if (data.size() < 33 ||
        read_be_u32(data, 8) != 13 ||
        std::to_integer<std::uint8_t>(data[12]) != 'I' ||
        std::to_integer<std::uint8_t>(data[13]) != 'H' ||
        std::to_integer<std::uint8_t>(data[14]) != 'D' ||
        std::to_integer<std::uint8_t>(data[15]) != 'R') {
        return std::unexpected(PECursorError{
            PECursorErrorCode::TruncatedData,
            4,
            "PNG cursor image has an invalid or truncated IHDR chunk"
        });
    }

    info.width = read_be_u32(data, 16);
    info.height = read_be_u32(data, 20);

    const auto bit_depth = std::to_integer<std::uint8_t>(data[24]);
    const auto color_type = std::to_integer<std::uint8_t>(data[25]);

    if (info.width == 0 || info.height == 0 ||
        info.width > max_dimension || info.height > max_dimension) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::InvalidDimensions,
            16,
            "PNG cursor dimensions are outside configured limits"
        });
    }

    std::uint16_t channels = 0;

    switch (color_type) {
        case 0: channels = 1; break;
        case 2: channels = 3; break;
        case 3: channels = 1; break;
        case 4: channels = 2; break;
        case 6: channels = 4; break;
        default:
            return std::unexpected(PECursorError{
                PECursorErrorCode::UnsupportedImageFormat,
                25,
                "PNG cursor uses an unsupported color type"
            });
    }

    if (bit_depth != 1 && bit_depth != 2 && bit_depth != 4 &&
        bit_depth != 8 && bit_depth != 16) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::UnsupportedImageFormat,
            24,
            "PNG cursor uses an invalid bit depth"
        });
    }

    if (color_type == 2 || color_type == 4 || color_type == 6) {
        if (bit_depth < 8) {
            return std::unexpected(PECursorError{
                PECursorErrorCode::UnsupportedImageFormat,
                24,
                "PNG bit depth is invalid for this color type"
            });
        }
    }

    info.bit_count = static_cast<std::uint16_t>(bit_depth * channels);
    info.format = PECursorImageFormat::PNG;
    info.dimensions_valid = true;

    return {};
}

std::expected<void, PECursorError> parse_bmp_metadata(
    std::span<const std::byte> data,
    PECursorImageInfo& info,
    std::uint32_t max_dimension
) {
    if (data.size() < kBmpInfoHeaderSize) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::TruncatedData,
            4,
            "BMP cursor image header is truncated"
        });
    }

    const std::uint32_t header_size = read_le_u32(data, 0);

    if (header_size < kBmpInfoHeaderSize || header_size > data.size()) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::InvalidHeader,
            4,
            "Unsupported BMP cursor DIB header size"
        });
    }

    const std::int32_t signed_width =
        static_cast<std::int32_t>(read_le_u32(data, 4));

    const std::int32_t signed_height =
        static_cast<std::int32_t>(read_le_u32(data, 8));

    const std::uint16_t planes = read_u16(data, 12);
    const std::uint16_t bit_count = read_u16(data, 14);
    const std::uint32_t compression = read_le_u32(data, 16);

    if (signed_width <= 0 || signed_height == 0 ||
        signed_height == std::numeric_limits<std::int32_t>::min()) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::InvalidDimensions,
            8,
            "BMP cursor has invalid dimensions"
        });
    }

    const auto absolute_height = static_cast<std::uint32_t>(
        signed_height < 0 ? -signed_height : signed_height
    );

    if (static_cast<std::uint32_t>(signed_width) > max_dimension ||
        absolute_height > max_dimension) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::InvalidDimensions,
            4,
            "BMP cursor dimensions exceed configured limits"
        });
    }

    if (planes != 1 || bit_count == 0) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::InvalidHeader,
            12,
            "BMP cursor has invalid plane or bit-count values"
        });
    }

    if (compression != 0 && compression != 3 && compression != 6) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::UnsupportedImageFormat,
            16,
            "BMP cursor uses an unsupported compression method"
        });
    }

    if (absolute_height % 2 != 0) {
        info.warnings.emplace_back(
            "BMP cursor combined XOR/AND height is not evenly divisible"
        );
    }

    info.width = static_cast<std::uint32_t>(signed_width);
    info.height = absolute_height / 2U;
    info.planes = planes;
    info.bit_count = bit_count;
    info.format = PECursorImageFormat::BMP;
    info.dimensions_valid = info.height != 0;

    if (!info.dimensions_valid) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::InvalidDimensions,
            8,
            "BMP cursor has zero image height"
        });
    }

    return {};
}

} // namespace

PECursorParser::PECursorParser(PECursorParserOptions options) noexcept
    : options_(options) {}

std::expected<PECursorResource, PECursorError>
PECursorParser::parse_cursor_data(
    std::span<const std::byte> cursor_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (cursor_data.size() > options_.max_image_size + kCursorHeaderSize) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::ResourceLimitExceeded,
            0,
            "Cursor resource exceeds configured image-size limit"
        });
    }

    if (cursor_data.size() <= kCursorHeaderSize) {
        return std::unexpected(PECursorError{
            PECursorErrorCode::TruncatedData,
            cursor_data.size(),
            "Cursor resource does not contain image data"
        });
    }

    PECursorResource cursor;
    cursor.resource_id = resource_id;
    cursor.language_id = language_id;

    cursor.image.hotspot_x = read_u16(cursor_data, 0);
    cursor.image.hotspot_y = read_u16(cursor_data, 2);

    const auto image_data = cursor_data.subspan(kCursorHeaderSize);

    if (has_png_signature(image_data)) {
        auto result = parse_png_metadata(
            image_data, cursor.image, options_.max_dimension
        );

        if (!result) {
            return std::unexpected(result.error());
        }
    } else {
        auto result = parse_bmp_metadata(
            image_data, cursor.image, options_.max_dimension
        );

        if (!result) {
            return std::unexpected(result.error());
        }
    }

    cursor.image.image_size = static_cast<std::uint32_t>(
        std::min<std::size_t>(
            image_data.size(),
            std::numeric_limits<std::uint32_t>::max()
        )
    );

    cursor.image.hotspot_valid =
        cursor.image.hotspot_x < cursor.image.width &&
        cursor.image.hotspot_y < cursor.image.height;

    if (!cursor.image.hotspot_valid) {
        cursor.image.warnings.emplace_back(
            "Cursor hotspot lies outside the image dimensions"
        );

        if (options_.require_valid_hotspot) {
            return std::unexpected(PECursorError{
                PECursorErrorCode::InvalidHotspot,
                0,
                "Cursor hotspot is outside the image bounds"
            });
        }
    }

    cursor.image.valid =
        cursor.image.dimensions_valid &&
        (!options_.require_valid_hotspot || cursor.image.hotspot_valid);

    if (options_.include_image_data) {
        cursor.image_data.assign(image_data.begin(), image_data.end());
    }

    cursor.valid = cursor.image.valid;
    return cursor;
}

std::expected<PECursorSummary, PECursorError>
PECursorParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    (void)image;
    (void)file_data;

    return std::unexpected(PECursorError{
        PECursorErrorCode::ResourceDirectoryMissing,
        0,
        "PE cursor resource enumeration is not yet connected"
    });
}

} // namespace uncompile
