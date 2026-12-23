#include "uncompile/pe_bitmap.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint32_t BI_RGB = 0;
constexpr std::uint32_t BI_RLE8 = 1;
constexpr std::uint32_t BI_RLE4 = 2;
constexpr std::uint32_t BI_BITFIELDS = 3;
constexpr std::uint32_t BI_JPEG = 4;
constexpr std::uint32_t BI_PNG = 5;
constexpr std::uint32_t BI_ALPHABITFIELDS = 6;

constexpr std::uint32_t BI_CMYK = 11;
constexpr std::uint32_t BI_CMYKRLE8 = 12;
constexpr std::uint32_t BI_CMYKRLE4 = 13;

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

std::int32_t read_i32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::int32_t>(read_u32(data, offset));
}

PEBitmapHeaderType classify_header(std::uint32_t size) noexcept {
    switch (size) {
        case 12:
            return PEBitmapHeaderType::Core;
        case 40:
            return PEBitmapHeaderType::Info;
        case 52:
            return PEBitmapHeaderType::V2;
        case 56:
            return PEBitmapHeaderType::V3;
        case 108:
            return PEBitmapHeaderType::V4;
        case 124:
            return PEBitmapHeaderType::V5;
        default:
            return PEBitmapHeaderType::Unknown;
    }
}

PEBitmapCompression classify_compression(std::uint32_t value) noexcept {
    switch (value) {
        case BI_RGB:
            return PEBitmapCompression::RGB;
        case BI_RLE8:
            return PEBitmapCompression::RLE8;
        case BI_RLE4:
            return PEBitmapCompression::RLE4;
        case BI_BITFIELDS:
            return PEBitmapCompression::Bitfields;
        case BI_JPEG:
            return PEBitmapCompression::JPEG;
        case BI_PNG:
            return PEBitmapCompression::PNG;
        case BI_ALPHABITFIELDS:
            return PEBitmapCompression::AlphaBitfields;
        default:
            return PEBitmapCompression::Unknown;
    }
}

std::size_t palette_entry_size(PEBitmapHeaderType type) noexcept {
    return type == PEBitmapHeaderType::Core ? 3U : 4U;
}

bool supported_bit_depth(std::uint16_t bits) noexcept {
    constexpr std::array<std::uint16_t, 6> supported{
        1, 4, 8, 16, 24, 32
    };

    return std::find(
        supported.begin(),
        supported.end(),
        bits
    ) != supported.end();
}

std::expected<std::size_t, PEBitmapError> checked_multiply(
    std::size_t a,
    std::size_t b,
    std::size_t offset
) {
    if (a != 0 && b > std::numeric_limits<std::size_t>::max() / a) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::ResourceLimitExceeded,
            offset,
            "Bitmap size calculation overflow"
        });
    }

    return a * b;
}

} // namespace

PEBitmapParser::PEBitmapParser(PEBitmapParserOptions options) noexcept
    : options_(std::move(options)) {}

std::expected<PEBitmapResource, PEBitmapError>
PEBitmapParser::parse_bitmap_data(
    std::span<const std::byte> bitmap_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (bitmap_data.size() > options_.max_resource_size) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::ResourceLimitExceeded,
            0,
            "Bitmap resource exceeds configured size limit"
        });
    }

    if (bitmap_data.size() < 12) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::TruncatedData,
            0,
            "Bitmap resource is smaller than the minimum DIB header"
        });
    }

    const std::uint32_t header_size = read_u32(bitmap_data, 0);

    if (header_size > bitmap_data.size() || header_size < 12) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::InvalidHeader,
            0,
            "Invalid DIB header size"
        });
    }

    PEBitmapResource resource;
    resource.resource_id = resource_id;
    resource.language_id = language_id;

    PEBitmapInfo& info = resource.bitmap;
    info.header_size = header_size;
    info.header_type = classify_header(header_size);

    if (info.header_type == PEBitmapHeaderType::Unknown) {
        info.warnings.emplace_back(
            "Unrecognized DIB header size; common fields will be parsed"
        );
    }

    if (header_size == 12) {
        // BITMAPCOREHEADER
        info.width = read_u16(bitmap_data, 4);
        info.height = read_u16(bitmap_data, 6);
        info.planes = read_u16(bitmap_data, 8);
        info.bit_count = read_u16(bitmap_data, 10);
        info.compression = PEBitmapCompression::RGB;
        info.compression_value = BI_RGB;
    } else {
        // BITMAPINFOHEADER and compatible extended headers.
        if (header_size < 40) {
            return std::unexpected(PEBitmapError{
                PEBitmapErrorCode::InvalidHeader,
                0,
                "Unsupported DIB header smaller than BITMAPINFOHEADER"
            });
        }

        const std::int32_t signed_width = read_i32(bitmap_data, 4);
        const std::int32_t signed_height = read_i32(bitmap_data, 8);

        if (signed_width <= 0 ||
            signed_height == 0 ||
            signed_height == std::numeric_limits<std::int32_t>::min()) {
            return std::unexpected(PEBitmapError{
                PEBitmapErrorCode::InvalidDimensions,
                4,
                "Bitmap dimensions are invalid"
            });
        }

        info.width = static_cast<std::uint32_t>(signed_width);
        info.top_down = signed_height < 0;
        info.height = static_cast<std::uint32_t>(
            info.top_down ? -signed_height : signed_height
        );

        info.planes = read_u16(bitmap_data, 12);
        info.bit_count = read_u16(bitmap_data, 14);
        info.compression_value = read_u32(bitmap_data, 16);
        info.image_size = read_u32(bitmap_data, 20);
        info.horizontal_resolution = read_i32(bitmap_data, 24);
        info.vertical_resolution = read_i32(bitmap_data, 28);
        info.colors_used = read_u32(bitmap_data, 32);
        info.important_colors = read_u32(bitmap_data, 36);
        info.compression = classify_compression(info.compression_value);

        if (info.compression == PEBitmapCompression::Unknown) {
            return std::unexpected(PEBitmapError{
                PEBitmapErrorCode::UnsupportedCompression,
                16,
                "Unknown bitmap compression value"
            });
        }
    }

    if (info.width == 0 || info.height == 0 ||
        info.width > options_.max_dimension ||
        info.height > options_.max_dimension) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::InvalidDimensions,
            4,
            "Bitmap dimensions exceed configured limits"
        });
    }

    const std::uint64_t pixel_count =
        static_cast<std::uint64_t>(info.width) * info.height;

    if (pixel_count > options_.max_pixel_count) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::ResourceLimitExceeded,
            4,
            "Bitmap pixel count exceeds configured limit"
        });
    }

    if (info.planes != 1) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::InvalidHeader,
            12,
            "Bitmap plane count must equal one"
        });
    }

    if (!supported_bit_depth(info.bit_count)) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::InvalidBitDepth,
            14,
            "Unsupported bitmap bit depth"
        });
    }

    if (info.top_down &&
        (info.compression == PEBitmapCompression::RLE4 ||
         info.compression == PEBitmapCompression::RLE8)) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::UnsupportedCompression,
            16,
            "Top-down DIBs cannot use RLE compression"
        });
    }

    const bool indexed = info.bit_count <= 8;

    if (indexed) {
        const std::uint32_t maximum_colors =
            1U << info.bit_count;

        const std::uint32_t palette_entries =
            info.colors_used == 0
                ? maximum_colors
                : info.colors_used;

        if (palette_entries > maximum_colors) {
            return std::unexpected(PEBitmapError{
                PEBitmapErrorCode::InvalidPalette,
                32,
                "Palette entry count exceeds bit-depth capacity"
            });
        }

        const std::size_t entry_size =
            palette_entry_size(info.header_type);

        auto palette_bytes = checked_multiply(
            palette_entries,
            entry_size,
            header_size
        );

        if (!palette_bytes) {
            return std::unexpected(palette_bytes.error());
        }

        info.palette_offset = header_size;
        info.palette_size = *palette_bytes;
    } else {
        info.palette_offset = header_size;
        info.palette_size = 0;
    }

    std::size_t mask_bytes = 0;

    if (info.compression == PEBitmapCompression::Bitfields ||
        info.compression == PEBitmapCompression::AlphaBitfields) {
        // V2 and later headers embed RGB masks in the header.
        if (header_size == 40) {
            mask_bytes = info.compression ==
                PEBitmapCompression::AlphaBitfields ? 16U : 12U;
        }
    }

    if (!contains(
            bitmap_data,
            info.palette_offset,
            info.palette_size + mask_bytes)) {
        return std::unexpected(PEBitmapError{
            PEBitmapErrorCode::InvalidPalette,
            info.palette_offset,
            "Palette or color masks extend beyond the resource"
        });
    }

    info.pixel_data_offset =
        info.palette_offset + info.palette_size + mask_bytes;

    if (info.compression == PEBitmapCompression::PNG ||
        info.compression == PEBitmapCompression::JPEG) {
        // BI_PNG and BI_JPEG store an encoded image stream.
        // Their image bytes begin after the DIB header and any palette.
        info.pixel_data_offset = header_size + info.palette_size;

        if (info.image_size == 0) {
            info.pixel_data_size =
                bitmap_data.size() - info.pixel_data_offset;
        } else {
            info.pixel_data_size = info.image_size;
        }
    } else if (info.compression == PEBitmapCompression::RLE4 ||
               info.compression == PEBitmapCompression::RLE8) {
        info.pixel_data_size = info.image_size == 0
            ? bitmap_data.size() - info.pixel_data_offset
            : info.image_size;
    } else {
        // Uncompressed DIB rows are DWORD aligned.
        const std::uint64_t row_bits =
            static_cast<std::uint64_t>(info.width) * info.bit_count;

        const std::uint64_t row_bytes =
            ((row_bits + 31U) / 32U) * 4U;

        const std::uint64_t required =
            row_bytes * info.height;

        if (required > std::numeric_limits<std::size_t>::max()) {
            return std::unexpected(PEBitmapError{
                PEBitmapErrorCode::ResourceLimitExceeded,
                info.pixel_data_offset,
                "Uncompressed pixel data size overflows"
            });
        }

        info.pixel_data_size = info.image_size == 0
            ? static_cast<std::size_t>(required)
            : info.image_size;

        if (info.image_size != 0 && info.image_size < required) {
            info.warnings.emplace_back(
                "Declared image size is smaller than calculated pixel data"
            );
        }
    }

    if (!contains(
            bitmap_data,
            info.pixel_data_offset,
            info.pixel_data_size)) {
        info.pixel_data_complete = false;

        if (options_.validate_pixel_data) {
            return std::unexpected(PEBitmapError{
                PEBitmapErrorCode::TruncatedData,
                info.pixel_data_offset,
                "Pixel data extends beyond the bitmap resource"
            });
        }

        info.warnings.emplace_back(
            "Pixel data is incomplete or extends beyond the resource"
        );
    } else {
        info.pixel_data_complete = true;
    }

    info.dimensions_valid = true;
    info.valid = info.dimensions_valid &&
        (!options_.validate_pixel_data || info.pixel_data_complete);

    if (options_.include_bitmap_data) {
        resource.bitmap_data.assign(
            bitmap_data.begin(),
            bitmap_data.end()
        );
    }

    resource.valid = info.valid;
    resource.warnings = info.warnings;

    return resource;
}

std::expected<PEBitmapSummary, PEBitmapError>
PEBitmapParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEBitmapError{
        PEBitmapErrorCode::ResourceDirectoryMissing,
        0,
        "PE RT_BITMAP resource enumeration is not connected yet; "
        "use parse_bitmap_data() to parse an individual DIB resource"
    });
}

} // namespace uncompile
