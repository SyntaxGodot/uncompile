#include "uncompile/pe_icon.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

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

PEIconError make_error(
    PEIconErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEIconError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

bool has_png_signature(
    std::span<const std::byte> data
) noexcept {
    constexpr std::array<std::uint8_t, 8> signature{
        0x89, 0x50, 0x4E, 0x47,
        0x0D, 0x0A, 0x1A, 0x0A
    };

    if (data.size() < signature.size()) {
        return false;
    }

    for (std::size_t i = 0; i < signature.size(); ++i) {
        if (std::to_integer<std::uint8_t>(data[i]) != signature[i]) {
            return false;
        }
    }

    return true;
}

std::expected<PEIconImageInfo, PEIconError> inspect_image(
    std::span<const std::byte> data,
    std::uint32_t resource_id,
    std::uint16_t language_id,
    std::size_t maximum_size
) {
    if (data.empty() || data.size() > maximum_size) {
        return std::unexpected(make_error(
            data.empty()
                ? PEIconErrorCode::InvalidImageEntry
                : PEIconErrorCode::ResourceLimitExceeded,
            0,
            "Icon image payload is empty or exceeds the configured limit."
        ));
    }

    PEIconImageInfo info;
    info.resource_id = resource_id;
    info.language_id = language_id;
    info.image_size = static_cast<std::uint32_t>(
        std::min<std::size_t>(
            data.size(),
            std::numeric_limits<std::uint32_t>::max()
        )
    );

    if (has_png_signature(data)) {
        if (data.size() < 24) {
            return std::unexpected(make_error(
                PEIconErrorCode::InvalidImageEntry,
                0,
                "PNG payload is too short to contain an IHDR header."
            ));
        }

        const auto ihdr_length = read_u32(data, 8);

        if (ihdr_length != 13 ||
            std::to_integer<std::uint8_t>(data[12]) != 'I' ||
            std::to_integer<std::uint8_t>(data[13]) != 'H' ||
            std::to_integer<std::uint8_t>(data[14]) != 'D' ||
            std::to_integer<std::uint8_t>(data[15]) != 'R') {
            return std::unexpected(make_error(
                PEIconErrorCode::InvalidImageEntry,
                8,
                "PNG does not begin with a valid IHDR chunk."
            ));
        }

        info.width = read_u32(data, 16);
        info.height = read_u32(data, 20);
        info.format = PEIconImageFormat::Png;

        if (info.width == 0 || info.height == 0) {
            return std::unexpected(make_error(
                PEIconErrorCode::InvalidDimensions,
                16,
                "PNG dimensions must be nonzero."
            ));
        }

        info.dimensions_valid = true;
        info.metadata_valid = true;
        return info;
    }

    if (data.size() < 40 || read_u32(data, 0) < 40) {
        return std::unexpected(make_error(
            PEIconErrorCode::UnsupportedFormat,
            0,
            "Unsupported icon image format or truncated BMP header."
        ));
    }

    const std::uint32_t header_size = read_u32(data, 0);

    if (header_size > data.size()) {
        return std::unexpected(make_error(
            PEIconErrorCode::InvalidImageEntry,
            0,
            "BMP header size exceeds the available image payload."
        ));
    }

    const auto signed_width = static_cast<std::int32_t>(
        read_u32(data, 4)
    );

    const auto signed_height = static_cast<std::int32_t>(
        read_u32(data, 8)
    );

    if (signed_width <= 0 ||
        signed_height == 0 ||
        signed_height == std::numeric_limits<std::int32_t>::min()) {
        return std::unexpected(make_error(
            PEIconErrorCode::InvalidDimensions,
            4,
            "BMP icon dimensions are invalid."
        ));
    }

    info.width = static_cast<std::uint32_t>(signed_width);

    // DIB icon heights normally contain the XOR and AND bitmap heights.
    // Halve the absolute value to obtain the displayed icon height.
    info.height = static_cast<std::uint32_t>(
        signed_height < 0 ? -signed_height : signed_height
    ) / 2U;

    info.planes = read_u16(data, 12);
    info.color_depth = read_u16(data, 14);
    info.format = PEIconImageFormat::Bmp;

    if (info.height == 0 || info.planes == 0 ||
        info.color_depth == 0) {
        return std::unexpected(make_error(
            PEIconErrorCode::InvalidDimensions,
            12,
            "BMP icon metadata contains invalid dimensions or color depth."
        ));
    }

    info.dimensions_valid = true;
    info.metadata_valid = true;
    return info;
}

} // namespace

PEIconParser::PEIconParser(
    PEIconParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<PEIconSummary, PEIconError>
PEIconParser::parse(
    const PEImage&,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEIconErrorCode::InvalidImage,
            0,
            "Cannot parse icons from an empty PE image."
        ));
    }

    if (options_.max_groups == 0 ||
        options_.max_images == 0 ||
        options_.max_image_size == 0 ||
        options_.max_total_image_bytes == 0) {
        return std::unexpected(make_error(
            PEIconErrorCode::ResourceLimitExceeded,
            0,
            "Icon parser limits must all be greater than zero."
        ));
    }

    // Directory enumeration is delegated to the PE resource parser.
    // Do not report an empty successful summary until that adapter exists.
    return std::unexpected(make_error(
        PEIconErrorCode::ResourceDirectoryMissing,
        0,
        "Icon resource enumeration is not yet connected to the PE resource parser."
    ));
}

std::expected<PEExtractedIcon, PEIconError>
PEIconParser::extract_group(
    const PEImage&,
    std::span<const std::byte> file_data,
    std::uint16_t,
    std::uint16_t
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEIconErrorCode::InvalidImage,
            0,
            "Cannot extract an icon from an empty PE image."
        ));
    }

    return std::unexpected(make_error(
        PEIconErrorCode::ResourceDirectoryMissing,
        0,
        "Icon group lookup requires the PE resource enumeration adapter."
    ));
}

} // namespace uncompile
