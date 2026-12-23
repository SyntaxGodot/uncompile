#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEBitmapHeaderType {
    Core,
    Info,
    V2,
    V3,
    V4,
    V5,
    Unknown
};

enum class PEBitmapCompression {
    RGB,
    RLE8,
    RLE4,
    Bitfields,
    JPEG,
    PNG,
    AlphaBitfields,
    Unknown
};

enum class PEBitmapErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidHeader,
    InvalidDimensions,
    InvalidBitDepth,
    UnsupportedCompression,
    InvalidPalette,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEBitmapError {
    PEBitmapErrorCode code{PEBitmapErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PEBitmapInfo {
    PEBitmapHeaderType header_type{PEBitmapHeaderType::Unknown};
    PEBitmapCompression compression{PEBitmapCompression::Unknown};

    std::uint32_t header_size{0};

    std::uint32_t width{0};
    std::uint32_t height{0};

    std::uint16_t planes{0};
    std::uint16_t bit_count{0};

    std::uint32_t compression_value{0};
    std::uint32_t image_size{0};

    std::int32_t horizontal_resolution{0};
    std::int32_t vertical_resolution{0};

    std::uint32_t colors_used{0};
    std::uint32_t important_colors{0};

    std::size_t palette_offset{0};
    std::size_t palette_size{0};

    std::size_t pixel_data_offset{0};
    std::size_t pixel_data_size{0};

    bool top_down{false};
    bool dimensions_valid{false};
    bool pixel_data_complete{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEBitmapResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    PEBitmapInfo bitmap;

    std::vector<std::byte> bitmap_data;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEBitmapSummary {
    std::vector<PEBitmapResource> bitmaps;

    std::size_t bitmap_count{0};
    std::size_t valid_bitmap_count{0};
    std::size_t invalid_bitmap_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEBitmapParserOptions {
    std::size_t max_bitmaps{4096};
    std::size_t max_resource_size{64U * 1024U * 1024U};

    std::uint32_t max_dimension{32768};
    std::uint64_t max_pixel_count{268435456ULL};

    bool include_bitmap_data{true};
    bool include_invalid_bitmaps{true};
    bool validate_pixel_data{true};
};

class PEBitmapParser {
public:
    explicit PEBitmapParser(PEBitmapParserOptions options = {}) noexcept;

    [[nodiscard]]
    std::expected<PEBitmapSummary, PEBitmapError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEBitmapResource, PEBitmapError> parse_bitmap_data(
        std::span<const std::byte> bitmap_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEBitmapParserOptions options_;
};

} // namespace uncompile
