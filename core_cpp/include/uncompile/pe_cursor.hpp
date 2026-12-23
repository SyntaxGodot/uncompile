#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PECursorImageFormat {
    Unknown,
    BMP,
    PNG
};

enum class PECursorErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidHeader,
    InvalidHotspot,
    InvalidDimensions,
    UnsupportedImageFormat,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PECursorError {
    PECursorErrorCode code{PECursorErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PECursorImageInfo {
    PECursorImageFormat format{PECursorImageFormat::Unknown};

    std::uint32_t width{0};
    std::uint32_t height{0};

    std::uint16_t planes{0};
    std::uint16_t bit_count{0};

    std::uint16_t hotspot_x{0};
    std::uint16_t hotspot_y{0};

    std::uint32_t image_size{0};

    bool dimensions_valid{false};
    bool hotspot_valid{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PECursorResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    PECursorImageInfo image;

    std::vector<std::byte> image_data;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PECursorSummary {
    std::vector<PECursorResource> cursors;

    std::size_t cursor_count{0};
    std::size_t valid_cursor_count{0};
    std::size_t invalid_cursor_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PECursorParserOptions {
    std::size_t max_cursors{4096};
    std::size_t max_image_size{32U * 1024U * 1024U};

    std::uint32_t max_dimension{16384};

    bool include_image_data{true};
    bool include_invalid_cursors{true};
    bool require_valid_hotspot{true};
};

class PECursorParser {
public:
    explicit PECursorParser(PECursorParserOptions options = {}) noexcept;

    [[nodiscard]]
    std::expected<PECursorSummary, PECursorError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PECursorResource, PECursorError> parse_cursor_data(
        std::span<const std::byte> cursor_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PECursorParserOptions options_;
};

} // namespace uncompile
