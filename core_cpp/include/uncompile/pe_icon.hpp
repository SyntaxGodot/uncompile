#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEIconErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidGroup,
    InvalidImageEntry,
    InvalidDimensions,
    InvalidColorDepth,
    DataOutOfBounds,
    ResourceLimitExceeded,
    UnsupportedFormat
};

struct PEIconError {
    PEIconErrorCode code{
        PEIconErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

enum class PEIconImageFormat {
    Unknown,
    Bmp,
    Png
};

struct PEIconImageInfo {
    std::uint32_t width{0};
    std::uint32_t height{0};

    // Zero means the image format does not expose this information
    // through the currently supported metadata parser.
    std::uint16_t color_depth{0};
    std::uint16_t planes{0};

    PEIconImageFormat format{
        PEIconImageFormat::Unknown
    };

    std::uint32_t image_size{0};
    std::uint32_t resource_id{0};

    std::uint16_t language_id{0};

    bool dimensions_valid{false};
    bool metadata_valid{false};

    std::vector<std::string> warnings;
};

struct PEIconGroupEntry {
    std::uint8_t width{0};
    std::uint8_t height{0};
    std::uint8_t color_count{0};
    std::uint8_t reserved{0};

    std::uint16_t planes{0};
    std::uint16_t bit_count{0};

    std::uint32_t bytes_in_resource{0};
    std::uint16_t image_id{0};

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEIconGroup {
    std::uint16_t reserved{0};
    std::uint16_t resource_type{0};
    std::uint16_t image_count{0};

    std::uint16_t group_resource_id{0};
    std::uint16_t language_id{0};

    std::vector<PEIconGroupEntry> entries;
    std::vector<std::string> warnings;

    bool valid{false};
};

struct PEExtractedIcon {
    PEIconGroup group;
    std::vector<PEIconImageInfo> images;

    // Each byte vector contains one complete icon image payload.
    // These are image payloads, not a reconstructed .ico container.
    std::vector<std::vector<std::byte>> image_payloads;

    bool complete{false};
    std::vector<std::string> warnings;
};

struct PEIconSummary {
    std::vector<PEIconGroup> groups;
    std::vector<PEIconImageInfo> images;

    std::size_t group_count{0};
    std::size_t image_count{0};
    std::size_t invalid_group_count{0};
    std::size_t invalid_image_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEIconParserOptions {
    std::size_t max_groups{4096};
    std::size_t max_images{16384};
    std::size_t max_image_size{32U * 1024U * 1024U};
    std::size_t max_total_image_bytes{256U * 1024U * 1024U};

    bool validate_image_headers{true};
    bool include_invalid_entries{true};
};

class PEIconParser {
public:
    explicit PEIconParser(
        PEIconParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEIconSummary, PEIconError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEExtractedIcon, PEIconError> extract_group(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint16_t group_resource_id,
        std::uint16_t language_id = 0
    ) const;

private:
    PEIconParserOptions options_;
};

} // namespace uncompile
