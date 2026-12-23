#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEGroupBitmapErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    TruncatedData,
    InvalidHeader,
    InvalidEntry,
    InvalidDimensions,
    InvalidBitDepth,
    DuplicateResourceId,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEGroupBitmapError {
    PEGroupBitmapErrorCode code{
        PEGroupBitmapErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEGroupBitmapEntry {
    std::uint16_t resource_id{0};

    std::uint32_t declared_size{0};

    std::uint16_t width{0};
    std::uint16_t height{0};

    std::uint16_t planes{0};
    std::uint16_t bit_count{0};

    std::uint32_t colors_used{0};

    bool dimensions_valid{false};
    bool bit_depth_valid{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEGroupBitmapResource {
    std::uint16_t group_resource_id{0};
    std::uint16_t language_id{0};

    std::uint16_t reserved{0};
    std::uint16_t resource_type{0};
    std::uint16_t image_count{0};

    std::vector<PEGroupBitmapEntry> entries;

    bool header_valid{false};
    bool references_complete{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEGroupBitmapSummary {
    std::vector<PEGroupBitmapResource> groups;

    std::size_t group_count{0};
    std::size_t valid_group_count{0};
    std::size_t invalid_group_count{0};

    std::size_t total_entries{0};
    std::size_t valid_entries{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEGroupBitmapParserOptions {
    std::size_t max_groups{4096};
    std::size_t max_entries_per_group{4096};
    std::size_t max_total_entries{65536};
    std::size_t max_resource_size{16U * 1024U * 1024U};

    std::uint32_t max_dimension{32768};

    bool include_invalid_entries{true};
    bool reject_duplicate_resource_ids{false};
    bool require_valid_dimensions{true};
    bool require_valid_bit_depth{true};
};

class PEGroupBitmapParser {
public:
    explicit PEGroupBitmapParser(
        PEGroupBitmapParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEGroupBitmapSummary, PEGroupBitmapError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEGroupBitmapResource, PEGroupBitmapError>
    parse_group_data(
        std::span<const std::byte> group_data,
        std::uint16_t group_resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEGroupBitmapParserOptions options_;
};

} // namespace uncompile
