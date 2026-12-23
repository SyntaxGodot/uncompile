#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEGroupCursorErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidHeader,
    InvalidEntry,
    InvalidDimensions,
    InvalidHotspot,
    DuplicateResourceId,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEGroupCursorError {
    PEGroupCursorErrorCode code{PEGroupCursorErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PEGroupCursorEntry {
    std::uint8_t width{0};
    std::uint8_t height{0};
    std::uint8_t color_count{0};
    std::uint8_t reserved{0};

    std::uint16_t hotspot_x{0};
    std::uint16_t hotspot_y{0};

    std::uint16_t planes{0};
    std::uint16_t bit_count{0};

    std::uint32_t image_size{0};
    std::uint16_t resource_id{0};

    std::uint32_t normalized_width{0};
    std::uint32_t normalized_height{0};

    bool dimensions_valid{false};
    bool hotspot_valid{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEGroupCursorResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    std::uint16_t reserved{0};
    std::uint16_t resource_type{0};
    std::uint16_t image_count{0};

    std::vector<PEGroupCursorEntry> entries;

    bool references_complete{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEGroupCursorSummary {
    std::vector<PEGroupCursorResource> groups;

    std::size_t group_count{0};
    std::size_t entry_count{0};
    std::size_t invalid_entry_count{0};
    std::size_t duplicate_reference_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEGroupCursorParserOptions {
    std::size_t max_groups{4096};
    std::size_t max_entries_per_group{1024};
    std::size_t max_total_entries{32768};
    std::size_t max_resource_size{1024U * 1024U};

    std::uint32_t max_dimension{16384};

    bool include_invalid_entries{true};
    bool reject_duplicate_resource_ids{true};
    bool require_valid_dimensions{true};
};

class PEGroupCursorParser {
public:
    explicit PEGroupCursorParser(
        PEGroupCursorParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEGroupCursorSummary, PEGroupCursorError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEGroupCursorResource, PEGroupCursorError> parse_group_data(
        std::span<const std::byte> group_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEGroupCursorParserOptions options_;
};

} // namespace uncompile
