#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEFontDirectoryErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    TruncatedData,
    InvalidHeader,
    InvalidEntry,
    InvalidFontId,
    InvalidOffset,
    ResourceLimitExceeded,
    UnsupportedFormat
};

struct PEFontDirectoryError {
    PEFontDirectoryErrorCode code{
        PEFontDirectoryErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEFontDirectoryEntry {
    std::uint16_t font_resource_id{0};

    std::uint16_t version{0};
    std::uint32_t declared_size{0};

    std::uint16_t font_type{0};
    std::uint16_t points{0};

    std::uint16_t vertical_resolution{0};
    std::uint16_t horizontal_resolution{0};

    std::uint16_t ascent{0};
    std::uint16_t internal_leading{0};
    std::uint16_t external_leading{0};

    std::uint8_t italic{0};
    std::uint8_t underline{0};
    std::uint8_t strikeout{0};

    std::uint16_t weight{0};
    std::uint8_t character_set{0};

    std::uint16_t pixel_width{0};
    std::uint16_t pixel_height{0};

    std::uint8_t pitch_and_family{0};

    std::uint16_t first_character{0};
    std::uint16_t last_character{0};
    std::uint16_t default_character{0};
    std::uint16_t break_character{0};

    std::uint16_t width_bytes{0};

    std::uint32_t device_offset{0};
    std::uint32_t face_offset{0};

    std::uint32_t bits_pointer{0};
    std::uint32_t bits_offset{0};

    bool valid{false};
    bool character_range_valid{false};

    std::vector<std::string> warnings;
};

struct PEFontDirectoryResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    std::uint16_t entry_count{0};

    std::vector<PEFontDirectoryEntry> entries;

    bool header_valid{false};
    bool entries_complete{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEFontDirectorySummary {
    std::vector<PEFontDirectoryResource> directories;

    std::size_t directory_count{0};
    std::size_t valid_directory_count{0};
    std::size_t invalid_directory_count{0};

    std::size_t total_entries{0};
    std::size_t valid_entries{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEFontDirectoryParserOptions {
    std::size_t max_directories{4096};
    std::size_t max_entries_per_directory{4096};
    std::size_t max_total_entries{65536};
    std::size_t max_resource_size{32U * 1024U * 1024U};

    bool include_invalid_entries{true};
    bool reject_duplicate_font_ids{false};
    bool require_valid_character_range{false};
};

class PEFontDirectoryParser {
public:
    explicit PEFontDirectoryParser(
        PEFontDirectoryParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEFontDirectorySummary, PEFontDirectoryError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEFontDirectoryResource, PEFontDirectoryError>
    parse_directory_data(
        std::span<const std::byte> directory_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEFontDirectoryParserOptions options_;
};

} // namespace uncompile
