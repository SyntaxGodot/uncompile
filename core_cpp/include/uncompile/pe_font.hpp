#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEFontErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    TruncatedData,
    InvalidHeader,
    InvalidDimensions,
    InvalidCharacterRange,
    InvalidOffset,
    ResourceLimitExceeded,
    UnsupportedFormat
};

struct PEFontError {
    PEFontErrorCode code{PEFontErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PEFontInfo {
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

    std::uint32_t reserved{0};

    bool header_valid{false};
    bool character_range_valid{false};
    bool offsets_valid{false};
    bool valid{false};

    std::string face_name;
    std::vector<std::string> warnings;
};

struct PEFontResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    PEFontInfo font;

    std::vector<std::byte> font_data;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEFontSummary {
    std::vector<PEFontResource> fonts;

    std::size_t font_count{0};
    std::size_t valid_font_count{0};
    std::size_t invalid_font_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEFontParserOptions {
    std::size_t max_fonts{4096};
    std::size_t max_resource_size{32U * 1024U * 1024U};

    std::size_t max_face_name_length{4096};

    bool include_font_data{true};
    bool include_invalid_fonts{true};
    bool validate_offsets{true};
};

class PEFontParser {
public:
    explicit PEFontParser(PEFontParserOptions options = {}) noexcept;

    [[nodiscard]]
    std::expected<PEFontSummary, PEFontError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEFontResource, PEFontError> parse_font_data(
        std::span<const std::byte> font_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEFontParserOptions options_;
};

} // namespace uncompile
