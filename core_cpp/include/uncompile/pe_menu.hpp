#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEMenuFormat {
    Standard,
    Extended
};

enum class PEMenuErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidHeader,
    InvalidItem,
    InvalidFlags,
    InvalidString,
    TruncatedData,
    MissingEndMarker,
    NestingLimitExceeded,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEMenuError {
    PEMenuErrorCode code{PEMenuErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PEMenuItem {
    std::uint32_t command_id{0};
    std::uint32_t item_type{0};
    std::uint32_t item_state{0};

    std::uint16_t standard_flags{0};
    std::uint16_t extended_flags{0};

    std::string text;

    bool is_popup{false};
    bool is_separator{false};
    bool is_checked{false};
    bool is_disabled{false};
    bool is_default{false};
    bool is_highlighted{false};
    bool end_of_popup{false};

    bool valid{false};

    std::vector<PEMenuItem> children;
    std::vector<std::string> warnings;
};

struct PEMenuResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    PEMenuFormat format{PEMenuFormat::Standard};

    std::uint16_t version{0};
    std::uint16_t offset{0};
    std::uint32_t help_id{0};

    std::vector<PEMenuItem> items;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEMenuSummary {
    std::vector<PEMenuResource> menus;

    std::size_t menu_count{0};
    std::size_t item_count{0};
    std::size_t popup_count{0};
    std::size_t separator_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEMenuParserOptions {
    std::size_t max_menus{4096};
    std::size_t max_items_per_menu{16384};
    std::size_t max_total_items{65536};
    std::size_t max_resource_size{4U * 1024U * 1024U};
    std::size_t max_nesting_depth{32};
    std::size_t max_text_length{65536};

    bool include_invalid_items{true};
    bool require_end_markers{true};
};

class PEMenuParser {
public:
    explicit PEMenuParser(PEMenuParserOptions options = {}) noexcept;

    [[nodiscard]]
    std::expected<PEMenuSummary, PEMenuError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEMenuResource, PEMenuError> parse_menu_data(
        std::span<const std::byte> menu_data,
        PEMenuFormat format = PEMenuFormat::Standard,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEMenuParserOptions options_;
};

} // namespace uncompile
