#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEToolbarErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidHeader,
    InvalidButton,
    InvalidDimensions,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEToolbarError {
    PEToolbarErrorCode code{PEToolbarErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PEToolbarButton {
    std::uint16_t command_id{0};

    bool is_separator{false};
    bool valid{false};

    std::size_t index{0};

    std::vector<std::string> warnings;
};

struct PEToolbarResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    std::uint16_t version{0};
    std::uint16_t button_width{0};
    std::uint16_t button_height{0};
    std::uint16_t declared_button_count{0};

    std::vector<PEToolbarButton> buttons;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEToolbarSummary {
    std::vector<PEToolbarResource> toolbars;

    std::size_t toolbar_count{0};
    std::size_t button_count{0};
    std::size_t separator_count{0};
    std::size_t invalid_button_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEToolbarParserOptions {
    std::size_t max_toolbars{4096};
    std::size_t max_buttons_per_toolbar{4096};
    std::size_t max_total_buttons{65536};
    std::size_t max_resource_size{1024U * 1024U};

    std::uint16_t max_dimension{4096};

    bool include_invalid_buttons{true};
    bool require_version_one{true};
};

class PEToolbarParser {
public:
    explicit PEToolbarParser(PEToolbarParserOptions options = {}) noexcept;

    [[nodiscard]]
    std::expected<PEToolbarSummary, PEToolbarError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEToolbarResource, PEToolbarError> parse_toolbar_data(
        std::span<const std::byte> toolbar_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEToolbarParserOptions options_;
};

} // namespace uncompile
