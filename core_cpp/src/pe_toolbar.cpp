#include "uncompile/pe_toolbar.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t kToolbarHeaderSize = 8;
constexpr std::size_t kToolbarButtonSize = 6;

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    const auto low = std::to_integer<std::uint8_t>(data[offset]);
    const auto high = std::to_integer<std::uint8_t>(data[offset + 1]);

    return static_cast<std::uint16_t>(
        low | (static_cast<std::uint16_t>(high) << 8U)
    );
}

} // namespace

PEToolbarParser::PEToolbarParser(
    PEToolbarParserOptions options
) noexcept
    : options_(options) {}

std::expected<PEToolbarResource, PEToolbarError>
PEToolbarParser::parse_toolbar_data(
    std::span<const std::byte> toolbar_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (toolbar_data.size() > options_.max_resource_size) {
        return std::unexpected(PEToolbarError{
            PEToolbarErrorCode::ResourceLimitExceeded,
            0,
            "Toolbar resource exceeds configured size limit"
        });
    }

    if (toolbar_data.size() < kToolbarHeaderSize) {
        return std::unexpected(PEToolbarError{
            PEToolbarErrorCode::TruncatedData,
            toolbar_data.size(),
            "Toolbar header is truncated"
        });
    }

    PEToolbarResource toolbar;
    toolbar.resource_id = resource_id;
    toolbar.language_id = language_id;

    toolbar.version = read_u16(toolbar_data, 0);
    toolbar.declared_button_count = read_u16(toolbar_data, 2);
    toolbar.button_width = read_u16(toolbar_data, 4);
    toolbar.button_height = read_u16(toolbar_data, 6);

    if (options_.require_version_one && toolbar.version != 1) {
        return std::unexpected(PEToolbarError{
            PEToolbarErrorCode::InvalidHeader,
            0,
            "Unsupported toolbar resource version"
        });
    }

    if (toolbar.button_width == 0 ||
        toolbar.button_height == 0 ||
        toolbar.button_width > options_.max_dimension ||
        toolbar.button_height > options_.max_dimension) {
        return std::unexpected(PEToolbarError{
            PEToolbarErrorCode::InvalidDimensions,
            4,
            "Toolbar button dimensions are invalid"
        });
    }

    const std::size_t count = toolbar.declared_button_count;

    if (count > options_.max_buttons_per_toolbar) {
        return std::unexpected(PEToolbarError{
            PEToolbarErrorCode::ResourceLimitExceeded,
            2,
            "Toolbar declares too many buttons"
        });
    }

    if (count > (toolbar_data.size() - kToolbarHeaderSize) /
                    kToolbarButtonSize) {
        return std::unexpected(PEToolbarError{
            PEToolbarErrorCode::TruncatedData,
            kToolbarHeaderSize,
            "Toolbar button array is truncated"
        });
    }

    const std::size_t expected_size =
        kToolbarHeaderSize + count * kToolbarButtonSize;

    if (toolbar_data.size() != expected_size) {
        toolbar.warnings.emplace_back(
            "Toolbar resource contains trailing bytes"
        );
    }

    toolbar.buttons.reserve(count);

    for (std::size_t index = 0; index < count; ++index) {
        const std::size_t offset =
            kToolbarHeaderSize + index * kToolbarButtonSize;

        PEToolbarButton button;
        button.index = index;
        button.command_id = read_u16(toolbar_data, offset);
        button.is_separator = button.command_id == 0;
        button.valid = true;

        if (button.is_separator) {
            button.warnings.emplace_back(
                "Toolbar entry represents a separator"
            );
        }

        if (options_.include_invalid_buttons || button.valid) {
            toolbar.buttons.push_back(std::move(button));
        }
    }

    toolbar.valid = toolbar.buttons.size() == count;
    return toolbar;
}

std::expected<PEToolbarSummary, PEToolbarError>
PEToolbarParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    (void)image;
    (void)file_data;

    return std::unexpected(PEToolbarError{
        PEToolbarErrorCode::ResourceDirectoryMissing,
        0,
        "PE toolbar resource enumeration is not yet connected"
    });
}

} // namespace uncompile
