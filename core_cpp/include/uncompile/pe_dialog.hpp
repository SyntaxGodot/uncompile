#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEDialogErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidTemplate,
    UnsupportedTemplate,
    InvalidControl,
    InvalidString,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEDialogError {
    PEDialogErrorCode code{PEDialogErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

enum class PEDialogItemKind {
    Unknown,
    Button,
    Edit,
    Static,
    ListBox,
    ScrollBar,
    ComboBox,
    Custom
};

enum class PEDialogValueKind {
    None,
    Ordinal,
    String
};

struct PEDialogValue {
    PEDialogValueKind kind{PEDialogValueKind::None};
    std::uint16_t ordinal{0};
    std::u16string text;
};

struct PEDialogFont {
    std::uint16_t point_size{0};
    std::uint16_t weight{0};

    std::uint8_t italic{0};
    std::uint8_t charset{0};

    std::u16string face_name;

    bool present{false};
};

struct PEDialogControl {
    std::uint32_t help_id{0};
    std::uint32_t extended_style{0};
    std::uint32_t style{0};

    std::int16_t x{0};
    std::int16_t y{0};
    std::int16_t width{0};
    std::int16_t height{0};

    std::uint32_t control_id{0};

    PEDialogItemKind kind{PEDialogItemKind::Unknown};

    PEDialogValue window_class;
    PEDialogValue title;

    std::vector<std::byte> creation_data;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEDialogTemplate {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    bool extended_template{false};

    std::uint32_t help_id{0};
    std::uint32_t extended_style{0};
    std::uint32_t style{0};

    std::uint16_t control_count{0};

    std::int16_t x{0};
    std::int16_t y{0};
    std::int16_t width{0};
    std::int16_t height{0};

    PEDialogValue menu;
    PEDialogValue window_class;
    PEDialogValue title;

    PEDialogFont font;

    std::vector<PEDialogControl> controls;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEDialogSummary {
    std::vector<PEDialogTemplate> dialogs;

    std::size_t dialog_count{0};
    std::size_t extended_dialog_count{0};
    std::size_t control_count{0};
    std::size_t invalid_dialog_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEDialogParserOptions {
    std::size_t max_dialogs{4096};
    std::size_t max_controls_per_dialog{4096};
    std::size_t max_total_controls{65536};
    std::size_t max_template_size{16U * 1024U * 1024U};
    std::size_t max_creation_data_size{1024U * 1024U};
    std::size_t max_string_length{32767};

    bool include_invalid_dialogs{true};
    bool preserve_creation_data{true};
};

class PEDialogParser {
public:
    explicit PEDialogParser(
        PEDialogParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEDialogSummary, PEDialogError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEDialogTemplate, PEDialogError> parse_template_data(
        std::span<const std::byte> template_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEDialogParserOptions options_;
};

} // namespace uncompile
