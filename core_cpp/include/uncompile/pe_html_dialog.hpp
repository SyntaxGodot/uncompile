#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEHtmlDialogFormat {
    Unknown,
    HTMLDocument,
    HTMLDialogElement,
    HTMLDialogAttribute,
    MicrosoftHTA,
    EmbeddedScriptDialog
};

enum class PEHtmlDialogErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    TruncatedData,
    InvalidEncoding,
    InvalidDocument,
    UnsupportedFormat,
    ResourceLimitExceeded
};

struct PEHtmlDialogError {
    PEHtmlDialogErrorCode code{
        PEHtmlDialogErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEHtmlDialogInfo {
    PEHtmlDialogFormat format{PEHtmlDialogFormat::Unknown};

    std::size_t document_size{0};

    bool is_html{false};
    bool has_dialog_element{false};
    bool has_dialog_attribute{false};
    bool has_script_element{false};
    bool has_hta_marker{false};

    bool format_detected{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEHtmlDialogResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    PEHtmlDialogInfo dialog;

    std::vector<std::byte> raw_data;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEHtmlDialogSummary {
    std::vector<PEHtmlDialogResource> dialogs;

    std::size_t dialog_count{0};
    std::size_t recognized_count{0};
    std::size_t unrecognized_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEHtmlDialogParserOptions {
    std::size_t max_dialogs{4096};
    std::size_t max_resource_size{32U * 1024U * 1024U};
    std::size_t max_inspection_size{1024U * 1024U};

    bool include_raw_data{true};
    bool include_unrecognized{true};

    bool detect_html_dialog_element{true};
    bool detect_hta{true};
    bool detect_script_dialogs{true};

    bool require_recognized_format{false};
};

class PEHtmlDialogParser {
public:
    explicit PEHtmlDialogParser(
        PEHtmlDialogParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEHtmlDialogSummary, PEHtmlDialogError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEHtmlDialogResource, PEHtmlDialogError>
    parse_dialog_data(
        std::span<const std::byte> document_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEHtmlDialogParserOptions options_;
};

} // namespace uncompile
