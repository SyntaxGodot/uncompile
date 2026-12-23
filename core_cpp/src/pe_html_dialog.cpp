#include "uncompile/pe_html_dialog.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace uncompile {
namespace {

std::uint8_t read_byte(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return std::to_integer<std::uint8_t>(data[offset]);
}

bool has_prefix(
    std::span<const std::byte> data,
    std::initializer_list<std::uint8_t> prefix
) noexcept {
    if (data.size() < prefix.size()) {
        return false;
    }

    std::size_t index = 0;

    for (const auto value : prefix) {
        if (read_byte(data, index++) != value) {
            return false;
        }
    }

    return true;
}

bool valid_utf8(std::span<const std::byte> data) noexcept {
    for (std::size_t i = 0; i < data.size();) {
        const std::uint8_t first = read_byte(data, i);

        if (first < 0x80) {
            ++i;
            continue;
        }

        std::size_t count = 0;

        if ((first & 0xE0) == 0xC0) {
            count = 1;
            if (first < 0xC2) return false;
        } else if ((first & 0xF0) == 0xE0) {
            count = 2;
        } else if ((first & 0xF8) == 0xF0) {
            count = 3;
            if (first > 0xF4) return false;
        } else {
            return false;
        }

        if (count > data.size() - i - 1) {
            return false;
        }

        for (std::size_t j = 1; j <= count; ++j) {
            const std::uint8_t continuation =
                read_byte(data, i + j);

            if ((continuation & 0xC0) != 0x80) {
                return false;
            }

            if (j == 1) {
                if (first == 0xE0 && continuation < 0xA0)
                    return false;
                if (first == 0xED && continuation >= 0xA0)
                    return false;
                if (first == 0xF0 && continuation < 0x90)
                    return false;
                if (first == 0xF4 && continuation >= 0x90)
                    return false;
            }
        }

        i += count + 1;
    }

    return true;
}

std::string ascii_lowercase(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t maximum
) {
    const std::size_t length =
        std::min(maximum, data.size() - offset);

    std::string result;
    result.reserve(length);

    for (std::size_t i = 0; i < length; ++i) {
        const std::uint8_t value =
            read_byte(data, offset + i);

        if (value > 0x7F) {
            result.push_back(' ');
        } else {
            result.push_back(
                static_cast<char>(
                    std::tolower(static_cast<unsigned char>(value))
                )
            );
        }
    }

    return result;
}

bool contains(
    const std::string& text,
    const std::string& token
) noexcept {
    return text.find(token) != std::string::npos;
}

} // namespace

PEHtmlDialogParser::PEHtmlDialogParser(
    PEHtmlDialogParserOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEHtmlDialogResource, PEHtmlDialogError>
PEHtmlDialogParser::parse_dialog_data(
    std::span<const std::byte> document_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (document_data.size() > options_.max_resource_size) {
        return std::unexpected(PEHtmlDialogError{
            PEHtmlDialogErrorCode::ResourceLimitExceeded,
            0,
            "HTML dialog resource exceeds configured size limit"
        });
    }

    if (document_data.empty()) {
        return std::unexpected(PEHtmlDialogError{
            PEHtmlDialogErrorCode::InvalidDocument,
            0,
            "HTML dialog resource is empty"
        });
    }

    PEHtmlDialogResource resource;
    resource.resource_id = resource_id;
    resource.language_id = language_id;

    PEHtmlDialogInfo& info = resource.dialog;
    info.document_size = document_data.size();

    std::size_t content_offset = 0;
    bool utf16 = false;
    bool utf16_little_endian = true;

    if (has_prefix(document_data, {0xEF, 0xBB, 0xBF})) {
        content_offset = 3;
    } else if (has_prefix(document_data, {0xFF, 0xFE})) {
        content_offset = 2;
        utf16 = true;
        utf16_little_endian = true;
    } else if (has_prefix(document_data, {0xFE, 0xFF})) {
        content_offset = 2;
        utf16 = true;
        utf16_little_endian = false;
    }

    const std::size_t inspection_size =
        std::min(
            document_data.size() - content_offset,
            options_.max_inspection_size
        );

    std::string text;

    if (utf16) {
        if (inspection_size % 2 != 0) {
            info.warnings.emplace_back(
                "UTF-16 inspection range has an incomplete code unit"
            );
        }

        text.reserve(inspection_size / 2);

        for (std::size_t i = 0; i + 1 < inspection_size; i += 2) {
            const std::uint8_t first =
                read_byte(document_data, content_offset + i);
            const std::uint8_t second =
                read_byte(document_data, content_offset + i + 1);

            const std::uint16_t unit = utf16_little_endian
                ? static_cast<std::uint16_t>(
                    first | (second << 8)
                )
                : static_cast<std::uint16_t>(
                    (first << 8) | second
                );

            text.push_back(
                unit <= 0x7F
                    ? static_cast<char>(
                        std::tolower(static_cast<unsigned char>(unit))
                    )
                    : ' '
            );
        }
    } else {
        const auto text_data = document_data.subspan(
            content_offset,
            inspection_size
        );

        if (!valid_utf8(text_data)) {
            return std::unexpected(PEHtmlDialogError{
                PEHtmlDialogErrorCode::InvalidEncoding,
                content_offset,
                "Document is neither valid UTF-8 nor recognized UTF-16"
            });
        }

        text = ascii_lowercase(
            document_data,
            content_offset,
            inspection_size
        );
    }

    info.is_html =
        contains(text, "<html") ||
        contains(text, "<!doctype html") ||
        contains(text, "<head") ||
        contains(text, "<body");

    info.has_dialog_element =
        options_.detect_html_dialog_element &&
        contains(text, "<dialog");

    info.has_dialog_attribute =
        contains(text, " role=\"dialog\"") ||
        contains(text, " role='dialog'") ||
        contains(text, "aria-modal=");

    info.has_hta_marker =
        options_.detect_hta &&
        (contains(text, "<hta:application") ||
         contains(text, "applicationname="));

    info.has_script_element =
        options_.detect_script_dialogs &&
        contains(text, "<script");

    const bool has_script_dialog_api =
        info.has_script_element &&
        (contains(text, "showmodaldialog(") ||
         contains(text, "window.alert(") ||
         contains(text, "window.confirm(") ||
         contains(text, "window.prompt("));

    if (info.has_dialog_element) {
        info.format = PEHtmlDialogFormat::HTMLDialogElement;
    } else if (info.has_dialog_attribute) {
        info.format = PEHtmlDialogFormat::HTMLDialogAttribute;
    } else if (info.has_hta_marker) {
        info.format = PEHtmlDialogFormat::MicrosoftHTA;
    } else if (has_script_dialog_api) {
        info.format = PEHtmlDialogFormat::EmbeddedScriptDialog;
    } else if (info.is_html) {
        info.format = PEHtmlDialogFormat::HTMLDocument;
    } else {
        info.format = PEHtmlDialogFormat::Unknown;
    }

    info.format_detected =
        info.format != PEHtmlDialogFormat::Unknown;

    info.valid = info.is_html && info.format_detected;

    if (!info.is_html) {
        info.warnings.emplace_back(
            "No recognizable HTML document structure was found"
        );
    }

    if (!info.format_detected) {
        info.warnings.emplace_back(
            "No recognized dialog-related format was detected"
        );
    }

    if (info.has_script_element) {
        info.warnings.emplace_back(
            "Embedded scripts were inspected statically and were not executed"
        );
    }

    if (options_.require_recognized_format &&
        !info.format_detected) {
        return std::unexpected(PEHtmlDialogError{
            PEHtmlDialogErrorCode::UnsupportedFormat,
            content_offset,
            "Document does not match a recognized HTML dialog format"
        });
    }

    if (options_.include_raw_data) {
        resource.raw_data.assign(
            document_data.begin(),
            document_data.end()
        );
    }

    resource.valid = info.valid;
    resource.warnings = info.warnings;

    return resource;
}

std::expected<PEHtmlDialogSummary, PEHtmlDialogError>
PEHtmlDialogParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEHtmlDialogError{
        PEHtmlDialogErrorCode::ResourceDirectoryMissing,
        0,
        "HTML dialog resource enumeration is not connected yet; "
        "use parse_dialog_data() to inspect an individual document"
    });
}

} // namespace uncompile
