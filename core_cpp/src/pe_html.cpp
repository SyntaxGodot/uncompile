#include "uncompile/pe_html.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <utility>

namespace uncompile {
namespace {

std::uint8_t byte_at(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return std::to_integer<std::uint8_t>(data[offset]);
}

bool starts_with(
    std::span<const std::byte> data,
    std::initializer_list<std::uint8_t> prefix
) noexcept {
    if (data.size() < prefix.size()) {
        return false;
    }

    std::size_t index = 0;

    for (const auto value : prefix) {
        if (byte_at(data, index++) != value) {
            return false;
        }
    }

    return true;
}

bool ascii_text(
    std::span<const std::byte> data,
    std::size_t start
) noexcept {
    for (std::size_t i = start; i < data.size(); ++i) {
        const std::uint8_t value = byte_at(data, i);

        if (value == 0) {
            return false;
        }

        if (value < 0x20 &&
            value != '\n' &&
            value != '\r' &&
            value != '\t' &&
            value != '\f') {
            return false;
        }
    }

    return true;
}

std::string lowercase_ascii(
    std::span<const std::byte> data,
    std::size_t start,
    std::size_t maximum
) {
    const std::size_t length =
        std::min(maximum, data.size() - start);

    std::string result;
    result.reserve(length);

    for (std::size_t i = 0; i < length; ++i) {
        const auto value = byte_at(data, start + i);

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

bool contains_marker(
    const std::string& text,
    const std::string& marker
) noexcept {
    return text.find(marker) != std::string::npos;
}

} // namespace

PEHtmlParser::PEHtmlParser(PEHtmlParserOptions options) noexcept
    : options_(std::move(options)) {}

std::expected<PEHtmlResource, PEHtmlError>
PEHtmlParser::parse_html_data(
    std::span<const std::byte> html_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (html_data.size() > options_.max_resource_size) {
        return std::unexpected(PEHtmlError{
            PEHtmlErrorCode::ResourceLimitExceeded,
            0,
            "HTML resource exceeds configured size limit"
        });
    }

    if (html_data.empty()) {
        return std::unexpected(PEHtmlError{
            PEHtmlErrorCode::InvalidDocument,
            0,
            "HTML resource is empty"
        });
    }

    PEHtmlResource resource;
    resource.resource_id = resource_id;
    resource.language_id = language_id;

    PEHtmlInfo& info = resource.html;
    info.resource_size = html_data.size();
    info.document_size = html_data.size();

    std::size_t content_start = 0;

    if (starts_with(html_data, {0xEF, 0xBB, 0xBF})) {
        info.encoding = PEHtmlEncoding::UTF8WithBOM;
        info.has_bom = true;
        content_start = 3;
    } else if (starts_with(html_data, {0xFF, 0xFE})) {
        info.encoding = PEHtmlEncoding::UTF16LE;
        info.has_bom = true;
        content_start = 2;
    } else if (starts_with(html_data, {0xFE, 0xFF})) {
        info.encoding = PEHtmlEncoding::UTF16BE;
        info.has_bom = true;
        content_start = 2;
    } else if (ascii_text(html_data, 0)) {
        info.encoding = PEHtmlEncoding::ASCII;
    } else {
        // A BOM-less UTF-8 document is accepted only if its byte
        // sequence is valid UTF-8. This is a structural check.
        bool valid_utf8 = true;

        for (std::size_t i = 0; i < html_data.size();) {
            const std::uint8_t first = byte_at(html_data, i);

            if (first < 0x80) {
                ++i;
                continue;
            }

            std::size_t continuation_count = 0;

            if ((first & 0xE0) == 0xC0) {
                continuation_count = 1;
                if (first < 0xC2) valid_utf8 = false;
            } else if ((first & 0xF0) == 0xE0) {
                continuation_count = 2;
            } else if ((first & 0xF8) == 0xF0) {
                continuation_count = 3;
                if (first > 0xF4) valid_utf8 = false;
            } else {
                valid_utf8 = false;
                break;
            }

            if (!valid_utf8 ||
                continuation_count > html_data.size() - i - 1) {
                valid_utf8 = false;
                break;
            }

            for (std::size_t j = 1; j <= continuation_count; ++j) {
                const std::uint8_t continuation =
                    byte_at(html_data, i + j);

                if ((continuation & 0xC0) != 0x80) {
                    valid_utf8 = false;
                    break;
                }

                if (j == 1) {
                    if (first == 0xE0 && continuation < 0xA0)
                        valid_utf8 = false;
                    if (first == 0xED && continuation >= 0xA0)
                        valid_utf8 = false;
                    if (first == 0xF0 && continuation < 0x90)
                        valid_utf8 = false;
                    if (first == 0xF4 && continuation >= 0x90)
                        valid_utf8 = false;
                }
            }

            if (!valid_utf8) break;

            i += continuation_count + 1;
        }

        if (valid_utf8) {
            info.encoding = PEHtmlEncoding::UTF8;
        } else {
            info.encoding = PEHtmlEncoding::Binary;
            info.warnings.emplace_back(
                "Resource is not recognizable as supported text encoding"
            );
        }
    }

    info.valid_encoding =
        info.encoding != PEHtmlEncoding::Unknown &&
        info.encoding != PEHtmlEncoding::Binary;

    if ((info.encoding == PEHtmlEncoding::UTF16LE ||
         info.encoding == PEHtmlEncoding::UTF16BE) &&
        ((html_data.size() - content_start) % 2 != 0)) {
        info.valid_encoding = false;
        info.warnings.emplace_back(
            "UTF-16 document has an odd number of bytes after its BOM"
        );
    }

    // Marker inspection is intentionally limited to ASCII-compatible
    // encodings. UTF-16 documents retain their original bytes and are
    // classified without lossy conversion.
    if (info.encoding == PEHtmlEncoding::ASCII ||
        info.encoding == PEHtmlEncoding::UTF8 ||
        info.encoding == PEHtmlEncoding::UTF8WithBOM) {
        const std::string text = lowercase_ascii(
            html_data,
            content_start,
            std::min<std::size_t>(
                html_data.size() - content_start,
                1024U * 1024U
            )
        );

        info.has_html_element =
            contains_marker(text, "<html");

        info.has_doctype =
            contains_marker(text, "<!doctype html");

        info.appears_to_be_html =
            info.has_html_element ||
            info.has_doctype ||
            contains_marker(text, "<head") ||
            contains_marker(text, "<body");
    } else if (info.encoding == PEHtmlEncoding::UTF16LE ||
               info.encoding == PEHtmlEncoding::UTF16BE) {
        const std::size_t inspect_size =
            std::min<std::size_t>(
                html_data.size() - content_start,
                1024U * 1024U
            );

        const bool little_endian =
            info.encoding == PEHtmlEncoding::UTF16LE;

        std::string text;
        text.reserve(inspect_size / 2);

        for (std::size_t i = 0; i + 1 < inspect_size; i += 2) {
            const std::uint8_t first =
                byte_at(html_data, content_start + i);
            const std::uint8_t second =
                byte_at(html_data, content_start + i + 1);

            const std::uint16_t code_unit = little_endian
                ? static_cast<std::uint16_t>(first | (second << 8))
                : static_cast<std::uint16_t>((first << 8) | second);

            text.push_back(
                code_unit <= 0x7F
                    ? static_cast<char>(
                        std::tolower(static_cast<unsigned char>(code_unit))
                    )
                    : ' '
            );
        }

        info.has_html_element =
            contains_marker(text, "<html");

        info.has_doctype =
            contains_marker(text, "<!doctype html");

        info.appears_to_be_html =
            info.has_html_element ||
            info.has_doctype ||
            contains_marker(text, "<head") ||
            contains_marker(text, "<body");
    }

    if (!info.appears_to_be_html) {
        info.warnings.emplace_back(
            "No recognizable HTML document markers were found"
        );
    }

    if (options_.require_valid_encoding && !info.valid_encoding) {
        return std::unexpected(PEHtmlError{
            PEHtmlErrorCode::InvalidEncoding,
            content_start,
            "HTML resource does not use a supported valid encoding"
        });
    }

    if (options_.require_html_marker && !info.appears_to_be_html) {
        return std::unexpected(PEHtmlError{
            PEHtmlErrorCode::InvalidDocument,
            content_start,
            "Resource does not contain recognizable HTML markers"
        });
    }

    info.valid = info.valid_encoding &&
        (!options_.require_html_marker || info.appears_to_be_html);

    if (options_.include_raw_data) {
        resource.raw_data.assign(
            html_data.begin(),
            html_data.end()
        );
    }

    resource.valid = info.valid;
    resource.warnings = info.warnings;

    return resource;
}

std::expected<PEHtmlSummary, PEHtmlError>
PEHtmlParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEHtmlError{
        PEHtmlErrorCode::ResourceDirectoryMissing,
        0,
        "PE RT_HTML resource enumeration is not connected yet; "
        "use parse_html_data() to inspect an individual resource"
    });
}

} // namespace uncompile
