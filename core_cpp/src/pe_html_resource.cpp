#include "uncompile/pe_html_resource.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <string>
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
    std::initializer_list<std::uint8_t> bytes
) noexcept {
    if (data.size() < bytes.size()) {
        return false;
    }

    std::size_t index = 0;

    for (const auto value : bytes) {
        if (byte_at(data, index++) != value) {
            return false;
        }
    }

    return true;
}

bool valid_utf8(std::span<const std::byte> data) noexcept {
    std::size_t i = 0;

    while (i < data.size()) {
        const std::uint8_t first = byte_at(data, i);

        if (first < 0x80) {
            ++i;
            continue;
        }

        std::size_t continuation_count = 0;

        if ((first & 0xE0) == 0xC0) {
            continuation_count = 1;
            if (first < 0xC2) {
                return false;
            }
        } else if ((first & 0xF0) == 0xE0) {
            continuation_count = 2;
        } else if ((first & 0xF8) == 0xF0) {
            continuation_count = 3;
            if (first > 0xF4) {
                return false;
            }
        } else {
            return false;
        }

        if (continuation_count > data.size() - i - 1) {
            return false;
        }

        for (std::size_t j = 1; j <= continuation_count; ++j) {
            const std::uint8_t next = byte_at(data, i + j);

            if ((next & 0xC0) != 0x80) {
                return false;
            }

            if (j == 1) {
                if (first == 0xE0 && next < 0xA0) return false;
                if (first == 0xED && next >= 0xA0) return false;
                if (first == 0xF0 && next < 0x90) return false;
                if (first == 0xF4 && next >= 0x90) return false;
            }
        }

        i += continuation_count + 1;
    }

    return true;
}

std::string lowercase_ascii(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length
) {
    std::string result;
    result.reserve(length);

    for (std::size_t i = 0; i < length; ++i) {
        const std::uint8_t value = byte_at(data, offset + i);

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

std::string utf16_to_ascii(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length,
    bool little_endian
) {
    std::string result;
    result.reserve(length / 2);

    for (std::size_t i = 0; i + 1 < length; i += 2) {
        const std::uint8_t first = byte_at(data, offset + i);
        const std::uint8_t second = byte_at(data, offset + i + 1);

        const std::uint16_t unit = little_endian
            ? static_cast<std::uint16_t>(first | (second << 8))
            : static_cast<std::uint16_t>((first << 8) | second);

        if (unit <= 0x7F) {
            result.push_back(
                static_cast<char>(
                    std::tolower(static_cast<unsigned char>(unit))
                )
            );
        } else {
            result.push_back(' ');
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

PEHtmlResourceParser::PEHtmlResourceParser(
    PEHtmlResourceParserOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEHtmlResource, PEHtmlResourceError>
PEHtmlResourceParser::parse_resource_data(
    std::span<const std::byte> resource_data,
    std::uint32_t resource_id,
    std::uint16_t language_id
) const {
    if (resource_data.empty()) {
        return std::unexpected(PEHtmlResourceError{
            PEHtmlResourceErrorCode::EmptyResource,
            0,
            "HTML resource is empty"
        });
    }

    if (resource_data.size() > options_.max_resource_size) {
        return std::unexpected(PEHtmlResourceError{
            PEHtmlResourceErrorCode::ResourceLimitExceeded,
            0,
            "HTML resource exceeds configured size limit"
        });
    }

    PEHtmlResource resource;
    resource.resource_id = resource_id;
    resource.language_id = language_id;

    PEHtmlResourceInfo& info = resource.info;
    info.resource_size = resource_data.size();

    std::size_t offset = 0;
    bool utf16_little_endian = true;

    if (starts_with(resource_data, {0xEF, 0xBB, 0xBF})) {
        info.encoding = PEHtmlResourceEncoding::UTF8BOM;
        info.has_bom = true;
        offset = 3;
    } else if (
        options_.detect_utf16 &&
        starts_with(resource_data, {0xFF, 0xFE})
    ) {
        info.encoding = PEHtmlResourceEncoding::UTF16LE;
        info.has_bom = true;
        utf16_little_endian = true;
        offset = 2;
    } else if (
        options_.detect_utf16 &&
        starts_with(resource_data, {0xFE, 0xFF})
    ) {
        info.encoding = PEHtmlResourceEncoding::UTF16BE;
        info.has_bom = true;
        utf16_little_endian = false;
        offset = 2;
    }

    const std::size_t available = resource_data.size() - offset;
    const std::size_t inspected = std::min(
        available,
        options_.max_inspection_size
    );

    info.inspected_size = inspected;
    info.inspection_truncated = inspected < available;

    if (info.inspection_truncated) {
        info.warnings.emplace_back(
            "Document inspection was truncated by the configured limit"
        );
    }

    std::string text;

    switch (info.encoding) {
        case PEHtmlResourceEncoding::UTF8BOM:
        case PEHtmlResourceEncoding::Unknown:
        case PEHtmlResourceEncoding::ASCII: {
            const auto view = resource_data.subspan(offset, inspected);

            const bool ascii_only = std::all_of(
                view.begin(),
                view.end(),
                [](std::byte value) {
                    const auto byte = std::to_integer<unsigned char>(value);
                    return byte < 0x80;
                }
            );

            if (ascii_only) {
                info.encoding = PEHtmlResourceEncoding::ASCII;
                info.encoding_valid = true;
            } else if (
                options_.validate_utf8 &&
                valid_utf8(view)
            ) {
                if (info.encoding != PEHtmlResourceEncoding::UTF8BOM) {
                    info.encoding = PEHtmlResourceEncoding::UTF8;
                }
                info.encoding_valid = true;
            } else {
                return std::unexpected(PEHtmlResourceError{
                    PEHtmlResourceErrorCode::InvalidEncoding,
                    offset,
                    "HTML resource contains invalid UTF-8 data"
                });
            }

            text = lowercase_ascii(resource_data, offset, inspected);
            break;
        }

        case PEHtmlResourceEncoding::UTF16LE:
        case PEHtmlResourceEncoding::UTF16BE: {
            if (inspected % 2 != 0) {
                info.warnings.emplace_back(
                    "UTF-16 inspection range ends with an incomplete code unit"
                );
            }

            info.encoding_valid = true;

            text = utf16_to_ascii(
                resource_data,
                offset,
                inspected,
                utf16_little_endian
            );
            break;
        }
    }

    info.has_doctype = contains(text, "<!doctype html");
    info.has_html_element = contains(text, "<html");
    info.has_head_element = contains(text, "<head");
    info.has_body_element = contains(text, "<body");
    info.has_script_element = contains(text, "<script");
    info.has_style_element = contains(text, "<style");

    info.looks_like_html =
        info.has_doctype ||
        info.has_html_element ||
        info.has_head_element ||
        info.has_body_element;

    info.valid = info.encoding_valid &&
                 (!options_.require_html_structure || info.looks_like_html);

    if (!info.looks_like_html) {
        info.warnings.emplace_back(
            "No common HTML document structure markers were detected"
        );
    }

    if (info.has_script_element) {
        info.warnings.emplace_back(
            "The document contains script markup; scripts were not executed"
        );
    }

    if (!info.valid && options_.require_html_structure) {
        return std::unexpected(PEHtmlResourceError{
            PEHtmlResourceErrorCode::InvalidHtml,
            offset,
            "Resource does not contain recognizable HTML structure"
        });
    }

    if (options_.include_raw_data) {
        resource.raw_data.assign(
            resource_data.begin(),
            resource_data.end()
        );
    }

    resource.valid = info.valid;
    resource.warnings = info.warnings;

    return resource;
}

std::expected<PEHtmlResourceSummary, PEHtmlResourceError>
PEHtmlResourceParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEHtmlResourceError{
        PEHtmlResourceErrorCode::ResourceDirectoryMissing,
        0,
        "PE RT_HTML resource enumeration is not integrated yet; "
        "use parse_resource_data() to inspect an extracted resource"
    });
}

} // namespace uncompile
