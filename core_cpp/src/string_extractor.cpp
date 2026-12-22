#include "uncompile/string_extractor.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

StringExtractionError make_error(
    StringExtractionErrorCode code,
    std::size_t offset,
    std::string message
) {
    return {code, offset, std::move(message)};
}

bool is_ascii_printable(std::uint8_t value) noexcept {
    return value >= 0x20 && value <= 0x7E;
}

bool is_unicode_printable(std::uint32_t value) noexcept {
    if (value < 0x20) {
        return false;
    }

    if (value >= 0x7F && value <= 0x9F) {
        return false;
    }

    if (value > 0x10FFFF) {
        return false;
    }

    if (value >= 0xD800 && value <= 0xDFFF) {
        return false;
    }

    return true;
}

void append_utf8(std::string& output, std::uint32_t codepoint) {
    if (codepoint <= 0x7F) {
        output.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7FF) {
        output.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else if (codepoint <= 0xFFFF) {
        output.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
        output.push_back(static_cast<char>(
            0x80 | ((codepoint >> 6) & 0x3F)
        ));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    } else {
        output.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
        output.push_back(static_cast<char>(
            0x80 | ((codepoint >> 12) & 0x3F)
        ));
        output.push_back(static_cast<char>(
            0x80 | ((codepoint >> 6) & 0x3F)
        ));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
    }
}

bool decode_utf8(
    std::span<const std::byte> data,
    std::size_t offset,
    std::uint32_t& codepoint,
    std::size_t& width
) noexcept {
    const auto first = std::to_integer<std::uint8_t>(data[offset]);

    if (first <= 0x7F) {
        codepoint = first;
        width = 1;
        return true;
    }

    std::uint32_t value = 0;
    std::size_t count = 0;

    if (first >= 0xC2 && first <= 0xDF) {
        value = first & 0x1F;
        count = 2;
    } else if (first >= 0xE0 && first <= 0xEF) {
        value = first & 0x0F;
        count = 3;
    } else if (first >= 0xF0 && first <= 0xF4) {
        value = first & 0x07;
        count = 4;
    } else {
        return false;
    }

    if (count > data.size() - offset) {
        return false;
    }

    for (std::size_t i = 1; i < count; ++i) {
        const auto next =
            std::to_integer<std::uint8_t>(data[offset + i]);

        if ((next & 0xC0) != 0x80) {
            return false;
        }

        value = (value << 6) | (next & 0x3F);
    }

    if ((count == 3 && value < 0x800) ||
        (count == 4 && value < 0x10000) ||
        !is_unicode_printable(value)) {
        return false;
    }

    codepoint = value;
    width = count;
    return true;
}

bool same_result(
    const ExtractedString& left,
    const ExtractedString& right
) noexcept {
    return left.offset == right.offset &&
           left.encoding == right.encoding &&
           left.value == right.value;
}

void append_result(
    std::vector<ExtractedString>& results,
    ExtractedString result,
    const StringExtractorOptions& options
) {
    if (result.value.empty()) {
        return;
    }

    if (options.deduplicate_overlapping) {
        const auto duplicate = std::find_if(
            results.begin(),
            results.end(),
            [&](const ExtractedString& existing) {
                return same_result(existing, result);
            }
        );

        if (duplicate != results.end()) {
            return;
        }
    }

    results.push_back(std::move(result));
}

std::expected<void, StringExtractionError> check_limit(
    const std::vector<ExtractedString>& results,
    const StringExtractorOptions& options,
    std::size_t offset
) {
    if (results.size() >= options.maximum_strings) {
        return std::unexpected(make_error(
            StringExtractionErrorCode::ExtractionLimitExceeded,
            offset,
            "Maximum extracted string count exceeded."
        ));
    }

    return {};
}

std::expected<void, StringExtractionError> extract_ascii(
    std::span<const std::byte> data,
    const StringExtractorOptions& options,
    std::vector<ExtractedString>& results
) {
    std::size_t cursor = 0;

    while (cursor < data.size()) {
        const std::size_t start = cursor;
        std::string value;

        while (cursor < data.size() &&
               value.size() < options.maximum_string_length) {
            const auto byte =
                std::to_integer<std::uint8_t>(data[cursor]);

            if (!is_ascii_printable(byte)) {
                break;
            }

            value.push_back(static_cast<char>(byte));
            ++cursor;
        }

        if (value.size() >= options.minimum_string_length) {
            auto limit = check_limit(results, options, start);
            if (!limit) {
                return limit;
            }

            append_result(results, {
                std::move(value),
                StringEncoding::ASCII,
                start,
                cursor - start
            }, options);
        }

        if (cursor == start) {
            ++cursor;
        }
    }

    return {};
}

std::expected<void, StringExtractionError> extract_utf8(
    std::span<const std::byte> data,
    const StringExtractorOptions& options,
    std::vector<ExtractedString>& results
) {
    std::size_t cursor = 0;

    while (cursor < data.size()) {
        const std::size_t start = cursor;
        std::string value;
        std::size_t character_count = 0;
        bool contains_multibyte = false;

        while (cursor < data.size() &&
               cursor - start < options.maximum_string_length) {
            std::uint32_t codepoint = 0;
            std::size_t width = 0;

            if (!decode_utf8(data, cursor, codepoint, width)) {
                break;
            }

            if (codepoint == 0) {
                break;
            }

            contains_multibyte |= width > 1;
            append_utf8(value, codepoint);
            cursor += width;
            ++character_count;
        }

        const bool eligible =
            contains_multibyte || options.include_ascii_only_utf8;

        if (eligible && character_count >= options.minimum_string_length) {
            auto limit = check_limit(results, options, start);
            if (!limit) {
                return limit;
            }

            append_result(results, {
                std::move(value),
                StringEncoding::UTF8,
                start,
                cursor - start
            }, options);
        }

        if (cursor == start) {
            ++cursor;
        }
    }

    return {};
}

std::expected<void, StringExtractionError> extract_utf16(
    std::span<const std::byte> data,
    const StringExtractorOptions& options,
    std::vector<ExtractedString>& results,
    bool little_endian
) {
    std::size_t cursor = 0;

    while (cursor + 1 < data.size()) {
        const std::size_t start = cursor;
        std::string value;
        std::size_t character_count = 0;

        while (cursor + 1 < data.size() &&
               cursor - start <= options.maximum_string_length &&
               options.maximum_string_length - (cursor - start) >= 2) {
            const auto first =
                std::to_integer<std::uint8_t>(data[cursor]);
            const auto second =
                std::to_integer<std::uint8_t>(data[cursor + 1]);

            std::uint16_t unit = little_endian
                ? static_cast<std::uint16_t>(first | (second << 8))
                : static_cast<std::uint16_t>((first << 8) | second);

            if (unit == 0) {
                break;
            }

            cursor += 2;
            std::uint32_t codepoint = unit;

            if (unit >= 0xD800 && unit <= 0xDBFF) {
                if (cursor + 1 >= data.size()) {
                    break;
                }

                const auto third =
                    std::to_integer<std::uint8_t>(data[cursor]);
                const auto fourth =
                    std::to_integer<std::uint8_t>(data[cursor + 1]);

                const std::uint16_t low = little_endian
                    ? static_cast<std::uint16_t>(third | (fourth << 8))
                    : static_cast<std::uint16_t>((third << 8) | fourth);

                if (low < 0xDC00 || low > 0xDFFF) {
                    break;
                }

                cursor += 2;
                codepoint = 0x10000 +
                    ((static_cast<std::uint32_t>(unit) - 0xD800) << 10) +
                    (static_cast<std::uint32_t>(low) - 0xDC00);
            } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
                break;
            }

            if (!is_unicode_printable(codepoint)) {
                break;
            }

            append_utf8(value, codepoint);
            ++character_count;
        }

        if (character_count >= options.minimum_string_length) {
            auto limit = check_limit(results, options, start);
            if (!limit) {
                return limit;
            }

            append_result(results, {
                std::move(value),
                little_endian
                    ? StringEncoding::UTF16LE
                    : StringEncoding::UTF16BE,
                start,
                cursor - start
            }, options);
        }

        if (cursor == start) {
            cursor += 2;
        }
    }

    return {};
}

} // namespace

StringExtractor::StringExtractor(StringExtractorOptions options)
    : options_(std::move(options)) {}

const StringExtractorOptions&
StringExtractor::options() const noexcept {
    return options_;
}

std::expected<std::vector<ExtractedString>, StringExtractionError>
StringExtractor::extract(std::span<const std::byte> data) const {
    if (options_.minimum_string_length == 0 ||
        options_.maximum_string_length == 0 ||
        options_.maximum_strings == 0 ||
        options_.minimum_string_length > options_.maximum_string_length) {
        return std::unexpected(make_error(
            StringExtractionErrorCode::InvalidOptions,
            0,
            "Invalid string extraction limits."
        ));
    }

    std::vector<ExtractedString> results;

    if (options_.extract_ascii) {
        auto status = extract_ascii(data, options_, results);
        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.extract_utf8) {
        auto status = extract_utf8(data, options_, results);
        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.extract_utf16le) {
        auto status = extract_utf16(data, options_, results, true);
        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.extract_utf16be) {
        auto status = extract_utf16(data, options_, results, false);
        if (!status) {
            return std::unexpected(status.error());
        }
    }

    std::sort(
        results.begin(),
        results.end(),
        [](const ExtractedString& left, const ExtractedString& right) {
            if (left.offset != right.offset) {
                return left.offset < right.offset;
            }

            return left.encoding < right.encoding;
        }
    );

    return results;
}

const char* to_string(StringEncoding encoding) noexcept {
    switch (encoding) {
        case StringEncoding::ASCII:
            return "ASCII";
        case StringEncoding::UTF8:
            return "UTF-8";
        case StringEncoding::UTF16LE:
            return "UTF-16LE";
        case StringEncoding::UTF16BE:
            return "UTF-16BE";
    }

    return "unknown";
}

const char* to_string(StringExtractionErrorCode code) noexcept {
    switch (code) {
        case StringExtractionErrorCode::InvalidInput:
            return "invalid-input";
        case StringExtractionErrorCode::InvalidOptions:
            return "invalid-options";
        case StringExtractionErrorCode::ExtractionLimitExceeded:
            return "extraction-limit-exceeded";
    }

    return "unknown";
}

} // namespace uncompile
