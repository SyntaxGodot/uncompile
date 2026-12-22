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
    return StringExtractionError{
        code,
        offset,
        std::move(message)
    };
}

std::uint8_t byte_at(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return std::to_integer<std::uint8_t>(data[offset]);
}

bool is_ascii_printable(std::uint8_t value) noexcept {
    return value >= 0x20U && value <= 0x7eU;
}

bool is_unicode_printable(std::uint32_t value) noexcept {
    if (value < 0x20U) {
        return false;
    }

    if (value >= 0x7fU && value <= 0x9fU) {
        return false;
    }

    if (value >= 0xd800U && value <= 0xdfffU) {
        return false;
    }

    if (value > 0x10ffffU) {
        return false;
    }

    if ((value & 0xffffU) == 0xfffeU ||
        (value & 0xffffU) == 0xffffU) {
        return false;
    }

    return true;
}

void append_utf8(
    std::string& output,
    std::uint32_t codepoint
) {
    if (codepoint <= 0x7fU) {
        output.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7ffU) {
        output.push_back(static_cast<char>(
            0xc0U | (codepoint >> 6U)
        ));
        output.push_back(static_cast<char>(
            0x80U | (codepoint & 0x3fU)
        ));
    } else if (codepoint <= 0xffffU) {
        output.push_back(static_cast<char>(
            0xe0U | (codepoint >> 12U)
        ));
        output.push_back(static_cast<char>(
            0x80U | ((codepoint >> 6U) & 0x3fU)
        ));
        output.push_back(static_cast<char>(
            0x80U | (codepoint & 0x3fU)
        ));
    } else {
        output.push_back(static_cast<char>(
            0xf0U | (codepoint >> 18U)
        ));
        output.push_back(static_cast<char>(
            0x80U | ((codepoint >> 12U) & 0x3fU)
        ));
        output.push_back(static_cast<char>(
            0x80U | ((codepoint >> 6U) & 0x3fU)
        ));
        output.push_back(static_cast<char>(
            0x80U | (codepoint & 0x3fU)
        ));
    }
}

struct DecodedCodepoint {
    std::uint32_t value{0};
    std::size_t length{0};
};

bool decode_utf8(
    std::span<const std::byte> data,
    std::size_t offset,
    DecodedCodepoint& decoded
) noexcept {
    if (offset >= data.size()) {
        return false;
    }

    const auto first = byte_at(data, offset);

    if (first <= 0x7fU) {
        decoded = {first, 1};
        return true;
    }

    std::size_t length = 0;
    std::uint32_t value = 0;
    std::uint32_t minimum = 0;

    if (first >= 0xc2U && first <= 0xdfU) {
        length = 2;
        value = first & 0x1fU;
        minimum = 0x80U;
    } else if (first >= 0xe0U && first <= 0xefU) {
        length = 3;
        value = first & 0x0fU;
        minimum = 0x800U;
    } else if (first >= 0xf0U && first <= 0xf4U) {
        length = 4;
        value = first & 0x07U;
        minimum = 0x10000U;
    } else {
        return false;
    }

    if (length > data.size() - offset) {
        return false;
    }

    for (std::size_t i = 1; i < length; ++i) {
        const auto next = byte_at(data, offset + i);

        if ((next & 0xc0U) != 0x80U) {
            return false;
        }

        value = (value << 6U) | (next & 0x3fU);
    }

    if (value < minimum ||
        value > 0x10ffffU ||
        (value >= 0xd800U && value <= 0xdfffU)) {
        return false;
    }

    decoded = {value, length};
    return true;
}

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset,
    bool little_endian
) noexcept {
    const auto first = byte_at(data, offset);
    const auto second = byte_at(data, offset + 1);

    if (little_endian) {
        return static_cast<std::uint16_t>(
            first | (static_cast<std::uint16_t>(second) << 8U)
        );
    }

    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(first) << 8U) | second
    );
}

bool decode_utf16(
    std::span<const std::byte> data,
    std::size_t offset,
    bool little_endian,
    DecodedCodepoint& decoded
) noexcept {
    if (offset > data.size() || data.size() - offset < 2) {
        return false;
    }

    const auto first = read_u16(data, offset, little_endian);

    if (first >= 0xd800U && first <= 0xdbffU) {
        if (data.size() - offset < 4) {
            return false;
        }

        const auto second = read_u16(
            data,
            offset + 2,
            little_endian
        );

        if (second < 0xdc00U || second > 0xdfffU) {
            return false;
        }

        const auto high = static_cast<std::uint32_t>(
            first - 0xd800U
        );

        const auto low = static_cast<std::uint32_t>(
            second - 0xdc00U
        );

        decoded.value = 0x10000U + (high << 10U) + low;
        decoded.length = 4;
        return true;
    }

    if (first >= 0xdc00U && first <= 0xdfffU) {
        return false;
    }

    decoded = {first, 2};
    return true;
}

std::expected<void, StringExtractionError> validate_options(
    const StringExtractorOptions& options
) {
    if (options.minimum_length == 0 ||
        options.maximum_string_length == 0 ||
        options.maximum_input_size == 0 ||
        options.maximum_results == 0 ||
        options.minimum_length > options.maximum_string_length) {
        return std::unexpected(make_error(
            StringExtractionErrorCode::InvalidOptions,
            0,
            "String extraction limits are invalid."
        ));
    }

    return {};
}

std::expected<void, StringExtractionError> append_result(
    std::vector<ExtractedString>& results,
    const StringExtractorOptions& options,
    std::string value,
    std::size_t offset,
    std::size_t byte_length,
    StringEncoding encoding
) {
    if (value.size() < options.minimum_length) {
        return {};
    }

    if (results.size() >= options.maximum_results) {
        return std::unexpected(make_error(
            StringExtractionErrorCode::ExtractionLimitExceeded,
            offset,
            "Maximum extracted string count exceeded."
        ));
    }

    results.push_back(ExtractedString{
        std::move(value),
        static_cast<std::uint64_t>(offset),
        static_cast<std::uint64_t>(byte_length),
        encoding
    });

    return {};
}

std::expected<void, StringExtractionError> extract_ascii_impl(
    std::span<const std::byte> data,
    const StringExtractorOptions& options,
    std::vector<ExtractedString>& results
) {
    std::size_t cursor = 0;

    while (cursor < data.size()) {
        if (!is_ascii_printable(byte_at(data, cursor))) {
            ++cursor;
            continue;
        }

        const auto start = cursor;
        std::string value;

        while (cursor < data.size() &&
               is_ascii_printable(byte_at(data, cursor)) &&
               value.size() < options.maximum_string_length) {
            value.push_back(static_cast<char>(
                byte_at(data, cursor)
            ));
            ++cursor;
        }

        auto result = append_result(
            results,
            options,
            std::move(value),
            start,
            cursor - start,
            StringEncoding::ASCII
        );

        if (!result) {
            return std::unexpected(result.error());
        }

        // Skip the remainder of an overlong run rather than emitting
        // several misleading fragments from one continuous string.
        if (cursor < data.size() &&
            is_ascii_printable(byte_at(data, cursor))) {
            while (cursor < data.size() &&
                   is_ascii_printable(byte_at(data, cursor))) {
                ++cursor;
            }
        }
    }

    return {};
}

std::expected<void, StringExtractionError> extract_utf8_impl(
    std::span<const std::byte> data,
    const StringExtractorOptions& options,
    std::vector<ExtractedString>& results
) {
    std::size_t cursor = 0;

    while (cursor < data.size()) {
        DecodedCodepoint first;

        if (!decode_utf8(data, cursor, first) ||
            !is_unicode_printable(first.value)) {
            ++cursor;
            continue;
        }

        const auto start = cursor;
        std::string value;
        bool contains_multibyte = false;

        while (cursor < data.size()) {
            DecodedCodepoint decoded;

            if (!decode_utf8(data, cursor, decoded) ||
                !is_unicode_printable(decoded.value)) {
                break;
            }

            if (decoded.length > options.maximum_string_length -
                std::min(options.maximum_string_length, value.size())) {
                break;
            }

            if (decoded.length > 1) {
                contains_multibyte = true;
            }

            for (std::size_t i = 0; i < decoded.length; ++i) {
                value.push_back(static_cast<char>(
                    byte_at(data, cursor + i)
                ));
            }

            cursor += decoded.length;
        }

        if (contains_multibyte || options.include_ascii_only_utf8) {
            auto result = append_result(
                results,
                options,
                std::move(value),
                start,
                cursor - start,
                StringEncoding::UTF8
            );

            if (!result) {
                return std::unexpected(result.error());
            }
        }

        if (cursor == start) {
            ++cursor;
        } else if (cursor < data.size()) {
            // Avoid repeatedly examining continuation bytes.
            ++cursor;
        }
    }

    return {};
}

std::expected<void, StringExtractionError> extract_utf16_impl(
    std::span<const std::byte> data,
    const StringExtractorOptions& options,
    std::vector<ExtractedString>& results,
    bool little_endian
) {
    std::size_t cursor = 0;

    const auto encoding = little_endian
        ? StringEncoding::UTF16LE
        : StringEncoding::UTF16BE;

    while (cursor + 1 < data.size()) {
        DecodedCodepoint first;

        if (!decode_utf16(data, cursor, little_endian, first) ||
            !is_unicode_printable(first.value)) {
            ++cursor;
            continue;
        }

        const auto start = cursor;
        std::string value;

        while (cursor + 1 < data.size()) {
            DecodedCodepoint decoded;

            if (!decode_utf16(data, cursor, little_endian, decoded) ||
                !is_unicode_printable(decoded.value)) {
                break;
            }

            if (decoded.value <= 0xffffU) {
                if (value.size() >= options.maximum_string_length) {
                    break;
                }
            } else if (value.size() >
                       options.maximum_string_length - 4) {
                break;
            }

            append_utf8(value, decoded.value);
            cursor += decoded.length;
        }

        auto result = append_result(
            results,
            options,
            std::move(value),
            start,
            cursor - start,
            encoding
        );

        if (!result) {
            return std::unexpected(result.error());
        }

        if (cursor == start) {
            ++cursor;
        }
    }

    return {};
}

void deduplicate_results(
    std::vector<ExtractedString>& results
) {
    std::sort(
        results.begin(),
        results.end(),
        [](const ExtractedString& left,
           const ExtractedString& right) {
            if (left.offset != right.offset) {
                return left.offset < right.offset;
            }

            if (left.byte_length != right.byte_length) {
                return left.byte_length > right.byte_length;
            }

            return left.encoding < right.encoding;
        }
    );

    results.erase(
        std::unique(
            results.begin(),
            results.end(),
            [](const ExtractedString& left,
               const ExtractedString& right) {
                return left.offset == right.offset &&
                       left.byte_length == right.byte_length &&
                       left.value == right.value;
            }
        ),
        results.end()
    );
}

} // namespace

StringExtractor::StringExtractor(
    StringExtractorOptions options
) noexcept
    : options_(std::move(options)) {}

const StringExtractorOptions&
StringExtractor::options() const noexcept {
    return options_;
}

std::expected<std::vector<ExtractedString>, StringExtractionError>
StringExtractor::extract(
    std::span<const std::byte> data
) const {
    auto valid = validate_options(options_);

    if (!valid) {
        return std::unexpected(valid.error());
    }

    if (data.empty()) {
        return std::unexpected(make_error(
            StringExtractionErrorCode::EmptyInput,
            0,
            "Cannot extract strings from empty input."
        ));
    }

    if (data.size() > options_.maximum_input_size) {
        return std::unexpected(make_error(
            StringExtractionErrorCode::InputTooLarge,
            0,
            "Input exceeds the configured maximum size."
        ));
    }

    std::vector<ExtractedString> results;

    if (options_.extract_ascii) {
        auto status = extract_ascii_impl(data, options_, results);
        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.extract_utf8) {
        auto status = extract_utf8_impl(data, options_, results);
        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.extract_utf16le) {
        auto status = extract_utf16_impl(
            data,
            options_,
            results,
            true
        );

        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.extract_utf16be) {
        auto status = extract_utf16_impl(
            data,
            options_,
            results,
            false
        );

        if (!status) {
            return std::unexpected(status.error());
        }
    }

    if (options_.deduplicate_overlapping) {
        deduplicate_results(results);
    } else {
        std::sort(
            results.begin(),
            results.end(),
            [](const ExtractedString& left,
               const ExtractedString& right) {
                return left.offset < right.offset;
            }
        );
    }

    return results;
}

std::expected<std::vector<ExtractedString>, StringExtractionError>
StringExtractor::extract_ascii(
    std::span<const std::byte> data
) const {
    auto options = options_;
    options.extract_ascii = true;
    options.extract_utf8 = false;
    options.extract_utf16le = false;
    options.extract_utf16be = false;

    return StringExtractor(options).extract(data);
}

std::expected<std::vector<ExtractedString>, StringExtractionError>
StringExtractor::extract_utf16le(
    std::span<const std::byte> data
) const {
    auto options = options_;
    options.extract_ascii = false;
    options.extract_utf8 = false;
    options.extract_utf16le = true;
    options.extract_utf16be = false;

    return StringExtractor(options).extract(data);
}

std::expected<std::vector<ExtractedString>, StringExtractionError>
StringExtractor::extract_utf16be(
    std::span<const std::byte> data
) const {
    auto options = options_;
    options.extract_ascii = false;
    options.extract_utf8 = false;
    options.extract_utf16le = false;
    options.extract_utf16be = true;

    return StringExtractor(options).extract(data);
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

    return "Unknown";
}

} // namespace uncompile
