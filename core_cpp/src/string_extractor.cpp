#include "uncompile/string_extractor.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace uncompile {
namespace {

bool is_ascii_printable(std::uint8_t value) noexcept {
    return value >= 0x20 && value <= 0x7e;
}

bool is_unicode_printable(std::uint32_t codepoint) noexcept {
    if (codepoint < 0x20 ||
        (codepoint >= 0x7f && codepoint <= 0x9f)) {
        return false;
    }

    if (codepoint > 0x10ffff ||
        (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
        return false;
    }

    return true;
}

void append_utf8(std::string& output, std::uint32_t codepoint) {
    if (codepoint <= 0x7f) {
        output.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7ff) {
        output.push_back(static_cast<char>(0xc0 | (codepoint >> 6)));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else if (codepoint <= 0xffff) {
        output.push_back(static_cast<char>(0xe0 | (codepoint >> 12)));
        output.push_back(static_cast<char>(
            0x80 | ((codepoint >> 6) & 0x3f)
        ));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    } else {
        output.push_back(static_cast<char>(0xf0 | (codepoint >> 18)));
        output.push_back(static_cast<char>(
            0x80 | ((codepoint >> 12) & 0x3f)
        ));
        output.push_back(static_cast<char>(
            0x80 | ((codepoint >> 6) & 0x3f)
        ));
        output.push_back(static_cast<char>(0x80 | (codepoint & 0x3f)));
    }
}

bool decode_utf8(
    const std::uint8_t* bytes,
    std::size_t available,
    std::size_t& consumed,
    std::uint32_t& codepoint
) noexcept {
    if (available == 0) {
        return false;
    }

    const std::uint8_t first = bytes[0];

    if (first <= 0x7f) {
        consumed = 1;
        codepoint = first;
        return true;
    }

    std::size_t count = 0;
    std::uint32_t value = 0;
    std::uint32_t minimum = 0;

    if ((first & 0xe0) == 0xc0) {
        count = 2;
        value = first & 0x1f;
        minimum = 0x80;
    } else if ((first & 0xf0) == 0xe0) {
        count = 3;
        value = first & 0x0f;
        minimum = 0x800;
    } else if ((first & 0xf8) == 0xf0) {
        count = 4;
        value = first & 0x07;
        minimum = 0x10000;
    } else {
        return false;
    }

    if (available < count) {
        return false;
    }

    for (std::size_t i = 1; i < count; ++i) {
        const std::uint8_t next = bytes[i];

        if ((next & 0xc0) != 0x80) {
            return false;
        }

        value = (value << 6) | (next & 0x3f);
    }

    if (value < minimum ||
        value > 0x10ffff ||
        (value >= 0xd800 && value <= 0xdfff)) {
        return false;
    }

    consumed = count;
    codepoint = value;
    return true;
}

std::uint16_t read_u16(
    const std::uint8_t* bytes,
    bool little_endian
) noexcept {
    if (little_endian) {
        return static_cast<std::uint16_t>(
            bytes[0] | (static_cast<std::uint16_t>(bytes[1]) << 8)
        );
    }

    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[0]) << 8) | bytes[1]
    );
}

void append_result(
    std::vector<ExtractedString>& results,
    std::uint64_t offset,
    std::uint64_t byte_length,
    std::string value,
    StringEncoding encoding,
    bool printable,
    bool terminated,
    const StringExtractorOptions& options
) {
    if (results.size() >= options.maximum_results) {
        return;
    }

    if (value.size() < options.minimum_length ||
        value.size() > options.maximum_length) {
        return;
    }

    if (!options.include_non_printable && !printable) {
        return;
    }

    if (!options.include_unterminated && !terminated) {
        return;
    }

    results.push_back(ExtractedString{
        .file_offset = offset,
        .byte_length = byte_length,
        .value = std::move(value),
        .encoding = encoding,
        .printable = printable,
        .null_terminated = terminated
    });
}

void extract_ascii(
    const std::vector<std::uint8_t>& bytes,
    std::vector<ExtractedString>& results,
    const StringExtractorOptions& options
) {
    std::size_t index = 0;

    while (index < bytes.size() &&
           results.size() < options.maximum_results) {
        if (!is_ascii_printable(bytes[index])) {
            ++index;
            continue;
        }

        const std::size_t start = index;
        std::string value;

        while (index < bytes.size() &&
               is_ascii_printable(bytes[index]) &&
               value.size() < options.maximum_length) {
            value.push_back(static_cast<char>(bytes[index]));
            ++index;
        }

        const bool terminated =
            index < bytes.size() && bytes[index] == 0;

        append_result(
            results,
            start,
            index - start,
            std::move(value),
            StringEncoding::ASCII,
            true,
            terminated,
            options
        );
    }
}

void extract_utf8(
    const std::vector<std::uint8_t>& bytes,
    std::vector<ExtractedString>& results,
    const StringExtractorOptions& options
) {
    std::size_t index = 0;

    while (index < bytes.size() &&
           results.size() < options.maximum_results) {
        std::size_t consumed = 0;
        std::uint32_t codepoint = 0;

        if (!decode_utf8(
                bytes.data() + index,
                bytes.size() - index,
                consumed,
                codepoint)) {
            ++index;
            continue;
        }

        const std::size_t start = index;
        std::string value;
        bool printable = true;
        std::size_t characters = 0;

        while (index < bytes.size() &&
               characters < options.maximum_length) {
            if (!decode_utf8(
                    bytes.data() + index,
                    bytes.size() - index,
                    consumed,
                    codepoint)) {
                break;
            }

            if (!is_unicode_printable(codepoint)) {
                break;
            }

            append_utf8(value, codepoint);
            printable = printable && is_unicode_printable(codepoint);
            index += consumed;
            ++characters;
        }

        const bool terminated =
            index < bytes.size() && bytes[index] == 0;

        append_result(
            results,
            start,
            index - start,
            std::move(value),
            StringEncoding::UTF8,
            printable,
            terminated,
            options
        );

        if (index == start) {
            ++index;
        }
    }
}

void extract_utf16(
    const std::vector<std::uint8_t>& bytes,
    std::vector<ExtractedString>& results,
    const StringExtractorOptions& options,
    bool little_endian
) {
    std::size_t index = 0;

    while (index + 1 < bytes.size() &&
           results.size() < options.maximum_results) {
        const std::uint16_t first =
            read_u16(bytes.data() + index, little_endian);

        if (first < 0x20 ||
            (first >= 0x7f && first <= 0x9f) ||
            (first >= 0xd800 && first <= 0xdfff)) {
            index += 2;
            continue;
        }

        const std::size_t start = index;
        std::string value;
        std::size_t characters = 0;
        bool printable = true;

        while (index + 1 < bytes.size() &&
               characters < options.maximum_length) {
            std::uint32_t codepoint =
                read_u16(bytes.data() + index, little_endian);

            if (codepoint == 0) {
                break;
            }

            if (codepoint >= 0xd800 && codepoint <= 0xdbff) {
                if (index + 3 >= bytes.size()) {
                    break;
                }

                const std::uint16_t low =
                    read_u16(bytes.data() + index + 2, little_endian);

                if (low < 0xdc00 || low > 0xdfff) {
                    break;
                }

                codepoint = 0x10000 +
                    ((codepoint - 0xd800) << 10) +
                    (low - 0xdc00);

                index += 2;
            } else if (codepoint >= 0xdc00 && codepoint <= 0xdfff) {
                break;
            }

            if (!is_unicode_printable(codepoint)) {
                break;
            }

            append_utf8(value, codepoint);
            index += 2;
            ++characters;
        }

        const bool terminated =
            index + 1 < bytes.size() &&
            read_u16(bytes.data() + index, little_endian) == 0;

        append_result(
            results,
            start,
            index - start,
            std::move(value),
            little_endian
                ? StringEncoding::UTF16LE
                : StringEncoding::UTF16BE,
            printable,
            terminated,
            options
        );

        if (index == start) {
            index += 2;
        }
    }
}

} // namespace

StringExtractor::StringExtractor(StringExtractorOptions options)
    : options_(std::move(options)) {
    options_.minimum_length = std::max<std::size_t>(
        1,
        options_.minimum_length
    );

    options_.maximum_length = std::max(
        options_.minimum_length,
        options_.maximum_length
    );
}

std::vector<ExtractedString> StringExtractor::extract(
    std::span<const std::byte> data
) const {
    std::vector<ExtractedString> results;

    if (data.empty() || options_.maximum_results == 0) {
        return results;
    }

    std::vector<std::uint8_t> bytes;
    bytes.reserve(data.size());

    for (const std::byte value : data) {
        bytes.push_back(std::to_integer<std::uint8_t>(value));
    }

    if (options_.extract_ascii) {
        extract_ascii(bytes, results, options_);
    }

    if (options_.extract_utf8 &&
        results.size() < options_.maximum_results) {
        extract_utf8(bytes, results, options_);
    }

    if (options_.extract_utf16_le &&
        results.size() < options_.maximum_results) {
        extract_utf16(bytes, results, options_, true);
    }

    if (options_.extract_utf16_be &&
        results.size() < options_.maximum_results) {
        extract_utf16(bytes, results, options_, false);
    }

    std::sort(
        results.begin(),
        results.end(),
        [](const ExtractedString& left, const ExtractedString& right) {
            if (left.file_offset != right.file_offset) {
                return left.file_offset < right.file_offset;
            }

            return left.encoding < right.encoding;
        }
    );

    results.erase(
        std::unique(
            results.begin(),
            results.end(),
            [](const ExtractedString& left, const ExtractedString& right) {
                return left.file_offset == right.file_offset &&
                       left.encoding == right.encoding &&
                       left.value == right.value;
            }
        ),
        results.end()
    );

    return results;
}

const StringExtractorOptions& StringExtractor::options() const noexcept {
    return options_;
}

const char* to_string(StringEncoding encoding) noexcept {
    switch (encoding) {
        case StringEncoding::ASCII: return "ASCII";
        case StringEncoding::UTF8: return "UTF-8";
        case StringEncoding::UTF16LE: return "UTF-16LE";
        case StringEncoding::UTF16BE: return "UTF-16BE";
        default: return "Unknown";
    }
}

} // namespace uncompile
