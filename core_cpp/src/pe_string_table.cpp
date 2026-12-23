#include "uncompile/pe_string_table.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t STRINGS_PER_BLOCK = 16;

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8U)
    );
}

PEStringTableError make_error(
    PEStringTableErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEStringTableError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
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

bool is_high_surrogate(char16_t value) noexcept {
    return value >= 0xD800 && value <= 0xDBFF;
}

bool is_low_surrogate(char16_t value) noexcept {
    return value >= 0xDC00 && value <= 0xDFFF;
}

} // namespace

PEStringTableParser::PEStringTableParser(
    PEStringTableParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::uint32_t PEStringTableParser::make_string_id(
    std::uint16_t block_id,
    std::uint8_t index_in_block
) noexcept {
    // Windows resource block numbering starts at one.
    // Block 1 contains IDs 0 through 15.
    if (block_id == 0 || index_in_block >= STRINGS_PER_BLOCK) {
        return std::numeric_limits<std::uint32_t>::max();
    }

    return
        (static_cast<std::uint32_t>(block_id) - 1U) *
        static_cast<std::uint32_t>(STRINGS_PER_BLOCK) +
        index_in_block;
}

std::expected<std::string, PEStringTableError>
PEStringTableParser::utf16_to_utf8(
    std::u16string_view input,
    bool reject_invalid
) {
    std::string output;
    output.reserve(input.size() * 3);

    for (std::size_t i = 0; i < input.size(); ++i) {
        const char16_t current = input[i];
        std::uint32_t codepoint = current;

        if (is_high_surrogate(current)) {
            if (i + 1 < input.size() &&
                is_low_surrogate(input[i + 1])) {
                const std::uint32_t high =
                    static_cast<std::uint32_t>(current) - 0xD800U;
                const std::uint32_t low =
                    static_cast<std::uint32_t>(input[i + 1]) - 0xDC00U;

                codepoint = 0x10000U + (high << 10U) + low;
                ++i;
            } else {
                if (reject_invalid) {
                    return std::unexpected(make_error(
                        PEStringTableErrorCode::InvalidUtf16,
                        i,
                        "Unpaired UTF-16 high surrogate."
                    ));
                }
                codepoint = 0xFFFDU;
            }
        } else if (is_low_surrogate(current)) {
            if (reject_invalid) {
                return std::unexpected(make_error(
                    PEStringTableErrorCode::InvalidUtf16,
                    i,
                    "Unpaired UTF-16 low surrogate."
                ));
            }
            codepoint = 0xFFFDU;
        }

        append_utf8(output, codepoint);
    }

    return output;
}

std::expected<PEStringBlock, PEStringTableError>
PEStringTableParser::parse_block_data(
    std::span<const std::byte> block_data,
    std::uint16_t block_id,
    std::uint16_t language_id
) const {
    if (block_id == 0) {
        return std::unexpected(make_error(
            PEStringTableErrorCode::InvalidBlock,
            0,
            "String resource block ID must be greater than zero."
        ));
    }

    if (options_.max_string_length == 0 ||
        options_.max_total_utf16_units == 0) {
        return std::unexpected(make_error(
            PEStringTableErrorCode::ResourceLimitExceeded,
            0,
            "String-table parser limits must be greater than zero."
        ));
    }

    PEStringBlock block;
    block.block_id = block_id;
    block.language_id = language_id;
    block.entries.reserve(STRINGS_PER_BLOCK);

    std::size_t offset = 0;
    std::size_t total_units = 0;

    for (std::size_t index = 0;
         index < STRINGS_PER_BLOCK;
         ++index) {

        if (offset > block_data.size() ||
            block_data.size() - offset < sizeof(std::uint16_t)) {
            return std::unexpected(make_error(
                PEStringTableErrorCode::TruncatedData,
                offset,
                "String block ended before all 16 length fields were read."
            ));
        }

        const std::uint16_t length = read_u16(block_data, offset);
        offset += sizeof(std::uint16_t);

        if (length > options_.max_string_length) {
            return std::unexpected(make_error(
                PEStringTableErrorCode::ResourceLimitExceeded,
                offset - sizeof(std::uint16_t),
                "String length exceeds the configured maximum."
            ));
        }

        if (static_cast<std::size_t>(length) >
            (block_data.size() - offset) / sizeof(std::uint16_t)) {
            return std::unexpected(make_error(
                PEStringTableErrorCode::TruncatedData,
                offset,
                "UTF-16 string extends beyond the resource block."
            ));
        }

        if (total_units > options_.max_total_utf16_units -
            static_cast<std::size_t>(length)) {
            return std::unexpected(make_error(
                PEStringTableErrorCode::ResourceLimitExceeded,
                offset,
                "Total UTF-16 unit limit exceeded."
            ));
        }

        total_units += length;

        PEStringEntry entry;
        entry.block_id = block_id;
        entry.index_in_block = static_cast<std::uint8_t>(index);
        entry.language_id = language_id;
        entry.string_id = make_string_id(
            block_id,
            static_cast<std::uint8_t>(index)
        );

        entry.utf16_value.reserve(length);

        for (std::size_t j = 0; j < length; ++j) {
            entry.utf16_value.push_back(
                static_cast<char16_t>(read_u16(
                    block_data,
                    offset + j * sizeof(std::uint16_t)
                ))
            );
        }

        offset += static_cast<std::size_t>(length) *
                  sizeof(std::uint16_t);

        entry.is_empty = entry.utf16_value.empty();

        auto converted = utf16_to_utf8(
            entry.utf16_value,
            options_.reject_invalid_utf16
        );

        if (!converted) {
            if (options_.reject_invalid_utf16) {
                return std::unexpected(converted.error());
            }

            entry.warnings.emplace_back(
                "Invalid UTF-16 was replaced during UTF-8 conversion."
            );
            entry.utf8_value.clear();
        } else {
            entry.utf8_value = std::move(*converted);
        }

        entry.valid = converted.has_value();

        if (entry.is_empty) {
            ++block.non_empty_count;
        }

        if (!entry.is_empty || options_.include_empty_strings) {
            block.entries.push_back(std::move(entry));
        }
    }

    block.complete = true;
    return block;
}

std::expected<PEStringTableSummary, PEStringTableError>
PEStringTableParser::parse(
    const PEImage&,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEStringTableErrorCode::InvalidImage,
            0,
            "Cannot parse string resources from an empty PE image."
        ));
    }

    if (options_.max_blocks == 0 || options_.max_strings == 0) {
        return std::unexpected(make_error(
            PEStringTableErrorCode::ResourceLimitExceeded,
            0,
            "String-table parser limits must be greater than zero."
        ));
    }

    return std::unexpected(make_error(
        PEStringTableErrorCode::ResourceDirectoryMissing,
        0,
        "PE resource enumeration is required to locate RT_STRING blocks."
    ));
}

} // namespace uncompile
