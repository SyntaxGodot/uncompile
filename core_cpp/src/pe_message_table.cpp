#include "uncompile/pe_message_table.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (std::to_integer<std::uint8_t>(data[offset + 1]) << 8)
    );
}

std::uint32_t read_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return
        static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset])
        ) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 2])
        ) << 16) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 3])
        ) << 24);
}

bool range_valid(
    std::size_t offset,
    std::size_t length,
    std::size_t total
) noexcept {
    return offset <= total && length <= total - offset;
}

std::string decode_ansi(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length,
    bool& terminated
) {
    std::string result;
    result.reserve(length);

    terminated = false;

    for (std::size_t i = 0; i < length; ++i) {
        const auto value = std::to_integer<std::uint8_t>(
            data[offset + i]
        );

        if (value == 0) {
            terminated = true;
            break;
        }

        result.push_back(static_cast<char>(value));
    }

    return result;
}

std::string decode_utf16le(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length,
    bool& terminated,
    bool& valid
) {
    std::string result;
    result.reserve(length);

    terminated = false;
    valid = true;

    if (length % 2 != 0) {
        valid = false;
        return result;
    }

    for (std::size_t i = 0; i < length; i += 2) {
        const std::uint16_t unit = read_u16(data, offset + i);

        if (unit == 0) {
            terminated = true;
            break;
        }

        if (unit >= 0xD800 && unit <= 0xDBFF) {
            if (i + 3 >= length) {
                valid = false;
                break;
            }

            const std::uint16_t low = read_u16(data, offset + i + 2);

            if (low < 0xDC00 || low > 0xDFFF) {
                valid = false;
                break;
            }

            const std::uint32_t codepoint =
                0x10000 +
                ((static_cast<std::uint32_t>(unit) - 0xD800) << 10) +
                (static_cast<std::uint32_t>(low) - 0xDC00);

            result.push_back(
                static_cast<char>(0xF0 | (codepoint >> 18))
            );
            result.push_back(
                static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F))
            );
            result.push_back(
                static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F))
            );
            result.push_back(
                static_cast<char>(0x80 | (codepoint & 0x3F))
            );

            i += 2;
            continue;
        }

        if (unit >= 0xDC00 && unit <= 0xDFFF) {
            valid = false;
            break;
        }

        if (unit <= 0x7F) {
            result.push_back(static_cast<char>(unit));
        } else if (unit <= 0x7FF) {
            result.push_back(
                static_cast<char>(0xC0 | (unit >> 6))
            );
            result.push_back(
                static_cast<char>(0x80 | (unit & 0x3F))
            );
        } else {
            result.push_back(
                static_cast<char>(0xE0 | (unit >> 12))
            );
            result.push_back(
                static_cast<char>(0x80 | ((unit >> 6) & 0x3F))
            );
            result.push_back(
                static_cast<char>(0x80 | (unit & 0x3F))
            );
        }
    }

    return result;
}

} // namespace

PEMessageTableParser::PEMessageTableParser(
    PEMessageTableParserOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEMessageTable, PEMessageTableError>
PEMessageTableParser::parse_resource_data(
    std::span<const std::byte> data
) const {
    if (data.empty()) {
        return std::unexpected(PEMessageTableError{
            PEMessageTableErrorCode::EmptyResource,
            0,
            "Message-table resource is empty"
        });
    }

    if (data.size() > options_.max_resource_size) {
        return std::unexpected(PEMessageTableError{
            PEMessageTableErrorCode::ResourceLimitExceeded,
            0,
            "Message-table resource exceeds configured size limit"
        });
    }

    if (data.size() < 4) {
        return std::unexpected(PEMessageTableError{
            PEMessageTableErrorCode::TruncatedHeader,
            0,
            "Message-table header is truncated"
        });
    }

    const std::uint32_t block_count = read_u32(data, 0);

    if (block_count > options_.max_blocks) {
        return std::unexpected(PEMessageTableError{
            PEMessageTableErrorCode::ResourceLimitExceeded,
            0,
            "Message-table block count exceeds configured limit"
        });
    }

    constexpr std::size_t header_size = 4;
    constexpr std::size_t block_record_size = 12;

    if (block_count >
        (std::numeric_limits<std::size_t>::max() - header_size) /
            block_record_size) {
        return std::unexpected(PEMessageTableError{
            PEMessageTableErrorCode::InvalidData,
            0,
            "Message-table block directory size overflows"
        });
    }

    const std::size_t directory_size =
        header_size +
        static_cast<std::size_t>(block_count) * block_record_size;

    if (!range_valid(0, directory_size, data.size())) {
        return std::unexpected(PEMessageTableError{
            PEMessageTableErrorCode::TruncatedBlock,
            header_size,
            "Message-table block directory is truncated"
        });
    }

    PEMessageTable table;
    table.info.declared_block_count = block_count;

    std::unordered_set<std::uint32_t> seen_ids;
    std::size_t total_messages = 0;

    for (std::uint32_t block_index = 0;
         block_index < block_count;
         ++block_index) {
        const std::size_t record_offset =
            header_size +
            static_cast<std::size_t>(block_index) * block_record_size;

        PEMessageBlock block;
        block.low_id = read_u32(data, record_offset);
        block.high_id = read_u32(data, record_offset + 4);
        block.offset_to_entries = read_u32(data, record_offset + 8);

        if (block.high_id < block.low_id) {
            return std::unexpected(PEMessageTableError{
                PEMessageTableErrorCode::InvalidBlockRange,
                record_offset,
                "Message block has an inverted ID range"
            });
        }

        const std::uint64_t declared_count =
            static_cast<std::uint64_t>(block.high_id) -
            static_cast<std::uint64_t>(block.low_id) + 1;

        if (declared_count > options_.max_messages ||
            total_messages > options_.max_messages -
                static_cast<std::size_t>(declared_count)) {
            return std::unexpected(PEMessageTableError{
                PEMessageTableErrorCode::ResourceLimitExceeded,
                record_offset,
                "Message count exceeds configured limit"
            });
        }

        const std::size_t entry_count =
            static_cast<std::size_t>(declared_count);

        std::size_t cursor = block.offset_to_entries;

        if (cursor < directory_size || cursor >= data.size()) {
            return std::unexpected(PEMessageTableError{
                PEMessageTableErrorCode::InvalidBlockRange,
                cursor,
                "Message block offset is outside the entry area"
            });
        }

        for (std::size_t entry_index = 0;
             entry_index < entry_count;
             ++entry_index) {
            if (!range_valid(cursor, 4, data.size())) {
                return std::unexpected(PEMessageTableError{
                    PEMessageTableErrorCode::TruncatedBlock,
                    cursor,
                    "Message entry header is truncated"
                });
            }

            const std::uint16_t length = read_u16(data, cursor);
            const std::uint16_t flags = read_u16(data, cursor + 2);

            if (length < 4 ||
                length > options_.max_message_length ||
                !range_valid(cursor, length, data.size())) {
                return std::unexpected(PEMessageTableError{
                    PEMessageTableErrorCode::InvalidMessageLength,
                    cursor,
                    "Message entry has an invalid or truncated length"
                });
            }

            if (options_.reject_unknown_flags && (flags & ~1U) != 0) {
                return std::unexpected(PEMessageTableError{
                    PEMessageTableErrorCode::InvalidData,
                    cursor + 2,
                    "Message entry contains unsupported flag bits"
                });
            }

            PEMessageEntry entry;
            entry.message_id = block.low_id +
                static_cast<std::uint32_t>(entry_index);
            entry.declared_length = length;
            entry.flags = flags;
            entry.source_offset = cursor;
            entry.source_length = length;

            bool terminated = false;
            bool text_valid = true;

            const std::size_t text_offset = cursor + 4;
            const std::size_t text_length = length - 4;

            if ((flags & 1U) != 0) {
                entry.encoding = PEMessageTextEncoding::UTF16LE;

                entry.text = decode_utf16le(
                    data,
                    text_offset,
                    text_length,
                    terminated,
                    text_valid
                );
            } else {
                entry.encoding = PEMessageTextEncoding::ANSI;

                entry.text = decode_ansi(
                    data,
                    text_offset,
                    text_length,
                    terminated
                );
            }

            if (!text_valid) {
                entry.warnings.emplace_back(
                    "Message contains malformed UTF-16LE text"
                );
            }

            if (options_.require_null_terminator && !terminated) {
                entry.warnings.emplace_back(
                    "Message does not contain a null terminator"
                );
            }

            const bool duplicate =
                !seen_ids.insert(entry.message_id).second;

            if (duplicate) {
                entry.warnings.emplace_back(
                    "Duplicate message ID encountered"
                );

                if (options_.reject_duplicate_message_ids) {
                    return std::unexpected(PEMessageTableError{
                        PEMessageTableErrorCode::DuplicateMessageId,
                        cursor,
                        "Duplicate message ID encountered"
                    });
                }
            }

            entry.valid = text_valid &&
                (!options_.require_null_terminator || terminated) &&
                !duplicate;

            if (!entry.valid) {
                ++table.info.invalid_message_count;
            }

            if (entry.valid || options_.include_invalid_entries) {
                block.entries.push_back(std::move(entry));
            }

            cursor += length;
        }

        block.valid = std::all_of(
            block.entries.begin(),
            block.entries.end(),
            [](const PEMessageEntry& entry) {
                return entry.valid;
            }
        );

        total_messages += entry_count;
        table.blocks.push_back(std::move(block));
    }

    table.info.parsed_block_count = table.blocks.size();
    table.info.parsed_message_count = total_messages;
    table.info.fully_parsed = true;

    table.info.valid =
        table.info.invalid_message_count == 0 &&
        table.info.parsed_block_count == block_count;

    table.valid = table.info.valid;

    if (!table.valid) {
        table.warnings.emplace_back(
            "One or more message entries failed validation"
        );
    }

    return table;
}

std::expected<PEMessageTable, PEMessageTableError>
PEMessageTableParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(PEMessageTableError{
        PEMessageTableErrorCode::ResourceDirectoryMissing,
        0,
        "RT_MESSAGETABLE resource enumeration is not integrated yet; "
        "use parse_resource_data() with extracted resource bytes"
    });
}

} // namespace uncompile
