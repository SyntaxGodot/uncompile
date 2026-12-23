#pragma once

#include "uncompile/pe_image.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEMessageTableErrorCode : std::uint8_t {
    InvalidData,
    EmptyResource,
    TruncatedHeader,
    TruncatedBlock,
    InvalidBlockRange,
    InvalidMessageLength,
    InvalidEncoding,
    ResourceLimitExceeded,
    DuplicateMessageId,
    ResourceDirectoryMissing
};

enum class PEMessageTextEncoding : std::uint8_t {
    ANSI,
    UTF16LE
};

struct PEMessageTableError {
    PEMessageTableErrorCode code{
        PEMessageTableErrorCode::InvalidData
    };

    std::size_t offset{0};
    std::string message;
};

struct PEMessageEntry {
    std::uint32_t message_id{0};
    std::uint16_t declared_length{0};
    std::uint16_t flags{0};

    PEMessageTextEncoding encoding{
        PEMessageTextEncoding::ANSI
    };

    std::string text;

    std::size_t source_offset{0};
    std::size_t source_length{0};

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEMessageBlock {
    std::uint32_t low_id{0};
    std::uint32_t high_id{0};
    std::uint32_t offset_to_entries{0};

    std::vector<PEMessageEntry> entries;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEMessageTableInfo {
    std::uint32_t declared_block_count{0};

    std::size_t parsed_block_count{0};
    std::size_t parsed_message_count{0};
    std::size_t invalid_message_count{0};

    bool valid{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEMessageTable {
    PEMessageTableInfo info;
    std::vector<PEMessageBlock> blocks;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEMessageTableParserOptions {
    std::size_t max_blocks{4096};
    std::size_t max_messages{100000};
    std::size_t max_resource_size{32 * 1024 * 1024};
    std::size_t max_message_length{1024 * 1024};

    bool include_invalid_entries{true};
    bool reject_duplicate_message_ids{true};
    bool require_null_terminator{true};
    bool reject_unknown_flags{true};
};

class PEMessageTableParser {
public:
    explicit PEMessageTableParser(
        PEMessageTableParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEMessageTable, PEMessageTableError>
    parse_resource_data(
        std::span<const std::byte> resource_data
    ) const;

    [[nodiscard]]
    std::expected<PEMessageTable, PEMessageTableError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    const PEMessageTableParserOptions& options() const noexcept {
        return options_;
    }

private:
    PEMessageTableParserOptions options_;
};

} // namespace uncompile
