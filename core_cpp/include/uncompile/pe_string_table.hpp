#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEStringTableErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidBlock,
    InvalidStringLength,
    InvalidUtf16,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEStringTableError {
    PEStringTableErrorCode code{
        PEStringTableErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEStringEntry {
    // Windows string resource IDs are calculated from the block ID
    // and the zero-based index within that block.
    std::uint32_t string_id{0};

    std::uint16_t block_id{0};
    std::uint8_t index_in_block{0};
    std::uint16_t language_id{0};

    std::u16string utf16_value;
    std::string utf8_value;

    bool is_empty{true};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEStringBlock {
    std::uint16_t block_id{0};
    std::uint16_t language_id{0};

    std::vector<PEStringEntry> entries;

    std::size_t non_empty_count{0};
    bool complete{false};

    std::vector<std::string> warnings;
};

struct PEStringTableSummary {
    std::vector<PEStringBlock> blocks;
    std::vector<PEStringEntry> strings;

    std::size_t block_count{0};
    std::size_t string_count{0};
    std::size_t non_empty_count{0};
    std::size_t invalid_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEStringTableParserOptions {
    std::size_t max_blocks{8192};
    std::size_t max_strings{131072};
    std::size_t max_string_length{32767};
    std::size_t max_total_utf16_units{16U * 1024U * 1024U};

    bool reject_invalid_utf16{false};
    bool include_empty_strings{true};
    bool include_invalid_entries{true};
};

class PEStringTableParser {
public:
    explicit PEStringTableParser(
        PEStringTableParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEStringTableSummary, PEStringTableError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEStringBlock, PEStringTableError> parse_block_data(
        std::span<const std::byte> block_data,
        std::uint16_t block_id,
        std::uint16_t language_id = 0
    ) const;

    [[nodiscard]]
    static std::expected<std::string, PEStringTableError>
    utf16_to_utf8(
        std::u16string_view input,
        bool reject_invalid = false
    );

    [[nodiscard]]
    static std::uint32_t make_string_id(
        std::uint16_t block_id,
        std::uint8_t index_in_block
    ) noexcept;

private:
    PEStringTableParserOptions options_;
};

} // namespace uncompile
