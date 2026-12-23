#pragma once

#include "uncompile/pe_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PERelocationErrorCode {
    InvalidImage,
    MissingRelocationDirectory,
    InvalidDirectory,
    InvalidBlock,
    InvalidBlockSize,
    InvalidEntry,
    InvalidTargetRva,
    InvalidHighAdjPair,
    UnsupportedRelocationType,
    AddressOverflow,
    ResourceLimitExceeded
};

struct PERelocationError {
    PERelocationErrorCode code{
        PERelocationErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

/// Common IMAGE_REL_BASED relocation types.
enum class PERelocationType : std::uint8_t {
    Absolute = 0,
    High = 1,
    Low = 2,
    HighLow = 3,
    HighAdj = 4,
    MipsJmpAddr = 5,
    ArmMov32 = 5,
    RiscVHigh20 = 5,
    ThumbMov32 = 7,
    RiscVLow12I = 7,
    RiscVLow12S = 8,
    MipsJmpAddr16 = 9,
    Dir64 = 10,
    Reserved = 15
};

/// One base relocation entry.
struct PERelocationEntry {
    PERelocationType type{PERelocationType::Absolute};

    std::uint8_t raw_type{0};

    std::uint16_t offset{0};

    std::uint32_t target_rva{0};

    /// Present for HIGHADJ relocations.
    bool has_highadj_pair{false};

    std::uint16_t highadj_pair{0};

    [[nodiscard]]
    bool is_absolute() const noexcept {
        return raw_type == 0;
    }

    [[nodiscard]]
    bool changes_image() const noexcept {
        return !is_absolute();
    }
};

/// One IMAGE_BASE_RELOCATION block.
struct PERelocationBlock {
    std::uint32_t page_rva{0};

    std::uint32_t block_size{0};

    std::vector<PERelocationEntry> entries;

    [[nodiscard]]
    std::size_t entry_count() const noexcept {
        return entries.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return entries.empty();
    }
};

struct PERelocationParserOptions {
    std::size_t max_blocks{65536};

    std::size_t max_entries{2'000'000};

    bool include_absolute_entries{false};

    bool reject_unknown_types{false};

    bool validate_target_rvas{true};

    bool parse_highadj_pairs{true};
};

/// Complete base-relocation table.
struct PERelocationTable {
    std::vector<PERelocationBlock> blocks;

    std::uint64_t directory_rva{0};

    std::uint64_t directory_size{0};

    std::size_t total_entries{0};

    [[nodiscard]]
    std::size_t block_count() const noexcept {
        return blocks.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return blocks.empty();
    }

    [[nodiscard]]
    std::size_t relocation_count() const noexcept {
        return total_entries;
    }
};

class PERelocationParser {
public:
    explicit PERelocationParser(
        PERelocationParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PERelocationTable, PERelocationError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<PERelocationBlock, PERelocationError>
    parse_block(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint64_t block_offset,
        std::uint64_t remaining_size,
        std::size_t remaining_entry_budget
    ) const;

    [[nodiscard]]
    bool is_supported_type(
        std::uint8_t type,
        const PEImage& image
    ) const noexcept;

    PERelocationParserOptions options_;
};

} // namespace uncompile
