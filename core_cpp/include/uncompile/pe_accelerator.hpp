#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEAcceleratorErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidEntry,
    MissingEndMarker,
    InvalidFlags,
    TruncatedData,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEAcceleratorError {
    PEAcceleratorErrorCode code{PEAcceleratorErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

enum class PEAcceleratorFlag : std::uint16_t {
    VirtualKey = 0x0001,
    NoInvert = 0x0002,
    Shift = 0x0004,
    Control = 0x0008,
    Alt = 0x0010,
    End = 0x0080
};

struct PEAcceleratorEntry {
    std::uint16_t flags{0};
    std::uint16_t key{0};
    std::uint16_t command_id{0};

    bool is_virtual_key{false};
    bool shift_required{false};
    bool control_required{false};
    bool alt_required{false};
    bool no_invert{false};
    bool end_of_table{false};

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEAcceleratorTable {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    std::vector<PEAcceleratorEntry> entries;

    bool end_marker_present{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEAcceleratorSummary {
    std::vector<PEAcceleratorTable> tables;

    std::size_t table_count{0};
    std::size_t entry_count{0};
    std::size_t invalid_entry_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEAcceleratorParserOptions {
    std::size_t max_tables{4096};
    std::size_t max_entries_per_table{4096};
    std::size_t max_total_entries{65536};
    std::size_t max_table_size{1024U * 1024U};

    bool require_end_marker{true};
    bool include_invalid_entries{true};
};

class PEAcceleratorParser {
public:
    explicit PEAcceleratorParser(
        PEAcceleratorParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEAcceleratorSummary, PEAcceleratorError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEAcceleratorTable, PEAcceleratorError> parse_table_data(
        std::span<const std::byte> table_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEAcceleratorParserOptions options_;
};

} // namespace uncompile
