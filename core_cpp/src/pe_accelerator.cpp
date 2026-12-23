#include "uncompile/pe_accelerator.hpp"

#include <algorithm>
#include <limits>

namespace uncompile {
namespace {

constexpr std::size_t kEntrySize = 6;

constexpr std::uint16_t kKnownFlags =
    static_cast<std::uint16_t>(PEAcceleratorFlag::VirtualKey) |
    static_cast<std::uint16_t>(PEAcceleratorFlag::NoInvert) |
    static_cast<std::uint16_t>(PEAcceleratorFlag::Shift) |
    static_cast<std::uint16_t>(PEAcceleratorFlag::Control) |
    static_cast<std::uint16_t>(PEAcceleratorFlag::Alt) |
    static_cast<std::uint16_t>(PEAcceleratorFlag::End);

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    const auto lo = std::to_integer<std::uint8_t>(data[offset]);
    const auto hi = std::to_integer<std::uint8_t>(data[offset + 1]);

    return static_cast<std::uint16_t>(
        lo | (static_cast<std::uint16_t>(hi) << 8U)
    );
}

bool has_flag(std::uint16_t flags, PEAcceleratorFlag flag) noexcept {
    return (flags & static_cast<std::uint16_t>(flag)) != 0;
}

} // namespace

PEAcceleratorParser::PEAcceleratorParser(
    PEAcceleratorParserOptions options
) noexcept
    : options_(options) {}

std::expected<PEAcceleratorTable, PEAcceleratorError>
PEAcceleratorParser::parse_table_data(
    std::span<const std::byte> table_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (table_data.size() > options_.max_table_size) {
        return std::unexpected(PEAcceleratorError{
            PEAcceleratorErrorCode::ResourceLimitExceeded,
            0,
            "Accelerator table exceeds configured size limit"
        });
    }

    if (table_data.empty() || table_data.size() % kEntrySize != 0) {
        return std::unexpected(PEAcceleratorError{
            PEAcceleratorErrorCode::TruncatedData,
            table_data.size(),
            "Accelerator table size is not a non-zero multiple of six"
        });
    }

    const std::size_t available_entries = table_data.size() / kEntrySize;

    if (available_entries > options_.max_entries_per_table) {
        return std::unexpected(PEAcceleratorError{
            PEAcceleratorErrorCode::ResourceLimitExceeded,
            0,
            "Accelerator table contains too many entries"
        });
    }

    PEAcceleratorTable table;
    table.resource_id = resource_id;
    table.language_id = language_id;

    table.entries.reserve(available_entries);

    bool found_end = false;

    for (std::size_t index = 0; index < available_entries; ++index) {
        const std::size_t offset = index * kEntrySize;

        const std::uint16_t flags = read_u16(table_data, offset);
        const std::uint16_t key = read_u16(table_data, offset + 2);
        const std::uint16_t command = read_u16(table_data, offset + 4);

        PEAcceleratorEntry entry;
        entry.flags = flags;
        entry.key = key;
        entry.command_id = command;

        entry.is_virtual_key = has_flag(
            flags, PEAcceleratorFlag::VirtualKey
        );
        entry.no_invert = has_flag(flags, PEAcceleratorFlag::NoInvert);
        entry.shift_required = has_flag(flags, PEAcceleratorFlag::Shift);
        entry.control_required = has_flag(flags, PEAcceleratorFlag::Control);
        entry.alt_required = has_flag(flags, PEAcceleratorFlag::Alt);
        entry.end_of_table = has_flag(flags, PEAcceleratorFlag::End);

        const std::uint16_t unknown_flags =
            static_cast<std::uint16_t>(flags & ~kKnownFlags);

        if (unknown_flags != 0) {
            entry.warnings.emplace_back(
                "Entry contains unknown flag bits"
            );
        }

        if (found_end) {
            entry.warnings.emplace_back(
                "Entry appears after the end-of-table marker"
            );
            entry.valid = false;
        } else {
            entry.valid = unknown_flags == 0;

            if (entry.end_of_table) {
                found_end = true;
                table.end_marker_present = true;
            }
        }

        if (entry.command_id == 0 && !entry.end_of_table) {
            entry.warnings.emplace_back(
                "Non-terminating accelerator entry has command ID zero"
            );
            entry.valid = false;
        }

        if (options_.include_invalid_entries || entry.valid) {
            table.entries.push_back(std::move(entry));
        }
    }

    if (!table.end_marker_present) {
        table.warnings.emplace_back(
            "Accelerator table has no end-of-table marker"
        );

        if (options_.require_end_marker) {
            return std::unexpected(PEAcceleratorError{
                PEAcceleratorErrorCode::MissingEndMarker,
                table_data.size(),
                "Required accelerator end marker was not found"
            });
        }
    }

    if (found_end && table.entries.size() < available_entries) {
        table.warnings.emplace_back(
            "Invalid entries were omitted after the end marker"
        );
    }

    table.valid = table.end_marker_present &&
        std::all_of(
            table.entries.begin(),
            table.entries.end(),
            [](const PEAcceleratorEntry& entry) {
                return entry.valid;
            }
        );

    if (!options_.require_end_marker && !table.end_marker_present) {
        table.valid = false;
    }

    return table;
}

std::expected<PEAcceleratorSummary, PEAcceleratorError>
PEAcceleratorParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    (void)image;
    (void)file_data;

    return std::unexpected(PEAcceleratorError{
        PEAcceleratorErrorCode::ResourceDirectoryMissing,
        0,
        "PE accelerator resource enumeration is not yet connected"
    });
}

} // namespace uncompile
