#include "uncompile/pe_rich_header.hpp"

#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <unordered_set>

namespace uncompile {
namespace {

constexpr std::uint32_t RICH_SIGNATURE = 0x68636952U; // "Rich"
constexpr std::uint32_t DANS_SIGNATURE = 0x536E6144U; // "DanS"
constexpr std::uint64_t DOS_HEADER_SIZE = 64;
constexpr std::uint64_t DWORD_SIZE = 4;
constexpr std::uint64_t ENTRY_SIZE = 8;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

[[nodiscard]]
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

[[nodiscard]]
PERichHeaderError make_error(
    PERichHeaderErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PERichHeaderError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

} // namespace

PERichHeaderParser::PERichHeaderParser(
    PERichHeaderParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::uint32_t PERichHeaderParser::calculate_checksum(
    std::span<const std::byte> file_data,
    std::uint64_t start_offset,
    std::uint64_t rich_offset,
    std::uint32_t xor_key
) const noexcept {
    std::uint32_t checksum = static_cast<std::uint32_t>(start_offset);

    // The Rich checksum rotates the checksum left by the byte's
    // position relative to the DOS header, then adds the byte value.
    for (std::uint64_t offset = start_offset;
         offset < rich_offset;
         ++offset) {

        const std::uint32_t byte_value =
            std::to_integer<std::uint8_t>(
                file_data[static_cast<std::size_t>(offset)]
            );

        const std::uint32_t rotation =
            static_cast<std::uint32_t>(
                (offset - DOS_HEADER_SIZE) & 31U
            );

        const std::uint32_t rotated =
            rotation == 0
                ? byte_value
                : ((byte_value << rotation) |
                   (byte_value >> (32U - rotation)));

        checksum += rotated;
    }

    return checksum ^ xor_key;
}

std::expected<PERichHeader, PERichHeaderError>
PERichHeaderParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.size() < DOS_HEADER_SIZE) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::InvalidImage,
            0,
            "Input is too small to contain a DOS header."
        ));
    }

    const std::uint64_t pe_offset =
        image.dos_header.pe_header_offset;

    if (pe_offset <= DOS_HEADER_SIZE ||
        pe_offset > file_data.size()) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::InvalidRange,
            pe_offset,
            "PE signature offset does not define a valid DOS stub."
        ));
    }

    const std::uint64_t available =
        pe_offset - DOS_HEADER_SIZE;

    const std::uint64_t scan_size =
        std::min(available, options_.max_scan_size);

    const std::uint64_t scan_end =
        DOS_HEADER_SIZE + scan_size;

    if (scan_size < 16) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::NotFound,
            DOS_HEADER_SIZE,
            "DOS stub is too small to contain a Rich Header."
        ));
    }

    std::uint64_t rich_offset = 0;
    std::uint32_t xor_key = 0;
    bool found = false;

    // Search backwards: the Rich marker is near the end of the
    // encoded Rich Header and is followed by its XOR key.
    for (std::uint64_t offset = scan_end - 8;
         offset >= DOS_HEADER_SIZE;
         offset -= DWORD_SIZE) {

        const std::uint32_t candidate =
            read_u32(
                file_data,
                static_cast<std::size_t>(offset)
            );

        if (candidate == RICH_SIGNATURE) {
            rich_offset = offset;
            xor_key = read_u32(
                file_data,
                static_cast<std::size_t>(offset + 4)
            );

            found = true;
            break;
        }

        if (offset < DOS_HEADER_SIZE + DWORD_SIZE) {
            break;
        }
    }

    if (!found) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::NotFound,
            DOS_HEADER_SIZE,
            "Rich Header marker was not found in the bounded DOS stub."
        ));
    }

    if (rich_offset < DOS_HEADER_SIZE + 16) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::InvalidRange,
            rich_offset,
            "Rich Header has insufficient space for its DanS prefix."
        ));
    }

    const std::uint64_t dans_offset =
        rich_offset - 16;

    if (!range_fits(dans_offset, 16, file_data.size())) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::InvalidRange,
            dans_offset,
            "Rich Header DanS prefix exceeds file boundaries."
        ));
    }

    const std::uint32_t decoded_dans =
        read_u32(
            file_data,
            static_cast<std::size_t>(dans_offset)
        ) ^ xor_key;

    if (decoded_dans != DANS_SIGNATURE) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::InvalidSignature,
            dans_offset,
            "Decoded Rich Header does not contain the DanS signature."
        ));
    }

    // The three DWORDs following DanS are reserved and normally decode
    // to zero. Preserve malformed values as a warning.
    bool reserved_valid = true;

    for (std::uint64_t i = 1; i <= 3; ++i) {
        const std::uint32_t value =
            read_u32(
                file_data,
                static_cast<std::size_t>(
                    dans_offset + i * DWORD_SIZE
                )
            ) ^ xor_key;

        if (value != 0) {
            reserved_valid = false;
        }
    }

    const std::uint64_t entries_start =
        dans_offset + 16;

    const std::uint64_t entries_bytes =
        rich_offset - entries_start;

    if (entries_bytes % ENTRY_SIZE != 0) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::InvalidEntry,
            entries_start,
            "Rich Header compiler-entry region is not eight-byte aligned."
        ));
    }

    const std::uint64_t entry_count =
        entries_bytes / ENTRY_SIZE;

    if (entry_count > options_.max_entries) {
        return std::unexpected(make_error(
            PERichHeaderErrorCode::ResourceLimitExceeded,
            entries_start,
            "Rich Header contains too many compiler entries."
        ));
    }

    PERichHeader result;

    result.found = true;
    result.decoded = true;
    result.file_offset = dans_offset;
    result.rich_signature_offset = rich_offset;
    result.end_offset = rich_offset + 8;
    result.rich_signature = RICH_SIGNATURE;
    result.dan_signature = DANS_SIGNATURE;
    result.xor_key = xor_key;

    result.checksum = xor_key;

    if (!reserved_valid) {
        result.warnings.emplace_back(
            "One or more decoded DanS reserved DWORDs are nonzero."
        );
    }

    std::unordered_set<std::uint32_t> seen_entries;
    seen_entries.reserve(static_cast<std::size_t>(entry_count));

    for (std::uint64_t index = 0;
         index < entry_count;
         ++index) {

        const std::uint64_t offset =
            entries_start + index * ENTRY_SIZE;

        const std::uint32_t encoded_id =
            read_u32(
                file_data,
                static_cast<std::size_t>(offset)
            ) ^ xor_key;

        const std::uint32_t use_count =
            read_u32(
                file_data,
                static_cast<std::size_t>(offset + 4)
            ) ^ xor_key;

        PERichHeaderEntry entry;

        entry.product_id =
            static_cast<std::uint16_t>(encoded_id >> 16);

        entry.build_number =
            static_cast<std::uint16_t>(encoded_id & 0xFFFFU);

        entry.use_count = use_count;

        if (options_.reject_duplicate_entries &&
            !seen_entries.insert(encoded_id).second) {
            return std::unexpected(make_error(
                PERichHeaderErrorCode::InvalidEntry,
                offset,
                "Duplicate Rich Header compiler entry detected."
            ));
        }

        result.entries.push_back(entry);
    }

    if (options_.validate_checksum) {
        result.calculated_checksum =
            calculate_checksum(
                file_data,
                DOS_HEADER_SIZE,
                dans_offset,
                xor_key
            );

        result.checksum_valid =
            result.calculated_checksum == xor_key;

        if (!result.checksum_valid) {
            result.warnings.emplace_back(
                "Rich Header checksum does not match the calculated value."
            );

            if (options_.require_valid_checksum) {
                return std::unexpected(make_error(
                    PERichHeaderErrorCode::InvalidChecksum,
                    rich_offset + 4,
                    "Rich Header checksum validation failed."
                ));
            }
        }
    } else {
        result.checksum_valid = false;

        result.warnings.emplace_back(
            "Rich Header checksum validation was disabled."
        );
    }

    result.valid =
        result.found &&
        result.decoded &&
        (!options_.validate_checksum || result.checksum_valid);

    return result;
}

} // namespace uncompile
