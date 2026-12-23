#include "uncompile/pe_checksum.hpp"

#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint64_t PE_CHECKSUM_FIELD_OFFSET_IN_OPTIONAL_HEADER = 64;
constexpr std::uint64_t PE_CHECKSUM_FIELD_SIZE = 4;

[[nodiscard]]
PEChecksumError make_error(
    PEChecksumErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEChecksumError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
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

} // namespace

PEChecksumCalculator::PEChecksumCalculator(
    PEChecksumOptions options
) noexcept
    : options_(std::move(options)) {
}

std::uint32_t PEChecksumCalculator::calculate_checksum(
    std::span<const std::byte> file_data,
    std::uint64_t checksum_field_offset
) noexcept {
    std::uint64_t checksum = 0;

    const std::uint64_t file_size = file_data.size();

    for (std::uint64_t offset = 0;
         offset < file_size;
         offset += 2) {

        std::uint16_t word = 0;

        const bool inside_checksum_field =
            offset >= checksum_field_offset &&
            offset < checksum_field_offset + PE_CHECKSUM_FIELD_SIZE;

        if (!inside_checksum_field) {
            const std::uint8_t low =
                std::to_integer<std::uint8_t>(
                    file_data[static_cast<std::size_t>(offset)]
                );

            std::uint8_t high = 0;

            if (offset + 1 < file_size) {
                const std::uint64_t high_offset = offset + 1;

                const bool high_inside_checksum_field =
                    high_offset >= checksum_field_offset &&
                    high_offset <
                        checksum_field_offset +
                        PE_CHECKSUM_FIELD_SIZE;

                if (!high_inside_checksum_field) {
                    high = std::to_integer<std::uint8_t>(
                        file_data[
                            static_cast<std::size_t>(high_offset)
                        ]
                    );
                }
            }

            word = static_cast<std::uint16_t>(
                static_cast<std::uint16_t>(low) |
                (static_cast<std::uint16_t>(high) << 8)
            );
        }

        checksum += word;

        checksum = (checksum & 0xFFFFU) + (checksum >> 16);
    }

    checksum = (checksum & 0xFFFFU) + (checksum >> 16);
    checksum = checksum + file_size;

    return static_cast<std::uint32_t>(checksum);
}

std::expected<std::uint32_t, PEChecksumError>
PEChecksumCalculator::calculate(
    std::span<const std::byte> file_data,
    std::uint64_t checksum_field_offset
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::EmptyInput,
            0,
            "Cannot calculate a checksum for an empty file."
        ));
    }

    if (file_data.size() > options_.max_file_size) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::FileTooLarge,
            file_data.size(),
            "File exceeds configured checksum-analysis size limit."
        ));
    }

    if (checksum_field_offset >
        std::numeric_limits<std::uint64_t>::max() -
            PE_CHECKSUM_FIELD_SIZE) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::AddressOverflow,
            checksum_field_offset,
            "Checksum-field range overflows."
        ));
    }

    if (checksum_field_offset + PE_CHECKSUM_FIELD_SIZE >
        file_data.size()) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::ChecksumFieldOutOfBounds,
            checksum_field_offset,
            "Four-byte checksum field is outside the input file."
        ));
    }

    return calculate_checksum(
        file_data,
        checksum_field_offset
    );
}

std::expected<PEChecksumResult, PEChecksumError>
PEChecksumCalculator::analyze(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::EmptyInput,
            0,
            "Cannot analyze an empty PE file."
        ));
    }

    if (file_data.size() > options_.max_file_size) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::FileTooLarge,
            file_data.size(),
            "PE file exceeds configured checksum-analysis size limit."
        ));
    }

    if (image.optional_header.size <
        PE_CHECKSUM_FIELD_OFFSET_IN_OPTIONAL_HEADER +
            PE_CHECKSUM_FIELD_SIZE) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::InvalidOptionalHeader,
            0,
            "PE optional header is too small to contain its checksum."
        ));
    }

    const std::uint64_t optional_header_offset =
        static_cast<std::uint64_t>(
            image.dos_header.pe_header_offset
        ) + 4 + 20;

    if (optional_header_offset >
        std::numeric_limits<std::uint64_t>::max() -
            PE_CHECKSUM_FIELD_OFFSET_IN_OPTIONAL_HEADER) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::AddressOverflow,
            optional_header_offset,
            "Optional-header checksum offset overflows."
        ));
    }

    const std::uint64_t checksum_offset =
        optional_header_offset +
        PE_CHECKSUM_FIELD_OFFSET_IN_OPTIONAL_HEADER;

    if (checksum_offset >
        std::numeric_limits<std::uint64_t>::max() -
            PE_CHECKSUM_FIELD_SIZE ||
        checksum_offset + PE_CHECKSUM_FIELD_SIZE >
            file_data.size()) {
        return std::unexpected(make_error(
            PEChecksumErrorCode::ChecksumFieldOutOfBounds,
            checksum_offset,
            "PE checksum field is outside the input file."
        ));
    }

    auto calculated = calculate(
        file_data,
        checksum_offset
    );

    if (!calculated) {
        return std::unexpected(calculated.error());
    }

    PEChecksumResult result;

    result.calculated_checksum = *calculated;
    result.file_size = file_data.size();
    result.checksum_field_offset = checksum_offset;

    if (options_.read_stored_checksum) {
        result.stored_checksum = read_u32(
            file_data,
            static_cast<std::size_t>(checksum_offset)
        );

        result.stored_checksum_available = true;

        result.matches =
            result.stored_checksum == result.calculated_checksum;

        if (options_.validate_stored_checksum &&
            !result.matches) {
            result.valid = false;
            return result;
        }
    }

    result.valid = true;
    return result;
}

} // namespace uncompile
