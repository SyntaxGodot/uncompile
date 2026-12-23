#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>

namespace uncompile {

struct PEImage;

enum class PEChecksumErrorCode {
    InvalidImage,
    EmptyInput,
    InvalidOptionalHeader,
    ChecksumFieldOutOfBounds,
    FileTooLarge,
    AddressOverflow
};

struct PEChecksumError {
    PEChecksumErrorCode code{
        PEChecksumErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEChecksumResult {
    std::uint32_t calculated_checksum{0};
    std::uint32_t stored_checksum{0};

    std::uint64_t file_size{0};
    std::uint64_t checksum_field_offset{0};

    bool stored_checksum_available{false};
    bool matches{false};
    bool valid{false};
};

struct PEChecksumOptions {
    std::uint64_t max_file_size{
        4ULL * 1024ULL * 1024ULL * 1024ULL
    };

    bool read_stored_checksum{true};
    bool validate_stored_checksum{true};
};

class PEChecksumCalculator {
public:
    explicit PEChecksumCalculator(
        PEChecksumOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<std::uint32_t, PEChecksumError>
    calculate(
        std::span<const std::byte> file_data,
        std::uint64_t checksum_field_offset
    ) const;

    [[nodiscard]]
    std::expected<PEChecksumResult, PEChecksumError>
    analyze(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    static std::uint32_t calculate_checksum(
        std::span<const std::byte> file_data,
        std::uint64_t checksum_field_offset
    ) noexcept;

    PEChecksumOptions options_;
};

} // namespace uncompile
