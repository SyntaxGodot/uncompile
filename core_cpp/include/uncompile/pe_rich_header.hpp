#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PERichHeaderErrorCode {
    InvalidImage,
    NotFound,
    InvalidRange,
    InvalidSignature,
    InvalidChecksum,
    InvalidEntry,
    ResourceLimitExceeded,
    AddressOverflow
};

struct PERichHeaderError {
    PERichHeaderErrorCode code{
        PERichHeaderErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PERichHeaderEntry {
    std::uint16_t product_id{0};
    std::uint16_t build_number{0};
    std::uint32_t use_count{0};

    [[nodiscard]]
    std::uint32_t encoded_value() const noexcept {
        return
            (static_cast<std::uint32_t>(product_id) << 16) |
            build_number;
    }
};

struct PERichHeader {
    std::uint32_t dan_signature{0};
    std::uint32_t rich_signature{0};

    std::uint32_t checksum{0};
    std::uint32_t calculated_checksum{0};
    std::uint32_t xor_key{0};

    std::uint64_t file_offset{0};
    std::uint64_t rich_signature_offset{0};
    std::uint64_t end_offset{0};

    std::vector<PERichHeaderEntry> entries;

    bool found{false};
    bool decoded{false};
    bool checksum_valid{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PERichHeaderParserOptions {
    std::uint64_t max_scan_size{
        1024ULL * 1024ULL
    };

    std::size_t max_entries{4096};

    bool validate_checksum{true};
    bool require_valid_checksum{false};
    bool reject_duplicate_entries{false};
};

class PERichHeaderParser {
public:
    explicit PERichHeaderParser(
        PERichHeaderParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PERichHeader, PERichHeaderError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::uint32_t calculate_checksum(
        std::span<const std::byte> file_data,
        std::uint64_t start_offset,
        std::uint64_t rich_offset,
        std::uint32_t xor_key
    ) const noexcept;

    PERichHeaderParserOptions options_;
};

} // namespace uncompile
