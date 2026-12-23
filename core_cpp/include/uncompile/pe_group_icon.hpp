#pragma once

#include "uncompile/pe_icon.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEGroupIconErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    InvalidHeader,
    InvalidResourceType,
    InvalidEntryCount,
    InvalidEntry,
    DuplicateImageReference,
    MissingImageReference,
    ImageSizeMismatch,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEGroupIconError {
    PEGroupIconErrorCode code{
        PEGroupIconErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEGroupIconReference {
    std::uint16_t image_id{0};
    std::uint16_t language_id{0};

    std::uint32_t expected_size{0};

    std::uint32_t width{0};
    std::uint32_t height{0};

    std::uint16_t planes{0};
    std::uint16_t bit_count{0};

    bool resolved{false};
    bool size_matches{false};

    std::vector<std::string> warnings;
};

struct PEGroupIconResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    std::uint16_t reserved{0};
    std::uint16_t resource_type{0};
    std::uint16_t image_count{0};

    std::vector<PEGroupIconReference> references;

    bool header_valid{false};
    bool references_complete{false};

    std::vector<std::string> warnings;
};

struct PEGroupIconSummary {
    std::vector<PEGroupIconResource> groups;

    std::size_t group_count{0};
    std::size_t reference_count{0};
    std::size_t resolved_reference_count{0};
    std::size_t missing_reference_count{0};
    std::size_t duplicate_reference_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEGroupIconParserOptions {
    std::size_t max_groups{4096};
    std::size_t max_entries_per_group{1024};
    std::size_t max_total_references{16384};
    std::size_t max_group_data_size{4U * 1024U * 1024U};

    bool detect_duplicate_references{true};
    bool validate_expected_image_sizes{true};
    bool include_invalid_entries{true};
};

class PEGroupIconParser {
public:
    explicit PEGroupIconParser(
        PEGroupIconParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEGroupIconSummary, PEGroupIconError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEGroupIconResource, PEGroupIconError> parse_group_data(
        std::span<const std::byte> group_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEGroupIconParserOptions options_;
};

} // namespace uncompile
