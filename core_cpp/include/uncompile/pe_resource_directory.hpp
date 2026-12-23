#pragma once

#include "uncompile/pe_image.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEResourceErrorCode : std::uint8_t {
    InvalidData,
    MissingResourceDirectory,
    TruncatedDirectory,
    TruncatedEntry,
    InvalidDirectoryOffset,
    InvalidDataEntry,
    InvalidDataRva,
    InvalidDataSize,
    InvalidIdentifier,
    InvalidDirectoryTree,
    CircularDirectoryReference,
    DuplicateEntry,
    ResourceLimitExceeded,
    UnsupportedResource
};

struct PEResourceError {
    PEResourceErrorCode code{
        PEResourceErrorCode::InvalidData
    };

    std::size_t file_offset{0};
    std::uint32_t resource_type{0};
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    std::string message;
};

struct PEResourceIdentifier {
    bool is_string{false};

    std::uint32_t numeric_id{0};
    std::uint32_t name_string_offset{0};

    std::string name;
};

struct PEResourceDirectoryMetadata {
    std::uint32_t characteristics{0};
    std::uint32_t timestamp{0};

    std::uint16_t major_version{0};
    std::uint16_t minor_version{0};

    std::uint16_t named_entry_count{0};
    std::uint16_t id_entry_count{0};

    std::uint32_t relative_offset{0};
    std::size_t file_offset{0};
};

struct PEResourceDataEntry {
    std::uint32_t data_rva{0};
    std::uint32_t data_size{0};
    std::uint32_t code_page{0};
    std::uint32_t reserved{0};

    std::size_t file_offset{0};
    std::size_t data_file_offset{0};

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEResourceEntry {
    PEResourceIdentifier identifier;

    std::uint32_t raw_name_or_id{0};
    std::uint32_t raw_offset_or_data{0};

    bool points_to_directory{false};

    std::uint32_t directory_relative_offset{0};
    std::uint32_t data_entry_relative_offset{0};

    std::uint32_t resource_type{0};
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    std::vector<PEResourceIdentifier> identifier_path;

    PEResourceDataEntry data;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEResourceDirectorySummary {
    std::vector<PEResourceDirectoryMetadata> directories;
    std::vector<PEResourceEntry> resources;

    std::size_t directory_count{0};
    std::size_t resource_count{0};
    std::size_t invalid_resource_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEResourceDirectoryOptions {
    std::size_t max_directories{16384};
    std::size_t max_entries{100000};
    std::size_t max_resources{65536};

    std::size_t max_name_length{4096};
    std::size_t max_total_name_bytes{16 * 1024 * 1024};
    std::size_t max_total_resource_bytes{512 * 1024 * 1024};

    std::uint32_t max_tree_depth{8};

    bool include_named_resources{true};
    bool include_invalid_resources{true};

    bool reject_duplicate_entries{true};
    bool reject_circular_references{true};
    bool require_three_level_tree{true};
};

class PEResourceDirectoryParser {
public:
    explicit PEResourceDirectoryParser(
        PEResourceDirectoryOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEResourceDirectorySummary, PEResourceError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    const PEResourceDirectoryOptions& options() const noexcept {
        return options_;
    }

private:
    PEResourceDirectoryOptions options_;
};

} // namespace uncompile
