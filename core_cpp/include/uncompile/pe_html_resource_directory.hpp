#pragma once

#include "uncompile/pe_image.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEHtmlResourceDirectoryErrorCode : std::uint8_t {
    InvalidData,
    DirectoryNotFound,
    TruncatedDirectory,
    InvalidEntry,
    InvalidDataOffset,
    InvalidResourceSize,
    ResourceLimitExceeded,
    DuplicateResource,
    UnsupportedResourceName
};

struct PEHtmlResourceDirectoryError {
    PEHtmlResourceDirectoryErrorCode code{
        PEHtmlResourceDirectoryErrorCode::InvalidData
    };

    std::size_t offset{0};
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    std::string message;
};

struct PEHtmlResourceDirectoryEntry {
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    std::uint32_t data_rva{0};
    std::uint32_t data_size{0};
    std::uint32_t code_page{0};

    std::size_t file_offset{0};

    bool numeric_resource_id{true};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEHtmlResourceDirectorySummary {
    std::vector<PEHtmlResourceDirectoryEntry> entries;

    std::size_t declared_entry_count{0};
    std::size_t parsed_entry_count{0};
    std::size_t invalid_entry_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEHtmlResourceDirectoryOptions {
    std::size_t max_entries{4096};
    std::size_t max_total_resource_bytes{128 * 1024 * 1024};
    std::size_t max_resource_size{32 * 1024 * 1024};

    bool include_invalid_entries{true};
    bool reject_duplicate_id_language_pairs{true};
    bool allow_named_resource_ids{false};
};

class PEHtmlResourceDirectory {
public:
    explicit PEHtmlResourceDirectory(
        PEHtmlResourceDirectoryOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEHtmlResourceDirectorySummary,
                  PEHtmlResourceDirectoryError>
    enumerate(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    const PEHtmlResourceDirectoryOptions& options() const noexcept {
        return options_;
    }

private:
    PEHtmlResourceDirectoryOptions options_;
};

} // namespace uncompile
