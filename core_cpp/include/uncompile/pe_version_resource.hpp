#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEResourceKind {
    Unknown,
    Cursor,
    Bitmap,
    Icon,
    Menu,
    Dialog,
    StringTable,
    FontDirectory,
    Font,
    Accelerator,
    RawData,
    MessageTable,
    GroupCursor,
    GroupIcon,
    Version,
    Manifest,
    Html,
    Configuration
};

enum class PEVersionResourceErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    ResourceDirectoryInvalid,
    ResourceLimitExceeded,
    InvalidResourceData,
    InvalidIdentifier,
    AddressOverflow
};

struct PEVersionResourceError {
    PEVersionResourceErrorCode code{
        PEVersionResourceErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEResourceIdentifier {
    std::uint32_t numeric_id{0};
    std::string name;

    bool is_named{false};

    [[nodiscard]]
    bool is_numeric(std::uint32_t id) const noexcept {
        return !is_named && numeric_id == id;
    }
};

struct PEVersionResourceEntry {
    PEResourceKind kind{PEResourceKind::Unknown};

    PEResourceIdentifier type;
    PEResourceIdentifier name;
    PEResourceIdentifier language;

    std::uint32_t data_rva{0};
    std::uint32_t data_size{0};
    std::uint32_t code_page{0};

    std::uint64_t file_offset{0};

    bool file_backed{false};
    bool data_valid{false};

    std::vector<std::string> warnings;
};

struct PEVersionResourceSummary {
    std::vector<PEVersionResourceEntry> resources;

    std::size_t version_resource_count{0};
    std::size_t manifest_resource_count{0};
    std::size_t icon_resource_count{0};
    std::size_t other_resource_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEVersionResourceParserOptions {
    std::size_t max_resources{16384};
    std::size_t max_resource_size{
        64U * 1024U * 1024U
    };

    bool include_unknown_resources{true};
    bool validate_file_ranges{true};
    bool include_language_metadata{true};
};

class PEVersionResourceParser {
public:
    explicit PEVersionResourceParser(
        PEVersionResourceParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEVersionResourceSummary, PEVersionResourceError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    static PEResourceKind classify_type(
        const PEResourceIdentifier& type
    ) noexcept;

private:
    PEVersionResourceParserOptions options_;
};

} // namespace uncompile
