#pragma once

#include "uncompile/pe_parser.hpp"
#include "uncompile/pe_utils.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEResourceErrorCode {
    InvalidImage,
    MissingResourceDirectory,
    InvalidDirectory,
    InvalidDirectoryEntry,
    InvalidDataEntry,
    InvalidName,
    InvalidDataRange,
    AddressTranslationFailed,
    ResourceLimitExceeded,
    CircularReference,
    UnsupportedFormat
};

struct PEResourceError {
    PEResourceErrorCode code{
        PEResourceErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

/// Standard numeric resource identifiers.
enum class PEResourceType : std::uint32_t {
    Cursor       = 1,
    Bitmap       = 2,
    Icon         = 3,
    Menu         = 4,
    Dialog       = 5,
    String       = 6,
    FontDirectory = 7,
    Font         = 8,
    Accelerator  = 9,
    RawData      = 10,
    MessageTable = 11,
    GroupCursor  = 12,
    GroupIcon    = 14,
    Version      = 16,
    DialogInclude = 17,
    PlugAndPlay  = 19,
    VXD          = 20,
    AnimatedCursor = 21,
    AnimatedIcon = 22,
    HTML         = 23,
    Manifest     = 24
};

enum class PEResourceIdentifierKind {
    Numeric,
    Named
};

/// Identifies a resource by numeric ID or UTF-16 name.
struct PEResourceIdentifier {
    PEResourceIdentifierKind kind{
        PEResourceIdentifierKind::Numeric
    };

    std::uint32_t numeric_id{0};

    std::u16string name;

    [[nodiscard]]
    bool is_numeric() const noexcept {
        return kind == PEResourceIdentifierKind::Numeric;
    }

    [[nodiscard]]
    bool is_named() const noexcept {
        return kind == PEResourceIdentifierKind::Named;
    }
};

/// One resource data entry in the PE resource tree.
struct PEResourceDataEntry {
    std::uint32_t data_rva{0};

    std::uint32_t size{0};

    std::uint32_t code_page{0};

    std::uint32_t reserved{0};
};

/// Represents one node in the resource hierarchy.
struct PEResourceNode {
    PEResourceIdentifier identifier;

    bool is_directory{false};

    std::uint32_t characteristics{0};

    std::uint32_t timestamp{0};

    std::uint16_t major_version{0};

    std::uint16_t minor_version{0};

    std::vector<PEResourceNode> children;

    PEResourceDataEntry data;

    /// Full logical path, including type, name, and language.
    std::vector<PEResourceIdentifier> path;

    [[nodiscard]]
    bool is_data_entry() const noexcept {
        return !is_directory;
    }

    [[nodiscard]]
    std::size_t child_count() const noexcept {
        return children.size();
    }
};

/// Flattened resource record convenient for extraction.
struct PEResource {
    PEResourceIdentifier type;

    PEResourceIdentifier name;

    PEResourceIdentifier language;

    PEResourceDataEntry data;

    [[nodiscard]]
    bool has_numeric_type() const noexcept {
        return type.is_numeric();
    }

    [[nodiscard]]
    bool is_manifest() const noexcept {
        return type.is_numeric() &&
            type.numeric_id ==
                static_cast<std::uint32_t>(PEResourceType::Manifest);
    }

    [[nodiscard]]
    bool is_icon() const noexcept {
        return type.is_numeric() &&
            (type.numeric_id ==
                static_cast<std::uint32_t>(PEResourceType::Icon) ||
             type.numeric_id ==
                static_cast<std::uint32_t>(PEResourceType::GroupIcon));
    }

    [[nodiscard]]
    bool is_version_info() const noexcept {
        return type.is_numeric() &&
            type.numeric_id ==
                static_cast<std::uint32_t>(PEResourceType::Version);
    }
};

/// Parser safety limits.
struct PEResourceParserOptions {
    std::size_t max_directory_entries{65536};

    std::size_t max_total_nodes{250000};

    std::size_t max_tree_depth{16};

    std::size_t max_name_characters{4096};

    std::size_t max_total_name_bytes{16 * 1024 * 1024};

    std::size_t max_resource_size{256 * 1024 * 1024};

    bool reject_duplicate_identifiers{false};

    bool preserve_empty_directories{true};
};

/// Complete resource information extracted from a PE image.
struct PEResourceTable {
    PEResourceNode root;

    std::vector<PEResource> resources;

    std::uint64_t directory_rva{0};

    std::uint64_t directory_size{0};

    [[nodiscard]]
    std::size_t resource_count() const noexcept {
        return resources.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return resources.empty();
    }
};

/// Parses the PE resource directory tree.
class PEResourceParser {
public:
    explicit PEResourceParser(
        PEResourceParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEResourceTable, PEResourceError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    /// Converts a numeric resource type into a readable name.
    [[nodiscard]]
    static std::string type_name(
        const PEResourceIdentifier& identifier
    );

private:
    [[nodiscard]]
    std::expected<PEResourceIdentifier, PEResourceError>
    parse_identifier(
        std::span<const std::byte> file_data,
        std::uint64_t resource_directory_offset,
        std::uint32_t encoded_identifier
    ) const;

    PEResourceParserOptions options_;
};

/// Extracts the raw bytes belonging to a parsed resource.
class PEResourceExtractor {
public:
    [[nodiscard]]
    static std::expected<std::vector<std::byte>, PEResourceError>
    extract(
        const PEResource& resource,
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::size_t maximum_size = 256 * 1024 * 1024
    );
};

} // namespace uncompile
