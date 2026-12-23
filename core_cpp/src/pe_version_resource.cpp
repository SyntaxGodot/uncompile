#include "uncompile/pe_version_resource.hpp"

#include "uncompile/pe_parser.hpp"
#include "uncompile/pe_resources.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace uncompile {
namespace {

PEVersionResourceError make_error(
    PEVersionResourceErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEVersionResourceError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

} // namespace

PEVersionResourceParser::PEVersionResourceParser(
    PEVersionResourceParserOptions options
) noexcept
    : options_(std::move(options)) {
}

PEResourceKind PEVersionResourceParser::classify_type(
    const PEResourceIdentifier& type
) noexcept {
    if (type.is_named) {
        return PEResourceKind::Unknown;
    }

    switch (type.numeric_id) {
        case 1:
            return PEResourceKind::Cursor;
        case 2:
            return PEResourceKind::Bitmap;
        case 3:
            return PEResourceKind::Icon;
        case 4:
            return PEResourceKind::Menu;
        case 5:
            return PEResourceKind::Dialog;
        case 6:
            return PEResourceKind::StringTable;
        case 7:
            return PEResourceKind::FontDirectory;
        case 8:
            return PEResourceKind::Font;
        case 9:
            return PEResourceKind::Accelerator;
        case 10:
            return PEResourceKind::RawData;
        case 11:
            return PEResourceKind::MessageTable;
        case 12:
            return PEResourceKind::GroupCursor;
        case 14:
            return PEResourceKind::GroupIcon;
        case 16:
            return PEResourceKind::Version;
        case 23:
            return PEResourceKind::Html;
        case 24:
            return PEResourceKind::Manifest;
        default:
            return PEResourceKind::Unknown;
    }
}

std::expected<PEVersionResourceSummary, PEVersionResourceError>
PEVersionResourceParser::parse(
    const PEImage&,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEVersionResourceErrorCode::InvalidImage,
            0,
            "Cannot inspect resources in an empty PE image."
        ));
    }

    if (options_.max_resources == 0 ||
        options_.max_resource_size == 0) {
        return std::unexpected(make_error(
            PEVersionResourceErrorCode::ResourceLimitExceeded,
            0,
            "Resource parser limits must be greater than zero."
        ));
    }

    // Resource-directory traversal is intentionally not duplicated here.
    // The existing PE resource parser owns directory traversal, identifier
    // decoding, and data-entry validation. This adapter must be connected
    // to its concrete result types before it can safely enumerate entries.
    return std::unexpected(make_error(
        PEVersionResourceErrorCode::ResourceDirectoryInvalid,
        0,
        "Resource enumeration adapter is not yet connected to PEResourceParser. Type classification is available through classify_type()."
    ));
}

} // namespace uncompile
