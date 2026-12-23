#include "uncompile/pe_messagetable_resource.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

std::uint64_t resource_key(
    std::uint32_t resource_id,
    std::uint16_t language_id
) noexcept {
    return (static_cast<std::uint64_t>(resource_id) << 16) |
           static_cast<std::uint64_t>(language_id);
}

PEMessageTableResourceError make_error(
    PEMessageTableErrorCode code,
    std::size_t offset,
    std::uint32_t resource_id,
    std::uint16_t language_id,
    std::string message
) {
    return PEMessageTableResourceError{
        code,
        offset,
        resource_id,
        language_id,
        std::move(message)
    };
}

} // namespace

PEMessageTableResourceParser::PEMessageTableResourceParser(
    PEMessageTableResourceOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEMessageTableResourceEntry,
              PEMessageTableResourceError>
PEMessageTableResourceParser::parse_resource(
    std::span<const std::byte> resource_data,
    std::uint32_t resource_id,
    std::uint16_t language_id
) const {
    if (resource_data.empty()) {
        return std::unexpected(make_error(
            PEMessageTableErrorCode::EmptyResource,
            0,
            resource_id,
            language_id,
            "Message-table resource is empty"
        ));
    }

    if (resource_data.size() >
        options_.message_parser_options.max_resource_size) {
        return std::unexpected(make_error(
            PEMessageTableErrorCode::ResourceLimitExceeded,
            0,
            resource_id,
            language_id,
            "Message-table resource exceeds parser size limit"
        ));
    }

    PEMessageTableParser parser(options_.message_parser_options);

    auto parsed = parser.parse_resource_data(resource_data);

    if (!parsed) {
        return std::unexpected(make_error(
            parsed.error().code,
            parsed.error().offset,
            resource_id,
            language_id,
            parsed.error().message
        ));
    }

    PEMessageTableResourceEntry entry;
    entry.resource_id = resource_id;
    entry.language_id = language_id;
    entry.resource_size = resource_data.size();
    entry.table = std::move(*parsed);
    entry.valid = entry.table.valid;

    if (!entry.valid) {
        entry.warnings.emplace_back(
            "Message-table resource contains invalid entries"
        );
    }

    return entry;
}

std::expected<PEMessageTableResourceSummary,
              PEMessageTableResourceError>
PEMessageTableResourceParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(make_error(
        PEMessageTableErrorCode::ResourceDirectoryMissing,
        0,
        0,
        0,
        "PE RT_MESSAGETABLE enumeration is not connected to the "
        "shared resource-directory reader yet; use parse_resource() "
        "with extracted resource bytes"
    ));
}

} // namespace uncompile
