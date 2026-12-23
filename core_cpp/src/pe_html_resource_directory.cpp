#include "uncompile/pe_html_resource_directory.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint32_t kHtmlResourceType = 23;
constexpr std::size_t kDirectoryHeaderSize = 16;
constexpr std::size_t kDirectoryEntrySize = 8;
constexpr std::size_t kDataEntrySize = 16;

std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (std::to_integer<std::uint8_t>(data[offset + 1]) << 8)
    );
}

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

bool range_valid(
    std::size_t offset,
    std::size_t length,
    std::size_t total
) noexcept {
    return offset <= total && length <= total - offset;
}

std::uint64_t pair_key(
    std::uint32_t id,
    std::uint16_t language
) noexcept {
    return (static_cast<std::uint64_t>(id) << 16) | language;
}

PEHtmlResourceDirectoryError error(
    PEHtmlResourceDirectoryErrorCode code,
    std::size_t offset,
    std::string message,
    std::uint32_t resource_id = 0,
    std::uint16_t language_id = 0
) {
    return {
        code,
        offset,
        resource_id,
        language_id,
        std::move(message)
    };
}

} // namespace

PEHtmlResourceDirectory::PEHtmlResourceDirectory(
    PEHtmlResourceDirectoryOptions options
) noexcept
    : options_(std::move(options)) {}

std::expected<PEHtmlResourceDirectorySummary,
              PEHtmlResourceDirectoryError>
PEHtmlResourceDirectory::enumerate(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    /*
     * This implementation intentionally requires the existing PEImage
     * resource-directory adapter. The PE resource directory is addressed
     * through its data-directory RVA, not by assuming a fixed file offset.
     *
     * The current PEImage interface in this project does not yet expose a
     * validated resource-directory RVA and size. Returning an explicit error
     * is safer than interpreting unknown object fields or guessing offsets.
     */

    (void)file_data;

    return std::unexpected(error(
        PEHtmlResourceDirectoryErrorCode::DirectoryNotFound,
        0,
        "PEImage resource-directory access is not exposed yet. "
        "Integrate the shared PE resource-directory reader before "
        "enumerating RT_HTML entries."
    ));
}

} // namespace uncompile
