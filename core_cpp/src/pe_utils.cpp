#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint32_t IMAGE_SCN_MEM_EXECUTE = 0x20000000U;
constexpr std::uint32_t IMAGE_SCN_MEM_READ    = 0x40000000U;
constexpr std::uint32_t IMAGE_SCN_MEM_WRITE   = 0x80000000U;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t limit
) noexcept {
    return offset <= limit && size <= limit - offset;
}

[[nodiscard]]
bool add_overflows(
    std::uint64_t lhs,
    std::uint64_t rhs
) noexcept {
    return rhs > std::numeric_limits<std::uint64_t>::max() - lhs;
}

} // namespace

PEUtils::PEUtils(const PEImage& image) noexcept
    : image_(image) {
}

PEAddressError PEUtils::make_error(
    PEAddressErrorCode code,
    std::uint64_t address,
    std::string message
) const {
    return PEAddressError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

std::uint64_t PEUtils::section_virtual_size(
    const PESectionHeader& section
) noexcept {
    return std::max(
        static_cast<std::uint64_t>(section.virtual_size),
        static_cast<std::uint64_t>(section.size_of_raw_data)
    );
}

std::uint64_t PEUtils::section_file_size(
    const PESectionHeader& section
) noexcept {
    return static_cast<std::uint64_t>(
        section.size_of_raw_data
    );
}

std::optional<std::size_t>
PEUtils::find_section_by_rva(
    std::uint64_t rva
) const noexcept {
    for (std::size_t i = 0; i < image_.sections.size(); ++i) {
        const auto& section = image_.sections[i];

        const std::uint64_t start = section.virtual_address;
        const std::uint64_t size = section_virtual_size(section);

        if (rva >= start && rva - start < size) {
            return i;
        }
    }

    return std::nullopt;
}

std::optional<std::size_t>
PEUtils::find_section_by_file_offset(
    std::uint64_t file_offset
) const noexcept {
    for (std::size_t i = 0; i < image_.sections.size(); ++i) {
        const auto& section = image_.sections[i];

        const std::uint64_t start = section.pointer_to_raw_data;
        const std::uint64_t size = section_file_size(section);

        if (size != 0 &&
            file_offset >= start &&
            file_offset - start < size) {
            return i;
        }
    }

    return std::nullopt;
}

std::optional<std::size_t>
PEUtils::find_section_by_name(
    std::string_view name
) const noexcept {
    for (std::size_t i = 0; i < image_.sections.size(); ++i) {
        if (image_.sections[i].name == name) {
            return i;
        }
    }

    return std::nullopt;
}

std::expected<std::uint64_t, PEAddressError>
PEUtils::rva_to_file_offset(
    std::uint64_t rva
) const noexcept {
    const std::uint64_t file_size = image_.metadata.file_size;
    const std::uint64_t headers_size =
        image_.optional_header.size_of_headers;

    // Header RVAs map directly to file offsets.
    if (rva < headers_size) {
        if (rva >= file_size) {
            return std::unexpected(make_error(
                PEAddressErrorCode::OutsideFile,
                rva,
                "Header RVA exceeds the available file data."
            ));
        }

        return rva;
    }

    const auto section_index = find_section_by_rva(rva);

    if (!section_index) {
        return std::unexpected(make_error(
            PEAddressErrorCode::AddressNotMapped,
            rva,
            "RVA does not belong to a PE section."
        ));
    }

    const auto& section = image_.sections[*section_index];

    const std::uint64_t delta =
        rva - static_cast<std::uint64_t>(section.virtual_address);

    const std::uint64_t raw_size =
        section_file_size(section);

    // A virtual section may contain zero-filled data that has
    // no corresponding bytes in the original file.
    if (delta >= raw_size) {
        return std::unexpected(make_error(
            PEAddressErrorCode::AddressNotMapped,
            rva,
            "RVA belongs to zero-filled virtual section data."
        ));
    }

    const std::uint64_t raw_offset =
        section.pointer_to_raw_data;

    if (add_overflows(raw_offset, delta)) {
        return std::unexpected(make_error(
            PEAddressErrorCode::AddressOverflow,
            rva,
            "RVA-to-file-offset calculation overflowed."
        ));
    }

    const std::uint64_t file_offset = raw_offset + delta;

    if (file_offset >= file_size) {
        return std::unexpected(make_error(
            PEAddressErrorCode::OutsideFile,
            rva,
            "Translated file offset exceeds the file size."
        ));
    }

    return file_offset;
}

std::expected<std::uint64_t, PEAddressError>
PEUtils::file_offset_to_rva(
    std::uint64_t file_offset
) const noexcept {
    const std::uint64_t file_size = image_.metadata.file_size;
    const std::uint64_t headers_size =
        image_.optional_header.size_of_headers;

    if (file_offset >= file_size) {
        return std::unexpected(make_error(
            PEAddressErrorCode::OutsideFile,
            file_offset,
            "File offset exceeds the available file data."
        ));
    }

    if (file_offset < headers_size) {
        return file_offset;
    }

    const auto section_index =
        find_section_by_file_offset(file_offset);

    if (!section_index) {
        return std::unexpected(make_error(
            PEAddressErrorCode::AddressNotMapped,
            file_offset,
            "File offset does not belong to a PE section."
        ));
    }

    const auto& section = image_.sections[*section_index];

    const std::uint64_t delta =
        file_offset -
        static_cast<std::uint64_t>(section.pointer_to_raw_data);

    const std::uint64_t virtual_address =
        section.virtual_address;

    if (add_overflows(virtual_address, delta)) {
        return std::unexpected(make_error(
            PEAddressErrorCode::AddressOverflow,
            file_offset,
            "File-offset-to-RVA calculation overflowed."
        ));
    }

    return virtual_address + delta;
}

std::expected<std::uint64_t, PEAddressError>
PEUtils::virtual_address_to_rva(
    std::uint64_t virtual_address
) const noexcept {
    const std::uint64_t image_base =
        image_.metadata.image_base;

    if (virtual_address < image_base) {
        return std::unexpected(make_error(
            PEAddressErrorCode::InvalidAddress,
            virtual_address,
            "Virtual address is below the PE image base."
        ));
    }

    const std::uint64_t rva = virtual_address - image_base;

    if (image_.optional_header.size_of_image != 0 &&
        rva >= image_.optional_header.size_of_image) {
        return std::unexpected(make_error(
            PEAddressErrorCode::OutsideImage,
            virtual_address,
            "Virtual address is outside the declared image."
        ));
    }

    return rva;
}

std::expected<PEAddress, PEAddressError>
PEUtils::resolve_rva(
    std::uint64_t rva
) const noexcept {
    auto offset = rva_to_file_offset(rva);

    if (!offset) {
        return std::unexpected(offset.error());
    }

    if (rva < image_.optional_header.size_of_headers) {
        return PEAddress{
            .rva = rva,
            .file_offset = *offset,
            .section_index = 0,
            .belongs_to_headers = true
        };
    }

    const auto section_index = find_section_by_rva(rva);

    if (!section_index) {
        return std::unexpected(make_error(
            PEAddressErrorCode::AddressNotMapped,
            rva,
            "Unable to identify the section for this RVA."
        ));
    }

    return PEAddress{
        .rva = rva,
        .file_offset = *offset,
        .section_index = *section_index,
        .belongs_to_headers = false
    };
}

bool PEUtils::is_executable_rva(
    std::uint64_t rva
) const noexcept {
    const auto index = find_section_by_rva(rva);

    return index &&
        (image_.sections[*index].characteristics &
         IMAGE_SCN_MEM_EXECUTE) != 0;
}

bool PEUtils::is_writable_rva(
    std::uint64_t rva
) const noexcept {
    const auto index = find_section_by_rva(rva);

    return index &&
        (image_.sections[*index].characteristics &
         IMAGE_SCN_MEM_WRITE) != 0;
}

bool PEUtils::is_readable_rva(
    std::uint64_t rva
) const noexcept {
    const auto index = find_section_by_rva(rva);

    return index &&
        (image_.sections[*index].characteristics &
         IMAGE_SCN_MEM_READ) != 0;
}

bool PEUtils::is_valid_rva_range(
    std::uint64_t rva,
    std::uint64_t size
) const noexcept {
    if (size == 0) {
        return false;
    }

    const std::uint64_t headers_size =
        image_.optional_header.size_of_headers;

    if (rva < headers_size) {
        return range_fits(
            rva,
            size,
            std::min(
                headers_size,
                image_.metadata.file_size
            )
        );
    }

    const auto index = find_section_by_rva(rva);

    if (!index) {
        return false;
    }

    const auto& section = image_.sections[*index];

    const std::uint64_t delta =
        rva - static_cast<std::uint64_t>(section.virtual_address);

    const std::uint64_t raw_size =
        section_file_size(section);

    // This API validates file-backed ranges, not merely virtual
    // ranges. Zero-filled data cannot be read from the file.
    if (!range_fits(delta, size, raw_size)) {
        return false;
    }

    const std::uint64_t raw_offset =
        section.pointer_to_raw_data;

    if (add_overflows(raw_offset, delta)) {
        return false;
    }

    return range_fits(
        raw_offset + delta,
        size,
        image_.metadata.file_size
    );
}

bool PEUtils::is_valid_file_range(
    std::uint64_t offset,
    std::uint64_t size
) const noexcept {
    if (size == 0 ||
        !range_fits(offset, size, image_.metadata.file_size)) {
        return false;
    }

    const std::uint64_t headers_size =
        image_.optional_header.size_of_headers;

    if (offset < headers_size) {
        return range_fits(
            offset,
            size,
            std::min(headers_size, image_.metadata.file_size)
        );
    }

    const auto index = find_section_by_file_offset(offset);

    if (!index) {
        return false;
    }

    const auto& section = image_.sections[*index];

    const std::uint64_t delta =
        offset -
        static_cast<std::uint64_t>(section.pointer_to_raw_data);

    return range_fits(
        delta,
        size,
        section_file_size(section)
    );
}

} // namespace uncompile
