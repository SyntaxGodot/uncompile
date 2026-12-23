#pragma once

#include "uncompile/pe_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace uncompile {

/// Identifies errors encountered during PE address translation.
enum class PEAddressErrorCode {
    InvalidAddress,
    AddressOverflow,
    AddressNotMapped,
    OutsideFile,
    OutsideImage,
    InvalidSection,
    InvalidRange
};

/// Describes a PE address translation failure.
struct PEAddressError {
    PEAddressErrorCode code{
        PEAddressErrorCode::InvalidAddress
    };

    std::uint64_t address{0};

    std::string message;
};

/// Describes a translated PE address.
struct PEAddress {
    std::uint64_t rva{0};

    std::uint64_t file_offset{0};

    std::size_t section_index{0};

    bool belongs_to_headers{false};
};

/// Provides safe address and section utilities for PE images.
class PEUtils {
public:
    explicit PEUtils(const PEImage& image) noexcept;

    /// Converts an RVA into a file offset.
    ///
    /// Header RVAs are mapped directly when they are inside
    /// the declared header range.
    [[nodiscard]]
    std::expected<std::uint64_t, PEAddressError>
    rva_to_file_offset(std::uint64_t rva) const noexcept;

    /// Converts a file offset into an RVA.
    [[nodiscard]]
    std::expected<std::uint64_t, PEAddressError>
    file_offset_to_rva(
        std::uint64_t file_offset
    ) const noexcept;

    /// Converts a virtual address into an RVA.
    [[nodiscard]]
    std::expected<std::uint64_t, PEAddressError>
    virtual_address_to_rva(
        std::uint64_t virtual_address
    ) const noexcept;

    /// Resolves an RVA into a complete address description.
    [[nodiscard]]
    std::expected<PEAddress, PEAddressError>
    resolve_rva(std::uint64_t rva) const noexcept;

    /// Finds a section containing the specified RVA.
    [[nodiscard]]
    std::optional<std::size_t>
    find_section_by_rva(std::uint64_t rva) const noexcept;

    /// Finds a section containing the specified file offset.
    [[nodiscard]]
    std::optional<std::size_t>
    find_section_by_file_offset(
        std::uint64_t file_offset
    ) const noexcept;

    /// Finds a section by its exact name.
    [[nodiscard]]
    std::optional<std::size_t>
    find_section_by_name(
        std::string_view name
    ) const noexcept;

    /// Returns true if an RVA belongs to an executable section.
    [[nodiscard]]
    bool is_executable_rva(std::uint64_t rva) const noexcept;

    /// Returns true if an RVA belongs to a writable section.
    [[nodiscard]]
    bool is_writable_rva(std::uint64_t rva) const noexcept;

    /// Returns true if an RVA belongs to a readable section.
    [[nodiscard]]
    bool is_readable_rva(std::uint64_t rva) const noexcept;

    /// Checks whether an RVA range fits within the image.
    [[nodiscard]]
    bool is_valid_rva_range(
        std::uint64_t rva,
        std::uint64_t size
    ) const noexcept;

    /// Checks whether a file-offset range fits within a section.
    [[nodiscard]]
    bool is_valid_file_range(
        std::uint64_t offset,
        std::uint64_t size
    ) const noexcept;

    /// Returns the normalized virtual size of a section.
    [[nodiscard]]
    static std::uint64_t section_virtual_size(
        const PESectionHeader& section
    ) noexcept;

    /// Returns the normalized section span on disk.
    [[nodiscard]]
    static std::uint64_t section_file_size(
        const PESectionHeader& section
    ) noexcept;

private:
    [[nodiscard]]
    PEAddressError make_error(
        PEAddressErrorCode code,
        std::uint64_t address,
        std::string message
    ) const;

    const PEImage& image_;
};

} // namespace uncompile
