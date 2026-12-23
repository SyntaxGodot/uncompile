#pragma once

#include "uncompile/binary_format.hpp"
#include "uncompile/binary_reader.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// Identifies PE parser failures.
enum class PEErrorCode {
    InvalidDOSHeader,
    InvalidPESignature,
    InvalidCOFFHeader,
    InvalidOptionalHeader,
    UnsupportedOptionalHeader,
    InvalidSectionTable,
    InvalidDataDirectory,
    InvalidOffset,
    OutOfBounds,
    ResourceLimitExceeded
};

/// Describes an error encountered during PE parsing.
struct PEError {
    PEErrorCode code{PEErrorCode::InvalidDOSHeader};

    std::uint64_t offset{0};

    std::string message;
};

/// Configures resource limits for PE parsing.
struct PEParserOptions {
    std::uint32_t maximum_sections{96};

    std::uint32_t maximum_data_directories{32};

    std::uint64_t maximum_image_size{
        1024ULL * 1024ULL * 1024ULL
    };

    bool validate_section_ranges{true};

    bool parse_data_directories{true};
};

/// Represents the DOS header fields needed by the PE parser.
struct PEDOSHeader {
    std::uint16_t magic{0};

    std::uint32_t pe_header_offset{0};

    [[nodiscard]]
    bool valid() const noexcept {
        return magic == 0x5A4D;
    }
};

/// Represents the COFF file header.
struct PECOFFHeader {
    std::uint16_t machine{0};

    std::uint16_t number_of_sections{0};

    std::uint32_t timestamp{0};

    std::uint32_t symbol_table_offset{0};

    std::uint32_t number_of_symbols{0};

    std::uint16_t optional_header_size{0};

    std::uint16_t characteristics{0};
};

/// Represents one PE data directory.
struct PEDataDirectory {
    std::uint32_t virtual_address{0};

    std::uint32_t size{0};

    [[nodiscard]]
    bool present() const noexcept {
        return virtual_address != 0 && size != 0;
    }
};

/// Represents the standard fields of a PE optional header.
struct PEOptionalHeader {
    std::uint16_t magic{0};

    std::uint8_t linker_major_version{0};

    std::uint8_t linker_minor_version{0};

    std::uint32_t size_of_code{0};

    std::uint32_t size_of_initialized_data{0};

    std::uint32_t size_of_uninitialized_data{0};

    std::uint32_t address_of_entry_point{0};

    std::uint32_t base_of_code{0};

    std::uint64_t image_base{0};

    std::uint32_t section_alignment{0};

    std::uint32_t file_alignment{0};

    std::uint16_t operating_system_major_version{0};

    std::uint16_t operating_system_minor_version{0};

    std::uint16_t image_major_version{0};

    std::uint16_t image_minor_version{0};

    std::uint16_t subsystem_major_version{0};

    std::uint16_t subsystem_minor_version{0};

    std::uint32_t win32_version_value{0};

    std::uint32_t size_of_image{0};

    std::uint32_t size_of_headers{0};

    std::uint32_t checksum{0};

    std::uint16_t subsystem{0};

    std::uint16_t dll_characteristics{0};

    std::uint64_t size_of_stack_reserve{0};

    std::uint64_t size_of_stack_commit{0};

    std::uint64_t size_of_heap_reserve{0};

    std::uint64_t size_of_heap_commit{0};

    std::uint32_t loader_flags{0};

    std::uint32_t number_of_rva_and_sizes{0};

    std::vector<PEDataDirectory> data_directories;

    [[nodiscard]]
    bool is_pe32_plus() const noexcept {
        return magic == 0x20B;
    }

    [[nodiscard]]
    bool is_pe32() const noexcept {
        return magic == 0x10B;
    }
};

/// Represents a PE section header.
struct PESectionHeader {
    std::string name;

    std::uint32_t virtual_size{0};

    std::uint32_t virtual_address{0};

    std::uint32_t size_of_raw_data{0};

    std::uint32_t pointer_to_raw_data{0};

    std::uint32_t pointer_to_relocations{0};

    std::uint32_t pointer_to_line_numbers{0};

    std::uint16_t number_of_relocations{0};

    std::uint16_t number_of_line_numbers{0};

    std::uint32_t characteristics{0};

    [[nodiscard]]
    bool readable() const noexcept {
        return (characteristics & 0x40000000U) != 0;
    }

    [[nodiscard]]
    bool writable() const noexcept {
        return (characteristics & 0x80000000U) != 0;
    }

    [[nodiscard]]
    bool executable() const noexcept {
        return (characteristics & 0x20000000U) != 0;
    }
};

/// Contains all parsed PE structures.
struct PEImage {
    PEDOSHeader dos_header{};

    PECOFFHeader coff_header{};

    PEOptionalHeader optional_header{};

    std::vector<PESectionHeader> sections;

    BinaryMetadata metadata{};

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return optional_header.is_pe32_plus();
    }

    [[nodiscard]]
    bool is_dll() const noexcept {
        return (coff_header.characteristics & 0x2000U) != 0;
    }

    [[nodiscard]]
    bool is_executable_image() const noexcept {
        return (coff_header.characteristics & 0x0002U) != 0;
    }
};

/// Parses Windows Portable Executable files.
class PEParser {
public:
    explicit PEParser(
        PEParserOptions options = {}
    ) noexcept;

    /// Parses a PE image from memory.
    [[nodiscard]]
    std::expected<PEImage, PEError>
    parse(std::span<const std::byte> data) const;

    /// Returns the active parser options.
    [[nodiscard]]
    const PEParserOptions& options() const noexcept;

private:
    PEParserOptions options_{};
};

} // namespace uncompile
