#pragma once

#include "uncompile/binary_format.hpp"
#include "uncompile/binary_reader.hpp"

#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// Identifies PE parsing failures.
enum class PEErrorCode {
    InvalidDOSSignature,
    InvalidPEOffset,
    InvalidPESignature,
    TruncatedHeader,
    UnsupportedOptionalHeader,
    InvalidOptionalHeader,
    InvalidSectionTable,
    InvalidSectionRange,
    InvalidDataDirectory,
    IntegerOverflow
};

/// Contains information about a PE parsing failure.
struct PEError {
    PEErrorCode code{PEErrorCode::TruncatedHeader};

    std::uint64_t offset{0};

    std::string message;
};

/// Represents the DOS header fields required for PE parsing.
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

/// Represents a PE data directory entry.
struct PEDataDirectory {
    std::uint32_t virtual_address{0};

    std::uint32_t size{0};

    [[nodiscard]]
    bool present() const noexcept {
        return virtual_address != 0 && size != 0;
    }
};

/// Defines standard PE data directory indices.
enum class PEDataDirectoryIndex : std::uint8_t {
    Export = 0,
    Import,
    Resource,
    Exception,
    Security,
    BaseRelocation,
    Debug,
    Architecture,
    GlobalPointer,
    TLS,
    LoadConfiguration,
    BoundImport,
    IAT,
    DelayImport,
    CLRRuntime,
    Reserved
};

/// Represents the PE optional header.
struct PEOptionalHeader {
    std::uint16_t magic{0};

    std::uint8_t major_linker_version{0};

    std::uint8_t minor_linker_version{0};

    std::uint32_t size_of_code{0};

    std::uint32_t size_of_initialized_data{0};

    std::uint32_t size_of_uninitialized_data{0};

    std::uint32_t address_of_entry_point{0};

    std::uint32_t base_of_code{0};

    std::uint64_t image_base{0};

    std::uint32_t section_alignment{0};

    std::uint32_t file_alignment{0};

    std::uint16_t major_operating_system_version{0};

    std::uint16_t minor_operating_system_version{0};

    std::uint16_t major_image_version{0};

    std::uint16_t minor_image_version{0};

    std::uint16_t major_subsystem_version{0};

    std::uint16_t minor_subsystem_version{0};

    std::uint32_t win32_version_value{0};

    std::uint32_t size_of_image{0};

    std::uint32_t size_of_headers{0};

    std::uint32_t checksum{0};

    std::uint16_t subsystem{0};

    std::uint16_t dll_characteristics{0};

    std::uint64_t stack_reserve_size{0};

    std::uint64_t stack_commit_size{0};

    std::uint64_t heap_reserve_size{0};

    std::uint64_t heap_commit_size{0};

    std::uint32_t loader_flags{0};

    std::uint32_t number_of_rva_and_sizes{0};

    bool is_pe32_plus{false};

    std::vector<PEDataDirectory> data_directories;
};

/// Represents a PE section table entry.
struct PESectionHeader {
    std::string name;

    std::uint32_t virtual_size{0};

    std::uint32_t virtual_address{0};

    std::uint32_t raw_data_size{0};

    std::uint32_t raw_data_offset{0};

    std::uint32_t relocation_offset{0};

    std::uint32_t line_number_offset{0};

    std::uint16_t relocation_count{0};

    std::uint16_t line_number_count{0};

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

    [[nodiscard]]
    std::uint64_t mapped_size() const noexcept {
        return virtual_size > raw_data_size
            ? virtual_size
            : raw_data_size;
    }
};

/// Contains a complete parsed PE image.
struct PEImage {
    PEDOSHeader dos_header{};

    PECOFFHeader coff_header{};

    PEOptionalHeader optional_header{};

    std::vector<PESectionHeader> sections;

    BinaryMetadata metadata{};

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return optional_header.is_pe32_plus;
    }

    [[nodiscard]]
    std::uint64_t entry_point() const noexcept {
        return optional_header.address_of_entry_point;
    }

    [[nodiscard]]
    std::uint64_t image_base() const noexcept {
        return optional_header.image_base;
    }
};

/// Configures resource and validation limits for PE parsing.
struct PEParserOptions {
    std::uint16_t maximum_sections{96};

    std::uint32_t maximum_data_directories{16};

    bool validate_section_ranges{true};

    bool reject_overlapping_sections{false};
};

/// Parses PE files without executing them.
class PEParser {
public:
    /// Constructs a parser with default validation options.
    PEParser() = default;

    /// Constructs a parser with custom options.
    explicit PEParser(PEParserOptions options) noexcept;

    /// Parses a PE image from memory.
    [[nodiscard]]
    std::expected<PEImage, PEError>
    parse(std::span<const std::byte> data) const;

    /// Returns the configured parser options.
    [[nodiscard]]
    const PEParserOptions& options() const noexcept;

private:
    PEParserOptions options_{};
};

} // namespace uncompile
