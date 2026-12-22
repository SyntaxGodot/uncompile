#pragma once

#include "uncompile/binary_format.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// PE parser failure categories.
enum class PEErrorCode : std::uint8_t {
    EmptyInput,
    InvalidDOSSignature,
    InvalidPEOffset,
    InvalidPESignature,
    TruncatedHeader,
    InvalidOptionalHeader,
    UnsupportedOptionalHeader,
    InvalidSectionTable,
    InvalidDataDirectory,
    InvalidRVA,
    ArithmeticOverflow
};

/// Structured error returned by the PE parser.
struct PEError {
    PEErrorCode code{PEErrorCode::TruncatedHeader};

    std::size_t offset{0};

    std::string message;
};

/// DOS header information.
struct PEDOSHeader {
    std::uint16_t magic{0};

    std::uint32_t pe_header_offset{0};
};

/// COFF file header.
struct PEFileHeader {
    std::uint16_t machine{0};

    std::uint16_t number_of_sections{0};

    std::uint32_t timestamp{0};

    std::uint32_t symbol_table_offset{0};

    std::uint32_t number_of_symbols{0};

    std::uint16_t optional_header_size{0};

    std::uint16_t characteristics{0};
};

/// One PE data directory entry.
struct PEDataDirectory {
    std::uint32_t virtual_address{0};

    std::uint32_t size{0};

    [[nodiscard]]
    bool present() const noexcept {
        return virtual_address != 0 && size != 0;
    }
};

/// PE32 and PE32+ optional header fields.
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

/// PE section table entry.
struct PESection {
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
};

/// Complete parsed PE image.
struct PEImage {
    PEDOSHeader dos_header{};

    PEFileHeader file_header{};

    PEOptionalHeader optional_header{};

    std::vector<PESection> sections;

    BinaryMetadata metadata{};

    std::uint64_t pe_header_offset{0};

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return optional_header.is_pe32_plus;
    }

    [[nodiscard]]
    bool has_import_directory() const noexcept;

    [[nodiscard]]
    bool has_export_directory() const noexcept;

    [[nodiscard]]
    bool has_resource_directory() const noexcept;

    [[nodiscard]]
    bool has_debug_directory() const noexcept;
};

/// Configuration for bounded PE parsing.
struct PEParserOptions {
    std::size_t maximum_sections{96};

    std::size_t maximum_data_directories{16};

    bool validate_section_ranges{true};

    bool allow_truncated_debug_data{false};
};

/// Parses PE32 and PE32+ binary images.
class PEParser {
public:
    explicit PEParser(
        PEParserOptions options = {}
    ) noexcept;

    /// Parses an in-memory PE image.
    [[nodiscard]]
    std::expected<PEImage, PEError>
    parse(std::span<const std::byte> data) const;

    /// Converts an RVA to a file offset.
    [[nodiscard]]
    std::expected<std::uint64_t, PEError>
    rva_to_offset(
        const PEImage& image,
        std::uint32_t rva,
        std::size_t file_size
    ) const noexcept;

    /// Returns parser configuration.
    [[nodiscard]]
    const PEParserOptions& options() const noexcept;

private:
    PEParserOptions options_;
};

} // namespace uncompile
