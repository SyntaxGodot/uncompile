#pragma once

#include "uncompile/binary_image.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <vector>

namespace uncompile {

/// PE optional-header format.
enum class PEOptionalHeaderKind : std::uint8_t {
    PE32,
    PE32Plus
};

/// PE subsystem identifiers.
enum class PESubsystem : std::uint16_t {
    Unknown = 0,
    Native = 1,
    WindowsGUI = 2,
    WindowsConsole = 3,
    OS2Console = 5,
    POSIXConsole = 7,
    WindowsCEGUI = 9,
    EFIApplication = 10,
    EFIBootServiceDriver = 11,
    EFIRuntimeDriver = 12,
    EFIROM = 13,
    Xbox = 14,
    WindowsBootApplication = 16
};

/// COFF file-header characteristics.
struct PECoffHeader {
    std::uint16_t machine{0};
    std::uint16_t number_of_sections{0};
    std::uint32_t timestamp{0};
    std::uint32_t symbol_table_pointer{0};
    std::uint32_t number_of_symbols{0};
    std::uint16_t optional_header_size{0};
    std::uint16_t characteristics{0};
};

/// DOS executable header information.
struct PEDosHeader {
    std::uint16_t magic{0};
    std::uint32_t pe_header_offset{0};
};

/// Describes a PE data directory.
struct PEDataDirectory {
    std::uint32_t virtual_address{0};
    std::uint32_t size{0};

    [[nodiscard]]
    bool present() const noexcept {
        return virtual_address != 0U && size != 0U;
    }
};

/// Standardized PE data-directory indexes.
enum class PEDataDirectoryIndex : std::size_t {
    Export = 0,
    Import,
    Resource,
    Exception,
    Certificate,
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

/// PE optional-header metadata shared by PE32 and PE32+.
struct PEOptionalHeader {
    PEOptionalHeaderKind kind{PEOptionalHeaderKind::PE32};

    std::uint16_t magic{0};

    std::uint8_t linker_major_version{0};
    std::uint8_t linker_minor_version{0};

    std::uint32_t size_of_code{0};
    std::uint32_t size_of_initialized_data{0};
    std::uint32_t size_of_uninitialized_data{0};

    std::uint64_t entry_point{0};
    std::uint64_t base_of_code{0};
    std::uint64_t base_of_data{0};

    std::uint64_t image_base{0};

    std::uint32_t section_alignment{0};
    std::uint32_t file_alignment{0};

    std::uint16_t operating_system_major{0};
    std::uint16_t operating_system_minor{0};

    std::uint16_t image_version_major{0};
    std::uint16_t image_version_minor{0};

    std::uint16_t subsystem_major{0};
    std::uint16_t subsystem_minor{0};

    std::uint32_t win32_version_value{0};

    std::uint32_t size_of_image{0};
    std::uint32_t size_of_headers{0};
    std::uint32_t checksum{0};

    PESubsystem subsystem{PESubsystem::Unknown};

    std::uint16_t dll_characteristics{0};

    std::uint64_t stack_reserve_size{0};
    std::uint64_t stack_commit_size{0};

    std::uint64_t heap_reserve_size{0};
    std::uint64_t heap_commit_size{0};

    std::uint32_t loader_flags{0};
    std::uint32_t number_of_rva_and_sizes{0};

    std::vector<PEDataDirectory> data_directories;
};

/// Describes a PE section.
struct PESection {
    std::string name;

    std::uint32_t virtual_size{0};
    std::uint32_t virtual_address{0};

    std::uint32_t raw_data_size{0};
    std::uint32_t raw_data_pointer{0};

    std::uint32_t relocation_pointer{0};
    std::uint32_t line_number_pointer{0};

    std::uint16_t number_of_relocations{0};
    std::uint16_t number_of_line_numbers{0};

    std::uint32_t characteristics{0};

    [[nodiscard]]
    bool readable() const noexcept;

    [[nodiscard]]
    bool writable() const noexcept;

    [[nodiscard]]
    bool executable() const noexcept;

    [[nodiscard]]
    std::uint64_t mapped_size() const noexcept;
};

/// Complete parsed PE structure.
struct PEImage {
    PEDosHeader dos_header{};

    PECoffHeader coff_header{};

    PEOptionalHeader optional_header{};

    std::vector<PESection> sections;

    BinaryMetadata metadata{};

    [[nodiscard]]
    std::optional<std::uint64_t> rva_to_file_offset(
        std::uint32_t rva
    ) const noexcept;

    [[nodiscard]]
    const PESection* section_by_name(
        const std::string& name
    ) const noexcept;

    [[nodiscard]]
    const PESection* section_by_rva(
        std::uint32_t rva
    ) const noexcept;
};

/// Identifies PE parser errors.
enum class PEParserErrorCode {
    EmptyInput,
    InvalidDosSignature,
    InvalidPEOffset,
    InvalidPESignature,
    TruncatedCoffHeader,
    InvalidOptionalHeader,
    UnsupportedOptionalHeader,
    TruncatedSectionTable,
    InvalidSection,
    InvalidDataDirectory
};

/// Describes a PE parsing failure.
struct PEParserError {
    PEParserErrorCode code;
    std::size_t offset{0};
    std::string message;
};

/// Configures PE parsing limits.
struct PEParserOptions {
    std::size_t maximum_sections{96};

    std::size_t maximum_data_directories{32};

    bool require_pe_signature{true};

    bool validate_section_ranges{true};
};

/// Parses Windows Portable Executable images.
class PEParser {
public:
    explicit PEParser(
        PEParserOptions options = {}
    ) noexcept;

    /// Parses a binary image.
    [[nodiscard]]
    std::expected<PEImage, PEParserError>
    parse(const BinaryImage& image) const;

    /// Parses a raw binary buffer.
    [[nodiscard]]
    std::expected<PEImage, PEParserError>
    parse(std::span<const std::byte> data) const;

private:
    PEParserOptions options_{};
};

/// Returns a readable PE subsystem name.
[[nodiscard]]
const char* to_string(PESubsystem subsystem) noexcept;

} // namespace uncompile
