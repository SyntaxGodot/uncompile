#pragma once

#include "uncompile/binary_format.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// ELF identification constants.
namespace elf_constants {
    inline constexpr std::uint8_t MAGIC_0 = 0x7F;
    inline constexpr std::uint8_t MAGIC_1 = 0x45;
    inline constexpr std::uint8_t MAGIC_2 = 0x4C;
    inline constexpr std::uint8_t MAGIC_3 = 0x46;

    inline constexpr std::uint8_t CLASS_32 = 1;
    inline constexpr std::uint8_t CLASS_64 = 2;

    inline constexpr std::uint8_t DATA_LITTLE_ENDIAN = 1;
    inline constexpr std::uint8_t DATA_BIG_ENDIAN = 2;

    inline constexpr std::uint16_t ET_NONE = 0;
    inline constexpr std::uint16_t ET_REL = 1;
    inline constexpr std::uint16_t ET_EXEC = 2;
    inline constexpr std::uint16_t ET_DYN = 3;
    inline constexpr std::uint16_t ET_CORE = 4;

    inline constexpr std::uint32_t PT_NULL = 0;
    inline constexpr std::uint32_t PT_LOAD = 1;
    inline constexpr std::uint32_t PT_DYNAMIC = 2;
    inline constexpr std::uint32_t PT_INTERP = 3;
    inline constexpr std::uint32_t PT_NOTE = 4;
    inline constexpr std::uint32_t PT_PHDR = 6;

    inline constexpr std::uint32_t PF_X = 0x1;
    inline constexpr std::uint32_t PF_W = 0x2;
    inline constexpr std::uint32_t PF_R = 0x4;

    inline constexpr std::uint32_t SHT_NULL = 0;
    inline constexpr std::uint32_t SHT_PROGBITS = 1;
    inline constexpr std::uint32_t SHT_SYMTAB = 2;
    inline constexpr std::uint32_t SHT_STRTAB = 3;
    inline constexpr std::uint32_t SHT_RELA = 4;
    inline constexpr std::uint32_t SHT_HASH = 5;
    inline constexpr std::uint32_t SHT_DYNAMIC = 6;
    inline constexpr std::uint32_t SHT_NOTE = 7;
    inline constexpr std::uint32_t SHT_NOBITS = 8;
    inline constexpr std::uint32_t SHT_REL = 9;
    inline constexpr std::uint32_t SHT_DYNSYM = 11;
}

/// Identifies errors encountered during ELF parsing.
enum class ELFErrorCode {
    InvalidMagic,
    InvalidClass,
    InvalidEndianness,
    UnsupportedVersion,
    TruncatedHeader,
    InvalidHeaderSize,
    InvalidProgramHeaderTable,
    InvalidSectionHeaderTable,
    InvalidStringTable,
    InvalidSymbolTable,
    InvalidSegmentRange,
    InvalidSectionRange,
    InvalidStringOffset,
    UnsupportedArchitecture,
    IntegerOverflow
};

/// Contains details about an ELF parsing error.
struct ELFError {
    ELFErrorCode code{ELFErrorCode::TruncatedHeader};

    std::uint64_t offset{0};

    std::string message;
};

/// Describes the ELF identification bytes.
struct ELFIdentification {
    std::uint8_t file_class{0};

    std::uint8_t data_encoding{0};

    std::uint8_t identification_version{0};

    std::uint8_t operating_system_abi{0};

    std::uint8_t abi_version{0};

    std::vector<std::uint8_t> padding;

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return file_class == elf_constants::CLASS_64;
    }

    [[nodiscard]]
    bool is_32_bit() const noexcept {
        return file_class == elf_constants::CLASS_32;
    }

    [[nodiscard]]
    BinaryEndianness endianness() const noexcept {
        if (data_encoding == elf_constants::DATA_LITTLE_ENDIAN) {
            return BinaryEndianness::Little;
        }

        if (data_encoding == elf_constants::DATA_BIG_ENDIAN) {
            return BinaryEndianness::Big;
        }

        return BinaryEndianness::Unknown;
    }
};

/// Represents the normalized ELF file header.
struct ELFHeader {
    ELFIdentification identification{};

    std::uint16_t type{0};

    std::uint16_t machine{0};

    std::uint32_t version{0};

    std::uint64_t entry_point{0};

    std::uint64_t program_header_offset{0};

    std::uint64_t section_header_offset{0};

    std::uint32_t flags{0};

    std::uint16_t header_size{0};

    std::uint16_t program_header_entry_size{0};

    std::uint16_t program_header_count{0};

    std::uint16_t section_header_entry_size{0};

    std::uint16_t section_header_count{0};

    std::uint16_t section_name_string_table_index{0};
};

/// Represents an ELF program header.
struct ELFProgramHeader {
    std::uint32_t type{0};

    std::uint32_t flags{0};

    std::uint64_t file_offset{0};

    std::uint64_t virtual_address{0};

    std::uint64_t physical_address{0};

    std::uint64_t file_size{0};

    std::uint64_t memory_size{0};

    std::uint64_t alignment{0};

    [[nodiscard]]
    bool readable() const noexcept {
        return (flags & elf_constants::PF_R) != 0;
    }

    [[nodiscard]]
    bool writable() const noexcept {
        return (flags & elf_constants::PF_W) != 0;
    }

    [[nodiscard]]
    bool executable() const noexcept {
        return (flags & elf_constants::PF_X) != 0;
    }

    [[nodiscard]]
    bool loadable() const noexcept {
        return type == elf_constants::PT_LOAD;
    }
};

/// Represents an ELF section header.
struct ELFSectionHeader {
    std::uint32_t name_offset{0};

    std::uint32_t type{0};

    std::uint64_t flags{0};

    std::uint64_t address{0};

    std::uint64_t file_offset{0};

    std::uint64_t size{0};

    std::uint32_t link{0};

    std::uint32_t info{0};

    std::uint64_t address_alignment{0};

    std::uint64_t entry_size{0};

    std::string name;

    [[nodiscard]]
    bool is_allocated() const noexcept {
        return (flags & 0x2U) != 0;
    }

    [[nodiscard]]
    bool is_executable() const noexcept {
        return (flags & 0x4U) != 0;
    }

    [[nodiscard]]
    bool is_writable() const noexcept {
        return (flags & 0x1U) != 0;
    }

    [[nodiscard]]
    bool occupies_file_space() const noexcept {
        return type != elf_constants::SHT_NOBITS;
    }
};

/// Represents an ELF symbol table entry.
struct ELFSymbol {
    std::uint32_t name_offset{0};

    std::uint8_t information{0};

    std::uint8_t other{0};

    std::uint16_t section_index{0};

    std::uint64_t value{0};

    std::uint64_t size{0};

    std::string name;

    [[nodiscard]]
    std::uint8_t binding() const noexcept {
        return information >> 4U;
    }

    [[nodiscard]]
    std::uint8_t symbol_type() const noexcept {
        return information & 0x0FU;
    }

    [[nodiscard]]
    bool is_global() const noexcept {
        return binding() == 1U;
    }

    [[nodiscard]]
    bool is_weak() const noexcept {
        return binding() == 2U;
    }
};

/// Represents a normalized ELF binary.
struct ELFImage {
    ELFHeader header{};

    std::vector<ELFProgramHeader> program_headers;

    std::vector<ELFSectionHeader> section_headers;

    std::vector<ELFSymbol> symbols;

    BinaryMetadata metadata{};

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return header.identification.is_64_bit();
    }

    [[nodiscard]]
    bool is_little_endian() const noexcept {
        return header.identification.endianness()
            == BinaryEndianness::Little;
    }
};

/// Configures ELF parser limits and validation behavior.
struct ELFParserOptions {
    std::uint32_t maximum_program_headers{4096};

    std::uint32_t maximum_section_headers{65535};

    std::uint32_t maximum_symbols{2'000'000};

    std::uint64_t maximum_table_size{256ULL * 1024ULL * 1024ULL};

    bool parse_symbols{true};

    bool parse_section_names{true};

    bool validate_segment_ranges{true};

    bool validate_section_ranges{true};
};

/// Parses ELF32 and ELF64 files without executing them.
class ELFParser {
public:
    /// Constructs an ELF parser with default options.
    ELFParser() = default;

    /// Constructs an ELF parser with custom limits.
    explicit ELFParser(ELFParserOptions options) noexcept;

    /// Parses an ELF file from memory.
    [[nodiscard]]
    std::expected<ELFImage, ELFError>
    parse(std::span<const std::byte> data) const;

    /// Returns the configured parser options.
    [[nodiscard]]
    const ELFParserOptions& options() const noexcept;

private:
    ELFParserOptions options_{};
};

} // namespace uncompile
