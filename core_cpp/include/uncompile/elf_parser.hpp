#pragma once

#include "uncompile/binary_format.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// ELF parser error categories.
enum class ELFErrorCode : std::uint8_t {
    EmptyInput,
    InvalidMagic,
    InvalidClass,
    InvalidEndianness,
    InvalidVersion,
    TruncatedHeader,
    InvalidHeader,
    InvalidProgramHeaderTable,
    InvalidSectionHeaderTable,
    InvalidStringTable,
    InvalidSymbolTable,
    InvalidOffset,
    InvalidIndex,
    UnsupportedFormat,
    ArithmeticOverflow
};

/// Structured ELF parsing error.
struct ELFError {
    ELFErrorCode code{ELFErrorCode::InvalidHeader};

    std::size_t offset{0};

    std::string message;
};

/// ELF file identification information.
struct ELFIdentification {
    std::uint8_t file_class{0};

    std::uint8_t data_encoding{0};

    std::uint8_t version{0};

    std::uint8_t os_abi{0};

    std::uint8_t abi_version{0};
};

/// Normalized ELF main header.
struct ELFHeader {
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

    std::uint16_t section_name_string_index{0};
};

/// ELF program header / segment.
struct ELFProgramHeader {
    std::uint32_t type{0};

    std::uint32_t flags{0};

    std::uint64_t offset{0};

    std::uint64_t virtual_address{0};

    std::uint64_t physical_address{0};

    std::uint64_t file_size{0};

    std::uint64_t memory_size{0};

    std::uint64_t alignment{0};

    [[nodiscard]]
    bool readable() const noexcept {
        return (flags & 0x4U) != 0;
    }

    [[nodiscard]]
    bool writable() const noexcept {
        return (flags & 0x2U) != 0;
    }

    [[nodiscard]]
    bool executable() const noexcept {
        return (flags & 0x1U) != 0;
    }

    [[nodiscard]]
    bool loadable() const noexcept {
        return type == 1U;
    }
};

/// ELF section header.
struct ELFSectionHeader {
    std::uint32_t name_index{0};

    std::uint32_t type{0};

    std::uint64_t flags{0};

    std::uint64_t virtual_address{0};

    std::uint64_t offset{0};

    std::uint64_t size{0};

    std::uint32_t link{0};

    std::uint32_t info{0};

    std::uint64_t alignment{0};

    std::uint64_t entry_size{0};

    std::string name;

    [[nodiscard]]
    bool allocated() const noexcept {
        return (flags & 0x2U) != 0;
    }

    [[nodiscard]]
    bool executable() const noexcept {
        return (flags & 0x4U) != 0;
    }

    [[nodiscard]]
    bool writable() const noexcept {
        return (flags & 0x1U) != 0;
    }
};

/// Normalized ELF symbol entry.
struct ELFSymbol {
    std::string name;

    std::uint64_t value{0};

    std::uint64_t size{0};

    std::uint8_t binding{0};

    std::uint8_t type{0};

    std::uint8_t visibility{0};

    std::uint16_t section_index{0};

    [[nodiscard]]
    bool is_function() const noexcept {
        return type == 2U;
    }

    [[nodiscard]]
    bool is_object() const noexcept {
        return type == 1U;
    }

    [[nodiscard]]
    bool is_global() const noexcept {
        return binding == 1U;
    }

    [[nodiscard]]
    bool is_weak() const noexcept {
        return binding == 2U;
    }
};

/// Complete parsed ELF image.
struct ELFImage {
    ELFIdentification identification{};

    ELFHeader header{};

    std::vector<ELFProgramHeader> program_headers;

    std::vector<ELFSectionHeader> section_headers;

    std::vector<ELFSymbol> symbols;

    BinaryMetadata metadata{};

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return identification.file_class == 2U;
    }

    [[nodiscard]]
    bool is_little_endian() const noexcept {
        return identification.data_encoding == 1U;
    }

    [[nodiscard]]
    bool has_symbols() const noexcept {
        return !symbols.empty();
    }

    [[nodiscard]]
    bool is_dynamic() const noexcept {
        return header.type == 3U;
    }

    [[nodiscard]]
    bool is_executable() const noexcept {
        return header.type == 2U;
    }
};

/// Limits and controls for ELF parsing.
struct ELFParserOptions {
    std::size_t maximum_program_headers{4096};

    std::size_t maximum_section_headers{16384};

    std::size_t maximum_symbols{1000000};

    std::size_t maximum_string_table_size{64U * 1024U * 1024U};

    bool parse_symbols{true};

    bool validate_ranges{true};

    bool allow_extended_numbering{false};
};

/// Parses ELF32 and ELF64 binary files.
class ELFParser {
public:
    explicit ELFParser(
        ELFParserOptions options = {}
    ) noexcept;

    /// Parses an in-memory ELF binary.
    [[nodiscard]]
    std::expected<ELFImage, ELFError>
    parse(std::span<const std::byte> data) const;

    /// Converts a virtual address into a file offset.
    [[nodiscard]]
    std::expected<std::uint64_t, ELFError>
    virtual_address_to_offset(
        const ELFImage& image,
        std::uint64_t address,
        std::size_t file_size
    ) const noexcept;

    /// Returns active parser options.
    [[nodiscard]]
    const ELFParserOptions& options() const noexcept;

private:
    ELFParserOptions options_;
};

} // namespace uncompile
