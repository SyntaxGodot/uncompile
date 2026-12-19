#include "uncompile/elf_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace uncompile {
namespace {

constexpr std::size_t kElfIdentSize = 16;
constexpr std::size_t kElf32HeaderSize = 52;
constexpr std::size_t kElf64HeaderSize = 64;
constexpr std::size_t kElf32ProgramHeaderSize = 32;
constexpr std::size_t kElf64ProgramHeaderSize = 56;
constexpr std::size_t kElf32SectionHeaderSize = 40;
constexpr std::size_t kElf64SectionHeaderSize = 64;

constexpr std::uint8_t kElfClass32 = 1;
constexpr std::uint8_t kElfClass64 = 2;
constexpr std::uint8_t kElfDataLittleEndian = 1;
constexpr std::uint8_t kElfDataBigEndian = 2;
constexpr std::uint8_t kElfCurrentVersion = 1;

constexpr std::uint16_t kEtRel = 1;
constexpr std::uint16_t kEtExec = 2;
constexpr std::uint16_t kEtDyn = 3;
constexpr std::uint16_t kEtCore = 4;

constexpr std::uint16_t kEm386 = 3;
constexpr std::uint16_t kEmMips = 8;
constexpr std::uint16_t kEmPowerPC = 20;
constexpr std::uint16_t kEmPowerPC64 = 21;
constexpr std::uint16_t kEmArm = 40;
constexpr std::uint16_t kEmX8664 = 62;
constexpr std::uint16_t kEmAArch64 = 183;
constexpr std::uint16_t kEmRiscV = 243;

constexpr std::uint32_t kPtLoad = 1;
constexpr std::uint32_t kPtDynamic = 2;
constexpr std::uint32_t kPtInterp = 3;
constexpr std::uint32_t kPtNote = 4;
constexpr std::uint32_t kPtPhdr = 6;
constexpr std::uint32_t kPtTls = 7;

constexpr std::uint32_t kShtNull = 0;
constexpr std::uint32_t kShtSymtab = 2;
constexpr std::uint32_t kShtStrtab = 3;
constexpr std::uint32_t kShtNobits = 8;
constexpr std::uint32_t kShtDynsym = 11;

constexpr std::uint16_t kShnXindex = 0xffff;
constexpr std::uint16_t kPnXnum = 0xffff;

enum class FileEndian {
    Little,
    Big
};

bool range_valid(
    std::uint64_t offset,
    std::uint64_t size,
    std::size_t total
) noexcept {
    if (offset > total) {
        return false;
    }

    return size <= static_cast<std::uint64_t>(total) - offset;
}

template <typename T>
bool read_integer(
    std::span<const std::byte> data,
    std::uint64_t offset,
    FileEndian endian,
    T& output
) noexcept {
    static_assert(std::is_unsigned_v<T>);

    if (!range_valid(offset, sizeof(T), data.size())) {
        return false;
    }

    T value = 0;

    for (std::size_t i = 0; i < sizeof(T); ++i) {
        const auto byte = std::to_integer<std::uint8_t>(
            data[static_cast<std::size_t>(offset) + i]
        );

        if (endian == FileEndian::Little) {
            value |= static_cast<T>(byte) << (i * 8);
        } else {
            value = static_cast<T>((value << 8) | byte);
        }
    }

    output = value;
    return true;
}

bool read_string(
    std::span<const std::byte> data,
    std::uint64_t offset,
    std::string& output
) {
    if (offset >= data.size()) {
        return false;
    }

    output.clear();

    for (std::size_t i = static_cast<std::size_t>(offset);
         i < data.size(); ++i) {
        const auto character = std::to_integer<unsigned char>(data[i]);

        if (character == 0) {
            return true;
        }

        output.push_back(static_cast<char>(character));
    }

    return false;
}

Architecture architecture_from_machine(std::uint16_t machine) noexcept {
    switch (machine) {
        case kEm386:
        case kEmX8664:
            return Architecture::X86;

        case kEmArm:
        case kEmAArch64:
            return Architecture::ARM;

        case kEmMips:
            return Architecture::MIPS;

        case kEmPowerPC:
        case kEmPowerPC64:
            return Architecture::PowerPC;

        case kEmRiscV:
            return Architecture::RISCV;

        default:
            return Architecture::Unknown;
    }
}

std::uint8_t bitness_from_class(std::uint8_t elf_class) noexcept {
    return elf_class == kElfClass64 ? 64 : 32;
}

} // namespace

ELFParser::ELFParser(ELFParserOptions options)
    : options_(std::move(options)) {
}

std::expected<ELFImage, ELFError> ELFParser::parse(
    std::span<const std::byte> data
) const {
    auto fail = [](ELFErrorCode code, std::string message)
        -> std::expected<ELFImage, ELFError> {
        return std::unexpected(ELFError{
            .code = code,
            .message = std::move(message)
        });
    };

    if (data.size() < kElfIdentSize) {
        return fail(
            ELFErrorCode::TruncatedInput,
            "Input is too small to contain an ELF identification header."
        );
    }

    const auto byte_at = [&data](std::size_t index) {
        return std::to_integer<std::uint8_t>(data[index]);
    };

    if (byte_at(0) != 0x7f ||
        byte_at(1) != 'E' ||
        byte_at(2) != 'L' ||
        byte_at(3) != 'F') {
        return fail(
            ELFErrorCode::InvalidMagic,
            "Invalid ELF magic signature."
        );
    }

    const std::uint8_t elf_class = byte_at(4);
    const std::uint8_t elf_data = byte_at(5);
    const std::uint8_t ident_version = byte_at(6);

    if (elf_class != kElfClass32 && elf_class != kElfClass64) {
        return fail(
            ELFErrorCode::UnsupportedClass,
            "Unsupported ELF class."
        );
    }

    if (elf_data != kElfDataLittleEndian &&
        elf_data != kElfDataBigEndian) {
        return fail(
            ELFErrorCode::UnsupportedEndianness,
            "Unsupported ELF byte order."
        );
    }

    if (ident_version != kElfCurrentVersion) {
        return fail(
            ELFErrorCode::InvalidHeader,
            "Unsupported ELF identification version."
        );
    }

    const FileEndian endian =
        elf_data == kElfDataLittleEndian
            ? FileEndian::Little
            : FileEndian::Big;

    const bool is_64_bit = elf_class == kElfClass64;
    const std::size_t minimum_header_size =
        is_64_bit ? kElf64HeaderSize : kElf32HeaderSize;

    if (data.size() < minimum_header_size) {
        return fail(
            ELFErrorCode::TruncatedInput,
            "Input does not contain a complete ELF header."
        );
    }

    std::uint16_t file_type = 0;
    std::uint16_t machine = 0;
    std::uint32_t version = 0;
    std::uint64_t entry = 0;
    std::uint64_t program_offset = 0;
    std::uint64_t section_offset = 0;
    std::uint32_t flags = 0;
    std::uint16_t header_size = 0;
    std::uint16_t program_entry_size = 0;
    std::uint16_t program_count = 0;
    std::uint16_t section_entry_size = 0;
    std::uint16_t section_count = 0;
    std::uint16_t section_name_index = 0;

    if (!read_integer(data, 16, endian, file_type) ||
        !read_integer(data, 18, endian, machine) ||
        !read_integer(data, 20, endian, version)) {
        return fail(
            ELFErrorCode::TruncatedInput,
            "Unable to read ELF header identification fields."
        );
    }

    if (is_64_bit) {
        if (!read_integer(data, 24, endian, entry) ||
            !read_integer(data, 32, endian, program_offset) ||
            !read_integer(data, 40, endian, section_offset) ||
            !read_integer(data, 48, endian, flags) ||
            !read_integer(data, 52, endian, header_size) ||
            !read_integer(data, 54, endian, program_entry_size) ||
            !read_integer(data, 56, endian, program_count) ||
            !read_integer(data, 58, endian, section_entry_size) ||
            !read_integer(data, 60, endian, section_count) ||
            !read_integer(data, 62, endian, section_name_index)) {
            return fail(
                ELFErrorCode::TruncatedInput,
                "Unable to decode ELF64 header."
            );
        }
    } else {
        std::uint32_t entry32 = 0;
        std::uint32_t program_offset32 = 0;
        std::uint32_t section_offset32 = 0;

        if (!read_integer(data, 24, endian, entry32) ||
            !read_integer(data, 28, endian, program_offset32) ||
            !read_integer(data, 32, endian, section_offset32) ||
            !read_integer(data, 36, endian, flags) ||
            !read_integer(data, 40, endian, header_size) ||
            !read_integer(data, 42, endian, program_entry_size) ||
            !read_integer(data, 44, endian, program_count) ||
            !read_integer(data, 46, endian, section_entry_size) ||
            !read_integer(data, 48, endian, section_count) ||
            !read_integer(data, 50, endian, section_name_index)) {
            return fail(
                ELFErrorCode::TruncatedInput,
                "Unable to decode ELF32 header."
            );
        }

        entry = entry32;
        program_offset = program_offset32;
        section_offset = section_offset32;
    }

    if (version != kElfCurrentVersion ||
        header_size < minimum_header_size ||
        header_size > data.size()) {
        return fail(
            ELFErrorCode::InvalidHeader,
            "ELF header contains an invalid version or header size."
        );
    }

    if (program_count == kPnXnum ||
        section_name_index == kShnXindex ||
        (section_count == 0 && section_offset != 0)) {
        return fail(
            ELFErrorCode::InvalidHeader,
            "Extended ELF numbering is not supported by this parser version."
        );
    }

    const std::size_t expected_program_size =
        is_64_bit ? kElf64ProgramHeaderSize : kElf32ProgramHeaderSize;

    const std::size_t expected_section_size =
        is_64_bit ? kElf64SectionHeaderSize : kElf32SectionHeaderSize;

    if (program_count > 0 &&
        program_entry_size < expected_program_size) {
        return fail(
            ELFErrorCode::InvalidHeader,
            "ELF program-header entry size is smaller than its ABI structure."
        );
    }

    if (section_count > 0 &&
        section_entry_size < expected_section_size) {
        return fail(
            ELFErrorCode::InvalidHeader,
            "ELF section-header entry size is smaller than its ABI structure."
        );
    }

    const auto table_fits = [&data](
        std::uint64_t offset,
        std::uint64_t count,
        std::uint64_t entry_size
    ) {
        if (count == 0) {
            return true;
        }

        if (entry_size != 0 &&
            count > std::numeric_limits<std::uint64_t>::max() / entry_size) {
            return false;
        }

        return range_valid(offset, count * entry_size, data.size());
    };

    if (!table_fits(
            program_offset,
            program_count,
            program_entry_size)) {
        return fail(
            ELFErrorCode::InvalidProgramHeader,
            "ELF program-header table extends beyond the input."
        );
    }

    if (!table_fits(
            section_offset,
            section_count,
            section_entry_size)) {
        return fail(
            ELFErrorCode::InvalidSectionHeader,
            "ELF section-header table extends beyond the input."
        );
    }

    ELFImage image{};

    image.identification.elf_class = elf_class;
    image.identification.data_encoding = elf_data;
    image.identification.version = ident_version;

    image.header.type = file_type;
    image.header.machine = machine;
    image.header.version = version;
    image.header.entry = entry;
    image.header.program_header_offset = program_offset;
    image.header.section_header_offset = section_offset;
    image.header.flags = flags;
    image.header.header_size = header_size;
    image.header.program_header_entry_size = program_entry_size;
    image.header.program_header_count = program_count;
    image.header.section_header_entry_size = section_entry_size;
    image.header.section_header_count = section_count;
    image.header.section_name_string_table_index = section_name_index;

    image.metadata.architecture = architecture_from_machine(machine);
    image.metadata.bitness = bitness_from_class(elf_class);
    image.metadata.entry_point = entry;

    image.metadata.endianness =
        endian == FileEndian::Little
            ? Endianness::Little
            : Endianness::Big;

    switch (file_type) {
        case kEtRel:
            image.metadata.kind = BinaryKind::Object;
            break;
        case kEtExec:
            image.metadata.kind = BinaryKind::Executable;
            break;
        case kEtDyn:
            image.metadata.kind = BinaryKind::SharedLibrary;
            break;
        case kEtCore:
            image.metadata.kind = BinaryKind::Unknown;
            break;
        default:
            image.metadata.kind = BinaryKind::Unknown;
            break;
    }

    for (std::uint16_t index = 0; index < program_count; ++index) {
        const std::uint64_t base =
            program_offset +
            static_cast<std::uint64_t>(index) * program_entry_size;

        ELFProgramHeader program{};

        if (is_64_bit) {
            if (!read_integer(data, base, endian, program.type) ||
                !read_integer(data, base + 4, endian, program.flags) ||
                !read_integer(data, base + 8, endian, program.offset) ||
                !read_integer(data, base + 16, endian, program.virtual_address) ||
                !read_integer(data, base + 24, endian, program.physical_address) ||
                !read_integer(data, base + 32, endian, program.file_size) ||
                !read_integer(data, base + 40, endian, program.memory_size) ||
                !read_integer(data, base + 48, endian, program.alignment)) {
                return fail(
                    ELFErrorCode::InvalidProgramHeader,
                    "Unable to decode an ELF64 program header."
                );
            }
        } else {
            std::uint32_t offset = 0;
            std::uint32_t virtual_address = 0;
            std::uint32_t physical_address = 0;
            std::uint32_t file_size = 0;
            std::uint32_t memory_size = 0;
            std::uint32_t alignment = 0;

            if (!read_integer(data, base, endian, program.type) ||
                !read_integer(data, base + 4, endian, offset) ||
                !read_integer(data, base + 8, endian, virtual_address) ||
                !read_integer(data, base + 12, endian, physical_address) ||
                !read_integer(data, base + 16, endian, file_size) ||
                !read_integer(data, base + 20, endian, memory_size) ||
                !read_integer(data, base + 24, endian, program.flags) ||
                !read_integer(data, base + 28, endian, alignment)) {
                return fail(
                    ELFErrorCode::InvalidProgramHeader,
                    "Unable to decode an ELF32 program header."
                );
            }

            program.offset = offset;
            program.virtual_address = virtual_address;
            program.physical_address = physical_address;
            program.file_size = file_size;
            program.memory_size = memory_size;
            program.alignment = alignment;
        }

        if (program.file_size > 0 &&
            !range_valid(program.offset, program.file_size, data.size())) {
            return fail(
                ELFErrorCode::InvalidProgramHeader,
                "ELF program segment references data outside the file."
            );
        }

        image.program_headers.push_back(program);
    }

    for (std::uint16_t index = 0; index < section_count; ++index) {
        const std::uint64_t base =
            section_offset +
            static_cast<std::uint64_t>(index) * section_entry_size;

        ELFSectionHeader section{};

        if (is_64_bit) {
            if (!read_integer(data, base, endian, section.name_index) ||
                !read_integer(data, base + 4, endian, section.type) ||
                !read_integer(data, base + 8, endian, section.flags) ||
                !read_integer(data, base + 16, endian, section.address) ||
                !read_integer(data, base + 24, endian, section.offset) ||
                !read_integer(data, base + 32, endian, section.size) ||
                !read_integer(data, base + 40, endian, section.link) ||
                !read_integer(data, base + 44, endian, section.info) ||
                !read_integer(data, base + 48, endian, section.alignment) ||
                !read_integer(data, base + 56, endian, section.entry_size)) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Unable to decode an ELF64 section header."
                );
            }
        } else {
            std::uint32_t section_flags = 0;
            std::uint32_t address = 0;
            std::uint32_t offset = 0;
            std::uint32_t size = 0;
            std::uint32_t alignment = 0;
            std::uint32_t entry_size = 0;

            if (!read_integer(data, base, endian, section.name_index) ||
                !read_integer(data, base + 4, endian, section.type) ||
                !read_integer(data, base + 8, endian, section_flags) ||
                !read_integer(data, base + 12, endian, address) ||
                !read_integer(data, base + 16, endian, offset) ||
                !read_integer(data, base + 20, endian, size) ||
                !read_integer(data, base + 24, endian, section.link) ||
                !read_integer(data, base + 28, endian, section.info) ||
                !read_integer(data, base + 32, endian, alignment) ||
                !read_integer(data, base + 36, endian, entry_size)) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Unable to decode an ELF32 section header."
                );
            }

            section.flags = section_flags;
            section.address = address;
            section.offset = offset;
            section.size = size;
            section.alignment = alignment;
            section.entry_size = entry_size;
        }

        if (section.type != kShtNobits &&
            section.size > 0 &&
            !range_valid(section.offset, section.size, data.size())) {
            return fail(
                ELFErrorCode::InvalidSectionHeader,
                "ELF section references data outside the file."
            );
        }

        image.section_headers.push_back(section);
    }

    if (options_.parse_section_names &&
        !image.section_headers.empty() &&
        section_name_index < image.section_headers.size()) {
        const auto& names_section =
            image.section_headers[section_name_index];

        if (names_section.type != kShtStrtab ||
            !range_valid(names_section.offset, names_section.size, data.size())) {
            return fail(
                ELFErrorCode::InvalidSectionHeader,
                "Invalid section-name string table."
            );
        }

        const auto names = data.subspan(
            static_cast<std::size_t>(names_section.offset),
            static_cast<std::size_t>(names_section.size)
        );

        for (auto& section : image.section_headers) {
            if (section.name_index == 0) {
                section.name.clear();
                continue;
            }

            if (section.name_index >= names.size() ||
                !read_string(names, section.name_index, section.name)) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Section name offset is invalid or not terminated."
                );
            }
        }
    }

    if (options_.parse_symbols) {
        for (const auto& symbol_section : image.section_headers) {
            if (symbol_section.type != kShtSymtab &&
                symbol_section.type != kShtDynsym) {
                continue;
            }

            const std::uint64_t expected_symbol_size =
                is_64_bit ? 24 : 16;

            if (symbol_section.entry_size < expected_symbol_size ||
                symbol_section.entry_size == 0 ||
                symbol_section.link >= image.section_headers.size()) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Symbol table has an invalid entry size or string-table link."
                );
            }

            const auto& string_section =
                image.section_headers[symbol_section.link];

            if (string_section.type != kShtStrtab ||
                !range_valid(
                    string_section.offset,
                    string_section.size,
                    data.size())) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Symbol table references an invalid string table."
                );
            }

            if (symbol_section.size % symbol_section.entry_size != 0) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Symbol table size is not divisible by its entry size."
                );
            }

            const std::uint64_t symbol_count =
                symbol_section.size / symbol_section.entry_size;

            if (symbol_count > 1'000'000) {
                return fail(
                    ELFErrorCode::InvalidSectionHeader,
                    "Symbol table exceeds the configured safety limit."
                );
            }

            const auto strings = data.subspan(
                static_cast<std::size_t>(string_section.offset),
                static_cast<std::size_t>(string_section.size)
            );

            for (std::uint64_t index = 0; index < symbol_count; ++index) {
                const std::uint64_t base =
                    symbol_section.offset +
                    index * symbol_section.entry_size;

                ELFSymbol symbol{};
                std::uint32_t name_index = 0;

                if (is_64_bit) {
                    std::uint8_t info = 0;
                    std::uint8_t other = 0;
                    std::uint16_t section_index = 0;

                    if (!read_integer(data, base, endian, name_index) ||
                        !read_integer(data, base + 4, endian, info) ||
                        !read_integer(data, base + 5, endian, other) ||
                        !read_integer(data, base + 6, endian, section_index) ||
                        !read_integer(data, base + 8, endian, symbol.value) ||
                        !read_integer(data, base + 16, endian, symbol.size)) {
                        return fail(
                            ELFErrorCode::InvalidSectionHeader,
                            "Unable to decode an ELF64 symbol."
                        );
                    }

                    symbol.info = info;
                    symbol.other = other;
                    symbol.section_index = section_index;
                } else {
                    std::uint32_t value = 0;
                    std::uint32_t size = 0;
                    std::uint8_t info = 0;
                    std::uint8_t other = 0;
                    std::uint16_t section_index = 0;

                    if (!read_integer(data, base, endian, name_index) ||
                        !read_integer(data, base + 4, endian, value) ||
                        !read_integer(data, base + 8, endian, size) ||
                        !read_integer(data, base + 12, endian, info) ||
                        !read_integer(data, base + 13, endian, other) ||
                        !read_integer(data, base + 14, endian, section_index)) {
                        return fail(
                            ELFErrorCode::InvalidSectionHeader,
                            "Unable to decode an ELF32 symbol."
                        );
                    }

                    symbol.value = value;
                    symbol.size = size;
                    symbol.info = info;
                    symbol.other = other;
                    symbol.section_index = section_index;
                }

                if (name_index != 0 &&
                    (name_index >= strings.size() ||
                     !read_string(strings, name_index, symbol.name))) {
                    return fail(
                        ELFErrorCode::InvalidSectionHeader,
                        "Symbol name offset is invalid or not terminated."
                    );
                }

                image.symbols.push_back(std::move(symbol));
            }
        }
    }

    return image;
}

} // namespace uncompile
