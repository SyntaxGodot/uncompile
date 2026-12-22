#include "uncompile/elf_parser.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint8_t ELFCLASS32 = 1;
constexpr std::uint8_t ELFCLASS64 = 2;
constexpr std::uint8_t ELFDATA2LSB = 1;
constexpr std::uint8_t ELFDATA2MSB = 2;

constexpr std::uint32_t SHT_SYMTAB = 2;
constexpr std::uint32_t SHT_STRTAB = 3;
constexpr std::uint32_t SHT_NOBITS = 8;
constexpr std::uint32_t SHT_DYNSYM = 11;

constexpr std::uint16_t SHN_UNDEF = 0;
constexpr std::uint16_t SHN_XINDEX = 0xffff;

constexpr std::uint16_t ET_EXEC = 2;
constexpr std::uint16_t ET_DYN = 3;

constexpr std::uint16_t EM_386 = 3;
constexpr std::uint16_t EM_MIPS = 8;
constexpr std::uint16_t EM_PPC = 20;
constexpr std::uint16_t EM_PPC64 = 21;
constexpr std::uint16_t EM_ARM = 40;
constexpr std::uint16_t EM_X86_64 = 62;
constexpr std::uint16_t EM_AARCH64 = 183;
constexpr std::uint16_t EM_RISCV = 243;

ELFError make_error(
    ELFErrorCode code,
    std::size_t offset,
    std::string message
) {
    return ELFError{code, offset, std::move(message)};
}

bool range_valid(
    std::uint64_t offset,
    std::uint64_t size,
    std::size_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

template <typename T>
std::expected<T, ELFError> read_integer(
    std::span<const std::byte> data,
    std::uint64_t offset,
    bool little_endian
) {
    static_assert(std::is_unsigned_v<T>);

    if (!range_valid(offset, sizeof(T), data.size())) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidOffset,
            static_cast<std::size_t>(
                std::min<std::uint64_t>(
                    offset,
                    std::numeric_limits<std::size_t>::max()
                )
            ),
            "Integer field extends beyond the input."
        ));
    }

    T value = 0;
    const auto start = static_cast<std::size_t>(offset);

    for (std::size_t i = 0; i < sizeof(T); ++i) {
        const auto byte = std::to_integer<std::uint8_t>(
            data[start + i]
        );

        const auto shift_index = little_endian
            ? i
            : sizeof(T) - 1U - i;

        value |= static_cast<T>(byte)
            << (shift_index * 8U);
    }

    return value;
}

std::expected<std::string, ELFError> read_string(
    std::span<const std::byte> data,
    std::uint64_t table_offset,
    std::uint64_t table_size,
    std::uint32_t string_index,
    std::size_t maximum_size
) {
    if (string_index >= table_size) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidStringTable,
            static_cast<std::size_t>(table_offset),
            "String index is outside its string table."
        ));
    }

    if (!range_valid(table_offset, table_size, data.size())) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidStringTable,
            static_cast<std::size_t>(std::min<std::uint64_t>(
                table_offset,
                std::numeric_limits<std::size_t>::max()
            )),
            "String table extends beyond the input."
        ));
    }

    const auto available = table_size - string_index;
    const auto limit = std::min<std::uint64_t>(
        available,
        maximum_size
    );

    const auto start = static_cast<std::size_t>(
        table_offset + string_index
    );

    std::string result;
    result.reserve(static_cast<std::size_t>(
        std::min<std::uint64_t>(limit, 256)
    ));

    for (std::uint64_t i = 0; i < limit; ++i) {
        const auto character = static_cast<char>(
            std::to_integer<unsigned char>(
                data[start + static_cast<std::size_t>(i)]
            )
        );

        if (character == '\0') {
            return result;
        }

        result.push_back(character);
    }

    return std::unexpected(make_error(
        ELFErrorCode::InvalidStringTable,
        start,
        "String is not terminated within the permitted range."
    ));
}

Architecture architecture_from_machine(
    std::uint16_t machine
) noexcept {
    switch (machine) {
        case EM_386:
            return Architecture::X86;

        case EM_X86_64:
            return Architecture::X86_64;

        case EM_ARM:
            return Architecture::ARM;

        case EM_AARCH64:
            return Architecture::ARM64;

        case EM_MIPS:
            return Architecture::MIPS;

        case EM_PPC:
        case EM_PPC64:
            return Architecture::PowerPC;

        case EM_RISCV:
            return Architecture::RISCV;

        default:
            return Architecture::Unknown;
    }
}

} // namespace

ELFParser::ELFParser(ELFParserOptions options) noexcept
    : options_(std::move(options)) {}

const ELFParserOptions& ELFParser::options() const noexcept {
    return options_;
}

std::expected<ELFImage, ELFError>
ELFParser::parse(std::span<const std::byte> data) const {
    if (data.empty()) {
        return std::unexpected(make_error(
            ELFErrorCode::EmptyInput,
            0,
            "Input is empty."
        ));
    }

    if (data.size() < 16) {
        return std::unexpected(make_error(
            ELFErrorCode::TruncatedHeader,
            data.size(),
            "ELF identification requires 16 bytes."
        ));
    }

    constexpr std::byte magic[] = {
        std::byte{0x7f},
        std::byte{'E'},
        std::byte{'L'},
        std::byte{'F'}
    };

    for (std::size_t i = 0; i < 4; ++i) {
        if (data[i] != magic[i]) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidMagic,
                i,
                "ELF magic signature is invalid."
            ));
        }
    }

    ELFImage image;

    image.identification.file_class =
        std::to_integer<std::uint8_t>(data[4]);

    image.identification.data_encoding =
        std::to_integer<std::uint8_t>(data[5]);

    image.identification.version =
        std::to_integer<std::uint8_t>(data[6]);

    image.identification.os_abi =
        std::to_integer<std::uint8_t>(data[7]);

    image.identification.abi_version =
        std::to_integer<std::uint8_t>(data[8]);

    const bool is_64 = image.identification.file_class == ELFCLASS64;

    if (!is_64 &&
        image.identification.file_class != ELFCLASS32) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidClass,
            4,
            "Unsupported ELF class."
        ));
    }

    const auto encoding = image.identification.data_encoding;

    if (encoding != ELFDATA2LSB &&
        encoding != ELFDATA2MSB) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidEndianness,
            5,
            "Unsupported ELF byte order."
        ));
    }

    if (image.identification.version != 1) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidVersion,
            6,
            "Unsupported ELF identification version."
        ));
    }

    const bool little = encoding == ELFDATA2LSB;

    const std::size_t expected_header_size = is_64 ? 64 : 52;
    const std::size_t expected_program_entry_size = is_64 ? 56 : 32;
    const std::size_t expected_section_entry_size = is_64 ? 64 : 40;

    if (data.size() < expected_header_size) {
        return std::unexpected(make_error(
            ELFErrorCode::TruncatedHeader,
            data.size(),
            "Input is smaller than the ELF header."
        ));
    }

    auto u16 = [&](std::uint64_t offset) {
        return read_integer<std::uint16_t>(data, offset, little);
    };

    auto u32 = [&](std::uint64_t offset) {
        return read_integer<std::uint32_t>(data, offset, little);
    };

    auto u64 = [&](std::uint64_t offset) {
        return read_integer<std::uint64_t>(data, offset, little);
    };

    auto required16 = [&](std::uint64_t offset)
        -> std::expected<std::uint16_t, ELFError> {
        return u16(offset);
    };

    auto required32 = [&](std::uint64_t offset)
        -> std::expected<std::uint32_t, ELFError> {
        return u32(offset);
    };

    auto required64 = [&](std::uint64_t offset)
        -> std::expected<std::uint64_t, ELFError> {
        return u64(offset);
    };

    auto type = required16(16);
    auto machine = required16(18);
    auto version = required32(20);

    if (!type || !machine || !version) {
        return std::unexpected(make_error(
            ELFErrorCode::TruncatedHeader,
            16,
            "Unable to read ELF header fields."
        ));
    }

    image.header.type = *type;
    image.header.machine = *machine;
    image.header.version = *version;

    if (is_64) {
        auto entry = required64(24);
        auto phoff = required64(32);
        auto shoff = required64(40);

        if (!entry || !phoff || !shoff) {
            return std::unexpected(make_error(
                ELFErrorCode::TruncatedHeader,
                24,
                "Truncated ELF64 address fields."
            ));
        }

        image.header.entry_point = *entry;
        image.header.program_header_offset = *phoff;
        image.header.section_header_offset = *shoff;
    } else {
        auto entry = required32(24);
        auto phoff = required32(28);
        auto shoff = required32(32);

        if (!entry || !phoff || !shoff) {
            return std::unexpected(make_error(
                ELFErrorCode::TruncatedHeader,
                24,
                "Truncated ELF32 address fields."
            ));
        }

        image.header.entry_point = *entry;
        image.header.program_header_offset = *phoff;
        image.header.section_header_offset = *shoff;
    }

    const std::uint64_t flags_offset = is_64 ? 48 : 36;
    const std::uint64_t sizes_offset = is_64 ? 52 : 40;

    auto flags = required32(flags_offset);
    auto header_size = required16(sizes_offset);
    auto phentsize = required16(sizes_offset + 2);
    auto phnum = required16(sizes_offset + 4);
    auto shentsize = required16(sizes_offset + 6);
    auto shnum = required16(sizes_offset + 8);
    auto shstrndx = required16(sizes_offset + 10);

    if (!flags || !header_size || !phentsize || !phnum ||
        !shentsize || !shnum || !shstrndx) {
        return std::unexpected(make_error(
            ELFErrorCode::TruncatedHeader,
            sizes_offset,
            "Unable to read ELF table metadata."
        ));
    }

    image.header.flags = *flags;
    image.header.header_size = *header_size;
    image.header.program_header_entry_size = *phentsize;
    image.header.program_header_count = *phnum;
    image.header.section_header_entry_size = *shentsize;
    image.header.section_header_count = *shnum;
    image.header.section_name_string_index = *shstrndx;

    if (image.header.header_size < expected_header_size) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidHeader,
            sizes_offset,
            "ELF header size is smaller than its standard layout."
        ));
    }

    if (image.header.version != 1) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidVersion,
            20,
            "Unsupported ELF header version."
        ));
    }

    if (image.header.program_header_count == 0xffff ||
        (image.header.section_header_count == 0 &&
         image.header.section_header_offset != 0) ||
        image.header.section_name_string_index == SHN_XINDEX) {
        if (!options_.allow_extended_numbering) {
            return std::unexpected(make_error(
                ELFErrorCode::UnsupportedFormat,
                sizes_offset + 4,
                "ELF extended numbering is not enabled."
            ));
        }

        return std::unexpected(make_error(
            ELFErrorCode::UnsupportedFormat,
            sizes_offset + 4,
            "ELF extended numbering is not implemented."
        ));
    }

    if (image.header.program_header_count >
        options_.maximum_program_headers) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidProgramHeaderTable,
            sizes_offset + 4,
            "Program header count exceeds the configured limit."
        ));
    }

    if (image.header.section_header_count >
        options_.maximum_section_headers) {
        return std::unexpected(make_error(
            ELFErrorCode::InvalidSectionHeaderTable,
            sizes_offset + 6,
            "Section header count exceeds the configured limit."
        ));
    }

    if (image.header.program_header_count != 0) {
        if (image.header.program_header_entry_size <
            expected_program_entry_size) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidProgramHeaderTable,
                sizes_offset + 2,
                "Program header entry size is too small."
            ));
        }

        const auto table_size =
            static_cast<std::uint64_t>(
                image.header.program_header_count
            ) * image.header.program_header_entry_size;

        if (!range_valid(
            image.header.program_header_offset,
            table_size,
            data.size()
        )) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidProgramHeaderTable,
                static_cast<std::size_t>(
                    image.header.program_header_offset
                ),
                "Program header table is outside the file."
            ));
        }
    }

    if (image.header.section_header_count != 0) {
        if (image.header.section_header_entry_size <
            expected_section_entry_size) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidSectionHeaderTable,
                sizes_offset + 6,
                "Section header entry size is too small."
            ));
        }

        const auto table_size =
            static_cast<std::uint64_t>(
                image.header.section_header_count
            ) * image.header.section_header_entry_size;

        if (!range_valid(
            image.header.section_header_offset,
            table_size,
            data.size()
        )) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidSectionHeaderTable,
                static_cast<std::size_t>(
                    image.header.section_header_offset
                ),
                "Section header table is outside the file."
            ));
        }

        if (image.header.section_name_string_index != SHN_UNDEF &&
            image.header.section_name_string_index >=
                image.header.section_header_count) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidIndex,
                sizes_offset + 10,
                "Section-name string table index is invalid."
            ));
        }
    }

    // Parse program headers.
    for (std::uint16_t i = 0;
         i < image.header.program_header_count;
         ++i) {
        const auto base =
            image.header.program_header_offset +
            static_cast<std::uint64_t>(i) *
                image.header.program_header_entry_size;

        ELFProgramHeader segment;

        auto p_type = u32(base);
        auto p_flags = is_64 ? u32(base + 4)
                             : std::expected<std::uint32_t, ELFError>(0U);

        if (!p_type || !p_flags) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidProgramHeaderTable,
                static_cast<std::size_t>(base),
                "Unable to read program header type or flags."
            ));
        }

        segment.type = *p_type;
        segment.flags = *p_flags;

        if (is_64) {
            auto offset = u64(base + 8);
            auto vaddr = u64(base + 16);
            auto paddr = u64(base + 24);
            auto filesz = u64(base + 32);
            auto memsz = u64(base + 40);
            auto align = u64(base + 48);

            if (!offset || !vaddr || !paddr || !filesz ||
                !memsz || !align) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidProgramHeaderTable,
                    static_cast<std::size_t>(base),
                    "Invalid ELF64 program header."
                ));
            }

            segment.offset = *offset;
            segment.virtual_address = *vaddr;
            segment.physical_address = *paddr;
            segment.file_size = *filesz;
            segment.memory_size = *memsz;
            segment.alignment = *align;
        } else {
            auto offset = u32(base + 4);
            auto vaddr = u32(base + 8);
            auto paddr = u32(base + 12);
            auto filesz = u32(base + 16);
            auto memsz = u32(base + 20);
            auto align = u32(base + 28);

            if (!offset || !vaddr || !paddr || !filesz ||
                !memsz || !align) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidProgramHeaderTable,
                    static_cast<std::size_t>(base),
                    "Invalid ELF32 program header."
                ));
            }

            segment.offset = *offset;
            segment.virtual_address = *vaddr;
            segment.physical_address = *paddr;
            segment.file_size = *filesz;
            segment.memory_size = *memsz;
            segment.alignment = *align;

            auto flags32 = u32(base + 24);
            if (!flags32) {
                return std::unexpected(flags32.error());
            }
            segment.flags = *flags32;
        }

        if (options_.validate_ranges &&
            !range_valid(segment.offset, segment.file_size, data.size())) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidProgramHeaderTable,
                static_cast<std::size_t>(segment.offset),
                "Program segment file range is invalid."
            ));
        }

        if (segment.file_size > segment.memory_size) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidProgramHeaderTable,
                static_cast<std::size_t>(base),
                "Segment file size exceeds its memory size."
            ));
        }

        image.program_headers.push_back(segment);
    }

    // Parse section headers.
    for (std::uint16_t i = 0;
         i < image.header.section_header_count;
         ++i) {
        const auto base =
            image.header.section_header_offset +
            static_cast<std::uint64_t>(i) *
                image.header.section_header_entry_size;

        ELFSectionHeader section;

        auto name = u32(base);
        auto section_type = u32(base + 4);

        if (!name || !section_type) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidSectionHeaderTable,
                static_cast<std::size_t>(base),
                "Unable to read section header type or name."
            ));
        }

        section.name_index = *name;
        section.type = *section_type;

        if (is_64) {
            auto flags64 = u64(base + 8);
            auto address = u64(base + 16);
            auto offset = u64(base + 24);
            auto size = u64(base + 32);
            auto link = u32(base + 40);
            auto info = u32(base + 44);
            auto alignment = u64(base + 48);
            auto entry_size = u64(base + 56);

            if (!flags64 || !address || !offset || !size ||
                !link || !info || !alignment || !entry_size) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidSectionHeaderTable,
                    static_cast<std::size_t>(base),
                    "Invalid ELF64 section header."
                ));
            }

            section.flags = *flags64;
            section.virtual_address = *address;
            section.offset = *offset;
            section.size = *size;
            section.link = *link;
            section.info = *info;
            section.alignment = *alignment;
            section.entry_size = *entry_size;
        } else {
            auto flags32 = u32(base + 8);
            auto address = u32(base + 12);
            auto offset = u32(base + 16);
            auto size = u32(base + 20);
            auto link = u32(base + 24);
            auto info = u32(base + 28);
            auto alignment = u32(base + 32);
            auto entry_size = u32(base + 36);

            if (!flags32 || !address || !offset || !size ||
                !link || !info || !alignment || !entry_size) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidSectionHeaderTable,
                    static_cast<std::size_t>(base),
                    "Invalid ELF32 section header."
                ));
            }

            section.flags = *flags32;
            section.virtual_address = *address;
            section.offset = *offset;
            section.size = *size;
            section.link = *link;
            section.info = *info;
            section.alignment = *alignment;
            section.entry_size = *entry_size;
        }

        if (options_.validate_ranges &&
            section.type != SHT_NOBITS &&
            !range_valid(section.offset, section.size, data.size())) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidSectionHeaderTable,
                static_cast<std::size_t>(section.offset),
                "Section data range is invalid."
            ));
        }

        image.section_headers.push_back(std::move(section));
    }

    // Resolve section names using the section-name string table.
    if (image.header.section_name_string_index != SHN_UNDEF) {
        const auto& names_section =
            image.section_headers[
                image.header.section_name_string_index
            ];

        if (names_section.type != SHT_STRTAB) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidStringTable,
                static_cast<std::size_t>(names_section.offset),
                "Section-name table is not a string table."
            ));
        }

        if (names_section.size > options_.maximum_string_table_size) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidStringTable,
                static_cast<std::size_t>(names_section.offset),
                "Section-name string table exceeds the configured limit."
            ));
        }

        for (auto& section : image.section_headers) {
            if (section.name_index == 0) {
                continue;
            }

            auto section_name = read_string(
                data,
                names_section.offset,
                names_section.size,
                section.name_index,
                options_.maximum_string_table_size
            );

            if (!section_name) {
                return std::unexpected(section_name.error());
            }

            section.name = std::move(*section_name);
        }
    }

    // Extract symbols from SYMTAB and DYNSYM sections.
    if (options_.parse_symbols) {
        for (const auto& symbol_section : image.section_headers) {
            if (symbol_section.type != SHT_SYMTAB &&
                symbol_section.type != SHT_DYNSYM) {
                continue;
            }

            const std::uint64_t expected_symbol_size =
                is_64 ? 24 : 16;

            const auto entry_size = symbol_section.entry_size != 0
                ? symbol_section.entry_size
                : expected_symbol_size;

            if (entry_size < expected_symbol_size ||
                symbol_section.size % entry_size != 0) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidSymbolTable,
                    static_cast<std::size_t>(symbol_section.offset),
                    "Symbol table has an invalid entry size."
                ));
            }

            if (symbol_section.link >= image.section_headers.size()) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidSymbolTable,
                    static_cast<std::size_t>(symbol_section.offset),
                    "Symbol table references an invalid string table."
                ));
            }

            const auto& strings =
                image.section_headers[symbol_section.link];

            if (strings.type != SHT_STRTAB ||
                strings.size > options_.maximum_string_table_size ||
                !range_valid(strings.offset, strings.size, data.size())) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidStringTable,
                    static_cast<std::size_t>(strings.offset),
                    "Symbol string table is invalid."
                ));
            }

            const auto symbol_count = symbol_section.size / entry_size;

            if (symbol_count >
                options_.maximum_symbols -
                    std::min(
                        options_.maximum_symbols,
                        image.symbols.size()
                    )) {
                return std::unexpected(make_error(
                    ELFErrorCode::InvalidSymbolTable,
                    static_cast<std::size_t>(symbol_section.offset),
                    "Symbol count exceeds the configured limit."
                ));
            }

            for (std::uint64_t i = 0; i < symbol_count; ++i) {
                const auto base =
                    symbol_section.offset + i * entry_size;

                ELFSymbol symbol;
                std::uint32_t name_index = 0;
                std::uint8_t info = 0;
                std::uint8_t other = 0;
                std::uint16_t section_index = 0;

                if (is_64) {
                    auto name = u32(base);
                    auto info_value = read_integer<std::uint8_t>(
                        data, base + 4, little
                    );
                    auto other_value = read_integer<std::uint8_t>(
                        data, base + 5, little
                    );
                    auto shndx = u16(base + 6);
                    auto value = u64(base + 8);
                    auto size = u64(base + 16);

                    if (!name || !info_value || !other_value ||
                        !shndx || !value || !size) {
                        return std::unexpected(make_error(
                            ELFErrorCode::InvalidSymbolTable,
                            static_cast<std::size_t>(base),
                            "Invalid ELF64 symbol entry."
                        ));
                    }

                    name_index = *name;
                    info = *info_value;
                    other = *other_value;
                    section_index = *shndx;
                    symbol.value = *value;
                    symbol.size = *size;
                } else {
                    auto name = u32(base);
                    auto value = u32(base + 4);
                    auto size = u32(base + 8);
                    auto info_value = read_integer<std::uint8_t>(
                        data, base + 12, little
                    );
                    auto other_value = read_integer<std::uint8_t>(
                        data, base + 13, little
                    );
                    auto shndx = u16(base + 14);

                    if (!name || !value || !size || !info_value ||
                        !other_value || !shndx) {
                        return std::unexpected(make_error(
                            ELFErrorCode::InvalidSymbolTable,
                            static_cast<std::size_t>(base),
                            "Invalid ELF32 symbol entry."
                        ));
                    }

                    name_index = *name;
                    info = *info_value;
                    other = *other_value;
                    section_index = *shndx;
                    symbol.value = *value;
                    symbol.size = *size;
                }

                symbol.binding = static_cast<std::uint8_t>(info >> 4U);
                symbol.type = static_cast<std::uint8_t>(info & 0x0fU);
                symbol.visibility = static_cast<std::uint8_t>(other & 0x03U);
                symbol.section_index = section_index;

                if (name_index != 0) {
                    auto symbol_name = read_string(
                        data,
                        strings.offset,
                        strings.size,
                        name_index,
                        options_.maximum_string_table_size
                    );

                    if (!symbol_name) {
                        return std::unexpected(symbol_name.error());
                    }

                    symbol.name = std::move(*symbol_name);
                }

                image.symbols.push_back(std::move(symbol));
            }
        }
    }

    // Populate normalized metadata fields only where the format model
    // can be represented without losing ELF-specific information.
    image.metadata.format = BinaryFormat::ELF;
    image.metadata.architecture =
        architecture_from_machine(image.header.machine);
    image.metadata.bitness = is_64
        ? Bitness::Bits64
        : Bitness::Bits32;
    image.metadata.endianness = little
        ? BinaryEndianness::Little
        : BinaryEndianness::Big;
    image.metadata.entry_point = image.header.entry_point;

    return image;
}

std::expected<std::uint64_t, ELFError>
ELFParser::virtual_address_to_offset(
    const ELFImage& image,
    std::uint64_t address,
    std::size_t file_size
) const noexcept {
    for (const auto& segment : image.program_headers) {
        if (segment.type != 1U) {
            continue;
        }

        if (address < segment.virtual_address) {
            continue;
        }

        const auto delta = address - segment.virtual_address;

        // Only bytes actually present in the file have file offsets.
        if (delta >= segment.file_size) {
            continue;
        }

        if (delta > std::numeric_limits<std::uint64_t>::max() -
                        segment.offset) {
            return std::unexpected(make_error(
                ELFErrorCode::ArithmeticOverflow,
                0,
                "Virtual address translation overflow."
            ));
        }

        const auto offset = segment.offset + delta;

        if (!range_valid(offset, 1, file_size)) {
            return std::unexpected(make_error(
                ELFErrorCode::InvalidOffset,
                static_cast<std::size_t>(std::min<std::uint64_t>(
                    offset,
                    std::numeric_limits<std::size_t>::max()
                )),
                "Translated address is outside the file."
            ));
        }

        return offset;
    }

    return std::unexpected(make_error(
        ELFErrorCode::InvalidOffset,
        0,
        "Virtual address does not belong to a file-backed load segment."
    ));
}

} // namespace uncompile
