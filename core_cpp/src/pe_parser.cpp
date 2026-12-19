#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint16_t PE32_MAGIC = 0x010B;
constexpr std::uint16_t PE32_PLUS_MAGIC = 0x020B;
constexpr std::uint32_t PE_SIGNATURE = 0x00004550;
constexpr std::size_t DOS_PE_OFFSET_POSITION = 0x3C;
constexpr std::size_t COFF_HEADER_SIZE = 20;
constexpr std::size_t SECTION_HEADER_SIZE = 40;

PEError make_error(
    PEErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEError{code, offset, std::move(message)};
}

template <typename T>
std::expected<T, PEError> read_at(
    std::span<const std::byte> data,
    std::size_t offset,
    T (BinaryReader::*reader_method)() noexcept
) {
    if (offset > data.size()) {
        return std::unexpected(make_error(
            PEErrorCode::TruncatedHeader,
            offset,
            "Read offset exceeds input size"
        ));
    }

    BinaryReader reader(data.subspan(offset));

    auto value = (reader.*reader_method)();

    if (!value) {
        return std::unexpected(make_error(
            PEErrorCode::TruncatedHeader,
            offset,
            value.error().message
        ));
    }

    return *value;
}

std::expected<std::span<const std::byte>, PEError>
checked_slice(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length
) {
    if (offset > data.size() ||
        length > data.size() - offset) {
        return std::unexpected(make_error(
            PEErrorCode::TruncatedHeader,
            offset,
            "Requested PE structure extends beyond file boundary"
        ));
    }

    return data.subspan(offset, length);
}

ArchitectureInfo architecture_from_machine(
    std::uint16_t machine,
    bool is_pe32_plus
) {
    ArchitectureInfo info{};
    info.machine_id = machine;
    info.endianness = BinaryEndianness::Little;

    switch (machine) {
        case 0x014C:
            info.architecture = Architecture::X86;
            info.bitness = Bitness::Bits32;
            break;

        case 0x8664:
            info.architecture = Architecture::X86_64;
            info.bitness = Bitness::Bits64;
            break;

        case 0x01C0:
        case 0x01C2:
        case 0x01C4:
            info.architecture = Architecture::ARM;
            info.bitness = Bitness::Bits32;
            break;

        case 0xAA64:
            info.architecture = Architecture::ARM64;
            info.bitness = Bitness::Bits64;
            break;

        case 0x0200:
            info.architecture = Architecture::IA64;
            info.bitness = Bitness::Bits64;
            break;

        case 0x5032:
            info.architecture = Architecture::RISC_V32;
            info.bitness = Bitness::Bits32;
            break;

        case 0x5064:
            info.architecture = Architecture::RISC_V64;
            info.bitness = Bitness::Bits64;
            break;

        default:
            info.architecture = Architecture::Unknown;
            info.bitness = is_pe32_plus
                ? Bitness::Bits64
                : Bitness::Bits32;
            break;
    }

    info.name = to_string(info.architecture);
    return info;
}

std::string read_section_name(
    std::span<const std::byte> bytes
) {
    std::string name;
    name.reserve(bytes.size());

    for (const std::byte byte : bytes) {
        const auto value = std::to_integer<unsigned char>(byte);

        if (value == 0) {
            break;
        }

        name.push_back(static_cast<char>(value));
    }

    return name;
}

bool overlaps(
    std::uint64_t first_start,
    std::uint64_t first_size,
    std::uint64_t second_start,
    std::uint64_t second_size
) noexcept {
    if (first_size == 0 || second_size == 0) {
        return false;
    }

    return first_start < second_start + second_size
        && second_start < first_start + first_size;
}

} // namespace

PEParser::PEParser(PEParserOptions options) noexcept
    : options_(options) {}

const PEParserOptions& PEParser::options() const noexcept {
    return options_;
}

std::expected<PEImage, PEError> PEParser::parse(
    std::span<const std::byte> data
) const {
    if (data.size() < 64U) {
        return std::unexpected(make_error(
            PEErrorCode::TruncatedHeader,
            0,
            "File is too small to contain a complete DOS header"
        ));
    }

    // --------------------------------------------------------
    // 1. DOS header
    // --------------------------------------------------------

    auto dos_magic = read_at(
        data,
        0,
        &BinaryReader::read_u16
    );

    if (!dos_magic) {
        return std::unexpected(dos_magic.error());
    }

    if (*dos_magic != 0x5A4D) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDOSSignature,
            0,
            "Invalid DOS signature; expected MZ"
        ));
    }

    auto pe_offset_result = read_at(
        data,
        DOS_PE_OFFSET_POSITION,
        &BinaryReader::read_u32
    );

    if (!pe_offset_result) {
        return std::unexpected(pe_offset_result.error());
    }

    const std::uint32_t pe_offset = *pe_offset_result;

    if (pe_offset > data.size() ||
        data.size() - pe_offset < 4U + COFF_HEADER_SIZE) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidPEOffset,
            pe_offset,
            "PE header offset is outside the valid file range"
        ));
    }

    PEImage image{};
    image.dos_header.magic = *dos_magic;
    image.dos_header.pe_header_offset = pe_offset;

    // --------------------------------------------------------
    // 2. PE signature
    // --------------------------------------------------------

    auto signature = read_at(
        data,
        pe_offset,
        &BinaryReader::read_u32
    );

    if (!signature || *signature != PE_SIGNATURE) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidPESignature,
            pe_offset,
            "Invalid PE signature"
        ));
    }

    // --------------------------------------------------------
    // 3. COFF file header
    // --------------------------------------------------------

    const std::size_t coff_offset =
        static_cast<std::size_t>(pe_offset) + 4U;

    auto coff_bytes = checked_slice(
        data,
        coff_offset,
        COFF_HEADER_SIZE
    );

    if (!coff_bytes) {
        return std::unexpected(coff_bytes.error());
    }

    BinaryReader coff_reader(*coff_bytes);

    auto machine = coff_reader.read_u16();
    auto sections = coff_reader.read_u16();
    auto timestamp = coff_reader.read_u32();
    auto symbol_offset = coff_reader.read_u32();
    auto symbol_count = coff_reader.read_u32();
    auto optional_size = coff_reader.read_u16();
    auto characteristics = coff_reader.read_u16();

    if (!machine || !sections || !timestamp ||
        !symbol_offset || !symbol_count ||
        !optional_size || !characteristics) {
        return std::unexpected(make_error(
            PEErrorCode::TruncatedHeader,
            coff_offset,
            "Unable to read complete COFF header"
        ));
    }

    if (*sections > options_.maximum_sections) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidSectionTable,
            coff_offset + 2U,
            "Section count exceeds configured parser limit"
        ));
    }

    image.coff_header = PECOFFHeader{
        *machine,
        *sections,
        *timestamp,
        *symbol_offset,
        *symbol_count,
        *optional_size,
        *characteristics
    };

    // --------------------------------------------------------
    // 4. Optional header
    // --------------------------------------------------------

    const std::size_t optional_offset =
        coff_offset + COFF_HEADER_SIZE;

    auto optional_bytes = checked_slice(
        data,
        optional_offset,
        *optional_size
    );

    if (!optional_bytes) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_offset,
            "Optional header exceeds file boundaries"
        ));
    }

    BinaryReader optional_reader(*optional_bytes);

    auto magic = optional_reader.read_u16();

    if (!magic) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_offset,
            "Optional header is missing its magic field"
        ));
    }

    const bool is_pe32_plus = *magic == PE32_PLUS_MAGIC;

    if (*magic != PE32_MAGIC &&
        *magic != PE32_PLUS_MAGIC) {
        return std::unexpected(make_error(
            PEErrorCode::UnsupportedOptionalHeader,
            optional_offset,
            "Unsupported PE optional header magic"
        ));
    }

    const std::size_t minimum_optional_size =
        is_pe32_plus ? 112U : 96U;

    if (*optional_size < minimum_optional_size) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_offset,
            "Optional header is shorter than its required fixed fields"
        ));
    }

    PEOptionalHeader& opt = image.optional_header;
    opt.magic = *magic;
    opt.is_pe32_plus = is_pe32_plus;

    auto linker_major = optional_reader.read_u8();
    auto linker_minor = optional_reader.read_u8();
    auto code_size = optional_reader.read_u32();
    auto initialized_size = optional_reader.read_u32();
    auto uninitialized_size = optional_reader.read_u32();
    auto entry_point = optional_reader.read_u32();
    auto base_code = optional_reader.read_u32();

    if (!linker_major || !linker_minor ||
        !code_size || !initialized_size ||
        !uninitialized_size || !entry_point || !base_code) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_offset,
            "Unable to read required optional header fields"
        ));
    }

    opt.major_linker_version = *linker_major;
    opt.minor_linker_version = *linker_minor;
    opt.size_of_code = *code_size;
    opt.size_of_initialized_data = *initialized_size;
    opt.size_of_uninitialized_data = *uninitialized_size;
    opt.address_of_entry_point = *entry_point;
    opt.base_of_code = *base_code;

    if (is_pe32_plus) {
        auto image_base = optional_reader.read_u64();

        if (!image_base) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidOptionalHeader,
                optional_offset + 24U,
                "Unable to read PE32+ image base"
            ));
        }

        opt.image_base = *image_base;
    } else {
        auto base_data = optional_reader.read_u32();
        auto image_base = optional_reader.read_u32();

        if (!base_data || !image_base) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidOptionalHeader,
                optional_offset + 24U,
                "Unable to read PE32 image base fields"
            ));
        }

        opt.image_base = *image_base;
    }

    auto section_alignment = optional_reader.read_u32();
    auto file_alignment = optional_reader.read_u32();
    auto os_major = optional_reader.read_u16();
    auto os_minor = optional_reader.read_u16();
    auto image_major = optional_reader.read_u16();
    auto image_minor = optional_reader.read_u16();
    auto subsystem_major = optional_reader.read_u16();
    auto subsystem_minor = optional_reader.read_u16();
    auto win32_version = optional_reader.read_u32();
    auto image_size = optional_reader.read_u32();
    auto headers_size = optional_reader.read_u32();
    auto checksum = optional_reader.read_u32();
    auto subsystem = optional_reader.read_u16();
    auto dll_characteristics = optional_reader.read_u16();

    if (!section_alignment || !file_alignment ||
        !os_major || !os_minor || !image_major ||
        !image_minor || !subsystem_major ||
        !subsystem_minor || !win32_version ||
        !image_size || !headers_size || !checksum ||
        !subsystem || !dll_characteristics) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_offset,
            "Optional header contains incomplete version or image fields"
        ));
    }

    opt.section_alignment = *section_alignment;
    opt.file_alignment = *file_alignment;
    opt.major_operating_system_version = *os_major;
    opt.minor_operating_system_version = *os_minor;
    opt.major_image_version = *image_major;
    opt.minor_image_version = *image_minor;
    opt.major_subsystem_version = *subsystem_major;
    opt.minor_subsystem_version = *subsystem_minor;
    opt.win32_version_value = *win32_version;
    opt.size_of_image = *image_size;
    opt.size_of_headers = *headers_size;
    opt.checksum = *checksum;
    opt.subsystem = *subsystem;
    opt.dll_characteristics = *dll_characteristics;

    if (is_pe32_plus) {
        auto stack_reserve = optional_reader.read_u64();
        auto stack_commit = optional_reader.read_u64();
        auto heap_reserve = optional_reader.read_u64();
        auto heap_commit = optional_reader.read_u64();

        if (!stack_reserve || !stack_commit ||
            !heap_reserve || !heap_commit) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidOptionalHeader,
                optional_offset + 72U,
                "Unable to read PE32+ stack and heap fields"
            ));
        }

        opt.stack_reserve_size = *stack_reserve;
        opt.stack_commit_size = *stack_commit;
        opt.heap_reserve_size = *heap_reserve;
        opt.heap_commit_size = *heap_commit;
    } else {
        auto stack_reserve = optional_reader.read_u32();
        auto stack_commit = optional_reader.read_u32();
        auto heap_reserve = optional_reader.read_u32();
        auto heap_commit = optional_reader.read_u32();

        if (!stack_reserve || !stack_commit ||
            !heap_reserve || !heap_commit) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidOptionalHeader,
                optional_offset + 72U,
                "Unable to read PE32 stack and heap fields"
            ));
        }

        opt.stack_reserve_size = *stack_reserve;
        opt.stack_commit_size = *stack_commit;
        opt.heap_reserve_size = *heap_reserve;
        opt.heap_commit_size = *heap_commit;
    }

    auto loader_flags = optional_reader.read_u32();
    auto directory_count = optional_reader.read_u32();

    if (!loader_flags || !directory_count) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_offset,
            "Unable to read data directory count"
        ));
    }

    opt.loader_flags = *loader_flags;
    opt.number_of_rva_and_sizes = *directory_count;

    if (*directory_count > options_.maximum_data_directories) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDataDirectory,
            optional_offset,
            "Data directory count exceeds configured parser limit"
        ));
    }

    const std::size_t directory_offset =
        is_pe32_plus ? 112U : 96U;

    const std::size_t available_directory_bytes =
        static_cast<std::size_t>(*optional_size) - directory_offset;

    const std::size_t available_directories =
        available_directory_bytes / 8U;

    if (*directory_count > available_directories) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDataDirectory,
            optional_offset + directory_offset,
            "Declared data directories exceed optional header boundaries"
        ));
    }

    opt.data_directories.reserve(*directory_count);

    for (std::uint32_t index = 0;
         index < *directory_count;
         ++index) {
        auto address = optional_reader.read_u32();
        auto size = optional_reader.read_u32();

        if (!address || !size) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidDataDirectory,
                optional_offset + directory_offset
                    + static_cast<std::uint64_t>(index) * 8U,
                "Unable to read data directory entry"
            ));
        }

        opt.data_directories.push_back(
            PEDataDirectory{*address, *size}
        );
    }

    // --------------------------------------------------------
    // 5. Section table
    // --------------------------------------------------------

    const std::size_t section_table_offset =
        optional_offset + static_cast<std::size_t>(*optional_size);

    if (*sections > 0U &&
        static_cast<std::size_t>(*sections) >
            (std::numeric_limits<std::size_t>::max()
                - section_table_offset) / SECTION_HEADER_SIZE) {
        return std::unexpected(make_error(
            PEErrorCode::IntegerOverflow,
            section_table_offset,
            "Section table size calculation overflow"
        ));
    }

    const std::size_t section_table_size =
        static_cast<std::size_t>(*sections) * SECTION_HEADER_SIZE;

    auto section_bytes = checked_slice(
        data,
        section_table_offset,
        section_table_size
    );

    if (!section_bytes) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidSectionTable,
            section_table_offset,
            "Section table extends beyond file boundaries"
        ));
    }

    BinaryReader section_reader(*section_bytes);
    image.sections.reserve(*sections);

    for (std::uint16_t index = 0;
         index < *sections;
         ++index) {
        auto name_bytes = section_reader.read_bytes(8U);
        auto virtual_size = section_reader.read_u32();
        auto virtual_address = section_reader.read_u32();
        auto raw_size = section_reader.read_u32();
        auto raw_offset = section_reader.read_u32();
        auto relocation_offset = section_reader.read_u32();
        auto line_offset = section_reader.read_u32();
        auto relocation_count = section_reader.read_u16();
        auto line_count = section_reader.read_u16();
        auto section_characteristics = section_reader.read_u32();

        if (!name_bytes || !virtual_size ||
            !virtual_address || !raw_size ||
            !raw_offset || !relocation_offset ||
            !line_offset || !relocation_count ||
            !line_count || !section_characteristics) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidSectionTable,
                section_table_offset
                    + static_cast<std::uint64_t>(index)
                        * SECTION_HEADER_SIZE,
                "Unable to read complete section header"
            ));
        }

        PESectionHeader section{};

        section.name = read_section_name(*name_bytes);
        section.virtual_size = *virtual_size;
        section.virtual_address = *virtual_address;
        section.raw_data_size = *raw_size;
        section.raw_data_offset = *raw_offset;
        section.relocation_offset = *relocation_offset;
        section.line_number_offset = *line_offset;
        section.relocation_count = *relocation_count;
        section.line_number_count = *line_count;
        section.characteristics = *section_characteristics;

        if (options_.validate_section_ranges &&
            section.raw_data_size > 0U) {
            const std::uint64_t raw_end =
                static_cast<std::uint64_t>(section.raw_data_offset)
                + section.raw_data_size;

            if (raw_end > data.size()) {
                return std::unexpected(make_error(
                    PEErrorCode::InvalidSectionRange,
                    section.raw_data_offset,
                    "Section raw data extends beyond file boundaries"
                ));
            }
        }

        if (options_.reject_overlapping_sections) {
            for (const auto& previous : image.sections) {
                if (overlaps(
                    section.virtual_address,
                    section.mapped_size(),
                    previous.virtual_address,
                    previous.mapped_size()
                )) {
                    return std::unexpected(make_error(
                        PEErrorCode::InvalidSectionRange,
                        section.virtual_address,
                        "Overlapping virtual section ranges detected"
                    ));
                }
            }
        }

        image.sections.push_back(std::move(section));
    }

    // --------------------------------------------------------
    // 6. Normalized metadata
    // --------------------------------------------------------

    image.metadata.format = BinaryFormat::PortableExecutable;
    image.metadata.kind =
        (image.coff_header.characteristics & 0x2000U) != 0
            ? BinaryKind::SharedLibrary
            : BinaryKind::Executable;

    image.metadata.architecture =
        architecture_from_machine(*machine, is_pe32_plus);

    image.metadata.file_size =
        static_cast<std::uint64_t>(data.size());

    image.metadata.entry_point =
        opt.address_of_entry_point;

    image.metadata.image_base =
        opt.image_base;

    image.metadata.format_version =
        is_pe32_plus ? "PE32+" : "PE32";

    image.metadata.operating_system = "Windows";

    switch (opt.subsystem) {
        case 1:
            image.metadata.subsystem = "Native";
            break;
        case 2:
            image.metadata.subsystem = "Windows GUI";
            break;
        case 3:
            image.metadata.subsystem = "Windows Console";
            break;
        case 5:
            image.metadata.subsystem = "OS/2 Console";
            break;
        case 7:
            image.metadata.subsystem = "POSIX Console";
            break;
        case 9:
            image.metadata.subsystem = "Windows CE";
            break;
        case 10:
            image.metadata.subsystem = "EFI Application";
            break;
        case 14:
            image.metadata.subsystem = "Xbox";
            break;
        default:
            image.metadata.subsystem = "Unknown";
            break;
    }

    image.metadata.is_position_independent =
        (opt.dll_characteristics & 0x0040U) != 0;

    image.metadata.has_debug_information =
        opt.data_directories.size() > 6U &&
        opt.data_directories[6].present();

    for (const auto& section : image.sections) {
        image.metadata.detected_features.push_back(
            "section:" + section.name
        );
    }

    return image;
}

} // namespace uncompile
