#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

namespace uncompile {
namespace {

PEError make_error(
    PEErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEError{
        code,
        offset,
        std::move(message)
    };
}

std::uint8_t byte_at(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return std::to_integer<std::uint8_t>(data[offset]);
}

bool valid_range(
    std::size_t offset,
    std::size_t length,
    std::size_t total
) noexcept {
    return offset <= total && length <= total - offset;
}

std::string section_name(
    std::span<const std::byte> data
) {
    std::string name;
    name.reserve(data.size());

    for (const auto byte : data) {
        const auto value = std::to_integer<unsigned char>(byte);

        if (value == 0) {
            break;
        }

        name.push_back(static_cast<char>(value));
    }

    return name;
}

ArchitectureInfo get_architecture(
    std::uint16_t machine,
    bool is_64_bit
) {
    ArchitectureInfo info;
    info.machine_id = machine;
    info.bitness = is_64_bit
        ? Bitness::Bits64
        : Bitness::Bits32;
    info.endianness = BinaryEndianness::Little;

    switch (machine) {
        case 0x014C:
            info.architecture = Architecture::X86;
            info.name = "Intel x86";
            break;

        case 0x8664:
            info.architecture = Architecture::X86_64;
            info.name = "AMD64 / x86-64";
            break;

        case 0x01C0:
        case 0x01C2:
        case 0x01C4:
            info.architecture = Architecture::ARM;
            info.name = "ARM";
            break;

        case 0xAA64:
            info.architecture = Architecture::ARM64;
            info.name = "ARM64";
            break;

        case 0x0200:
            info.architecture = Architecture::Itanium;
            info.name = "Intel Itanium";
            break;

        default:
            info.architecture = Architecture::Unknown;
            info.name = "Unknown";
            break;
    }

    return info;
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
    if (data.size() < 64) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDOSHeader,
            0,
            "File is too small to contain a DOS header"
        ));
    }

    BinaryReader reader(data, ByteOrder::LittleEndian);

    PEImage image;

    // --------------------------------------------------------
    // DOS header
    // --------------------------------------------------------

    auto dos_magic = reader.read_u16();

    if (!dos_magic || *dos_magic != 0x5A4D) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDOSHeader,
            0,
            "Invalid DOS MZ signature"
        ));
    }

    image.dos_header.magic = *dos_magic;

    if (!reader.seek(0x3C)) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDOSHeader,
            0x3C,
            "Cannot access PE header offset"
        ));
    }

    auto pe_offset = reader.read_u32();

    if (!pe_offset) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidDOSHeader,
            0x3C,
            "Cannot read PE header offset"
        ));
    }

    image.dos_header.pe_header_offset = *pe_offset;

    constexpr std::size_t pe_signature_size = 4;
    constexpr std::size_t coff_header_size = 20;

    const std::size_t pe_start =
        static_cast<std::size_t>(*pe_offset);

    if (!valid_range(
            pe_start,
            pe_signature_size + coff_header_size,
            data.size())) {
        return std::unexpected(make_error(
            PEErrorCode::OutOfBounds,
            pe_start,
            "PE signature or COFF header exceeds file boundaries"
        ));
    }

    // --------------------------------------------------------
    // PE signature
    // --------------------------------------------------------

    constexpr std::array<std::uint8_t, 4> pe_signature{
        0x50, 0x45, 0x00, 0x00
    };

    for (std::size_t i = 0; i < pe_signature.size(); ++i) {
        if (byte_at(data, pe_start + i) != pe_signature[i]) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidPESignature,
                pe_start,
                "Invalid PE signature"
            ));
        }
    }

    if (!reader.seek(pe_start + pe_signature_size)) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOffset,
            pe_start,
            "Cannot seek to COFF header"
        ));
    }

    // --------------------------------------------------------
    // COFF header
    // --------------------------------------------------------

    auto machine = reader.read_u16();
    auto section_count = reader.read_u16();
    auto timestamp = reader.read_u32();
    auto symbol_offset = reader.read_u32();
    auto symbol_count = reader.read_u32();
    auto optional_size = reader.read_u16();
    auto characteristics = reader.read_u16();

    if (!machine || !section_count || !timestamp ||
        !symbol_offset || !symbol_count ||
        !optional_size || !characteristics) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidCOFFHeader,
            reader.position(),
            "COFF header is truncated"
        ));
    }

    image.coff_header = PECOFFHeader{
        *machine,
        *section_count,
        *timestamp,
        *symbol_offset,
        *symbol_count,
        *optional_size,
        *characteristics
    };

    if (*section_count == 0 ||
        *section_count > options_.maximum_sections) {
        return std::unexpected(make_error(
            PEErrorCode::ResourceLimitExceeded,
            pe_start + 6,
            "PE section count is zero or exceeds configured limit"
        ));
    }

    // --------------------------------------------------------
    // Optional header boundaries
    // --------------------------------------------------------

    const std::size_t optional_start = reader.position();
    const std::size_t optional_length = *optional_size;

    if (!valid_range(
            optional_start,
            optional_length,
            data.size())) {
        return std::unexpected(make_error(
            PEErrorCode::OutOfBounds,
            optional_start,
            "Optional header exceeds file boundaries"
        ));
    }

    if (optional_length < 2) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_start,
            "Optional header is too small"
        ));
    }

    BinaryReader optional_reader(
        data.subspan(optional_start, optional_length),
        ByteOrder::LittleEndian
    );

    auto optional_magic = optional_reader.read_u16();

    if (!optional_magic) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_start,
            "Cannot read optional header magic"
        ));
    }

    const bool pe32 = *optional_magic == 0x10B;
    const bool pe32_plus = *optional_magic == 0x20B;

    if (!pe32 && !pe32_plus) {
        return std::unexpected(make_error(
            PEErrorCode::UnsupportedOptionalHeader,
            optional_start,
            "Unsupported PE optional header magic"
        ));
    }

    const std::size_t minimum_optional_size =
        pe32 ? 96U : 112U;

    if (optional_length < minimum_optional_size) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_start,
            "Optional header is shorter than its standard fields"
        ));
    }

    auto& opt = image.optional_header;
    opt.magic = *optional_magic;

    // Every read is checked against the bounded optional header.
#define READ_VALUE(target, source, method, label)                 \
    do {                                                          \
        auto value = (source).method();                            \
        if (!value) {                                              \
            return std::unexpected(make_error(                    \
                PEErrorCode::InvalidOptionalHeader,                \
                optional_start + (source).position(),              \
                "Cannot read optional header field: " label       \
            ));                                                    \
        }                                                         \
        (target) = *value;                                         \
    } while (false)

    READ_VALUE(opt.linker_major_version, optional_reader,
               read_u8, "linker major version");
    READ_VALUE(opt.linker_minor_version, optional_reader,
               read_u8, "linker minor version");
    READ_VALUE(opt.size_of_code, optional_reader,
               read_u32, "size of code");
    READ_VALUE(opt.size_of_initialized_data, optional_reader,
               read_u32, "initialized data size");
    READ_VALUE(opt.size_of_uninitialized_data, optional_reader,
               read_u32, "uninitialized data size");
    READ_VALUE(opt.address_of_entry_point, optional_reader,
               read_u32, "entry point");
    READ_VALUE(opt.base_of_code, optional_reader,
               read_u32, "base of code");

    if (pe32) {
        std::uint32_t base_of_data = 0;

        READ_VALUE(base_of_data, optional_reader,
                   read_u32, "base of data");

        (void)base_of_data;

        std::uint32_t image_base = 0;

        READ_VALUE(image_base, optional_reader,
                   read_u32, "image base");

        opt.image_base = image_base;
    } else {
        std::uint64_t image_base = 0;

        READ_VALUE(image_base, optional_reader,
                   read_u64, "image base");

        opt.image_base = image_base;
    }

    READ_VALUE(opt.section_alignment, optional_reader,
               read_u32, "section alignment");
    READ_VALUE(opt.file_alignment, optional_reader,
               read_u32, "file alignment");

    READ_VALUE(opt.operating_system_major_version,
               optional_reader, read_u16, "OS major version");
    READ_VALUE(opt.operating_system_minor_version,
               optional_reader, read_u16, "OS minor version");
    READ_VALUE(opt.image_major_version,
               optional_reader, read_u16, "image major version");
    READ_VALUE(opt.image_minor_version,
               optional_reader, read_u16, "image minor version");
    READ_VALUE(opt.subsystem_major_version,
               optional_reader, read_u16, "subsystem major version");
    READ_VALUE(opt.subsystem_minor_version,
               optional_reader, read_u16, "subsystem minor version");

    READ_VALUE(opt.win32_version_value, optional_reader,
               read_u32, "Win32 version");
    READ_VALUE(opt.size_of_image, optional_reader,
               read_u32, "image size");
    READ_VALUE(opt.size_of_headers, optional_reader,
               read_u32, "header size");
    READ_VALUE(opt.checksum, optional_reader,
               read_u32, "checksum");
    READ_VALUE(opt.subsystem, optional_reader,
               read_u16, "subsystem");
    READ_VALUE(opt.dll_characteristics, optional_reader,
               read_u16, "DLL characteristics");

    if (pe32) {
        std::uint32_t stack_reserve = 0;
        std::uint32_t stack_commit = 0;
        std::uint32_t heap_reserve = 0;
        std::uint32_t heap_commit = 0;

        READ_VALUE(stack_reserve, optional_reader,
                   read_u32, "stack reserve");
        READ_VALUE(stack_commit, optional_reader,
                   read_u32, "stack commit");
        READ_VALUE(heap_reserve, optional_reader,
                   read_u32, "heap reserve");
        READ_VALUE(heap_commit, optional_reader,
                   read_u32, "heap commit");

        opt.size_of_stack_reserve = stack_reserve;
        opt.size_of_stack_commit = stack_commit;
        opt.size_of_heap_reserve = heap_reserve;
        opt.size_of_heap_commit = heap_commit;
    } else {
        READ_VALUE(opt.size_of_stack_reserve, optional_reader,
                   read_u64, "stack reserve");
        READ_VALUE(opt.size_of_stack_commit, optional_reader,
                   read_u64, "stack commit");
        READ_VALUE(opt.size_of_heap_reserve, optional_reader,
                   read_u64, "heap reserve");
        READ_VALUE(opt.size_of_heap_commit, optional_reader,
                   read_u64, "heap commit");
    }

    READ_VALUE(opt.loader_flags, optional_reader,
               read_u32, "loader flags");
    READ_VALUE(opt.number_of_rva_and_sizes, optional_reader,
               read_u32, "data directory count");

#undef READ_VALUE

    if (opt.size_of_image == 0 ||
        opt.size_of_image > options_.maximum_image_size) {
        return std::unexpected(make_error(
            PEErrorCode::ResourceLimitExceeded,
            optional_start,
            "PE image size is zero or exceeds configured limit"
        ));
    }

    if (opt.size_of_headers > data.size()) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_start,
            "Declared header size exceeds file size"
        ));
    }

    if (opt.section_alignment == 0 ||
        opt.file_alignment == 0) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOptionalHeader,
            optional_start,
            "Section and file alignments must be nonzero"
        ));
    }

    // --------------------------------------------------------
    // Data directories
    // --------------------------------------------------------

    if (options_.parse_data_directories) {
        const std::size_t available_directory_bytes =
            optional_length - optional_reader.position();

        const std::size_t available_directories =
            available_directory_bytes / 8U;

        const std::size_t declared_directories =
            opt.number_of_rva_and_sizes;

        const std::size_t directory_count = std::min({
            declared_directories,
            available_directories,
            static_cast<std::size_t>(
                options_.maximum_data_directories
            )
        });

        opt.data_directories.reserve(directory_count);

        for (std::size_t i = 0; i < directory_count; ++i) {
            auto address = optional_reader.read_u32();
            auto size = optional_reader.read_u32();

            if (!address || !size) {
                return std::unexpected(make_error(
                    PEErrorCode::InvalidDataDirectory,
                    optional_start + optional_reader.position(),
                    "Truncated PE data directory"
                ));
            }

            opt.data_directories.push_back(
                PEDataDirectory{*address, *size}
            );
        }
    }

    // --------------------------------------------------------
    // Section table
    // --------------------------------------------------------

    const std::size_t optional_end =
        optional_start + optional_length;

    constexpr std::size_t section_header_size = 40;

    const std::size_t section_table_size =
        static_cast<std::size_t>(*section_count)
        * section_header_size;

    if (!valid_range(
            optional_end,
            section_table_size,
            data.size())) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidSectionTable,
            optional_end,
            "Section table exceeds file boundaries"
        ));
    }

    if (!reader.seek(optional_end)) {
        return std::unexpected(make_error(
            PEErrorCode::InvalidOffset,
            optional_end,
            "Cannot seek to section table"
        ));
    }

    image.sections.reserve(*section_count);

    for (std::uint16_t index = 0;
         index < *section_count;
         ++index) {
        const std::size_t section_offset = reader.position();

        auto name_bytes = reader.read_bytes(8);

        if (!name_bytes) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidSectionTable,
                section_offset,
                "Cannot read section name"
            ));
        }

        auto virtual_size = reader.read_u32();
        auto virtual_address = reader.read_u32();
        auto raw_size = reader.read_u32();
        auto raw_offset = reader.read_u32();
        auto relocation_offset = reader.read_u32();
        auto line_number_offset = reader.read_u32();
        auto relocation_count = reader.read_u16();
        auto line_number_count = reader.read_u16();
        auto section_characteristics = reader.read_u32();

        if (!virtual_size || !virtual_address ||
            !raw_size || !raw_offset ||
            !relocation_offset || !line_number_offset ||
            !relocation_count || !line_number_count ||
            !section_characteristics) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidSectionTable,
                section_offset,
                "Section header is truncated"
            ));
        }

        PESectionHeader section;

        section.name = section_name(*name_bytes);
        section.virtual_size = *virtual_size;
        section.virtual_address = *virtual_address;
        section.size_of_raw_data = *raw_size;
        section.pointer_to_raw_data = *raw_offset;
        section.pointer_to_relocations = *relocation_offset;
        section.pointer_to_line_numbers = *line_number_offset;
        section.number_of_relocations = *relocation_count;
        section.number_of_line_numbers = *line_number_count;
        section.characteristics = *section_characteristics;

        if (options_.validate_section_ranges &&
            section.size_of_raw_data != 0) {
            if (!valid_range(
                    section.pointer_to_raw_data,
                    section.size_of_raw_data,
                    data.size())) {
                return std::unexpected(make_error(
                    PEErrorCode::InvalidSectionTable,
                    section_offset,
                    "Section raw-data range exceeds file boundaries"
                ));
            }
        }

        if (section.virtual_address > opt.size_of_image) {
            return std::unexpected(make_error(
                PEErrorCode::InvalidSectionTable,
                section_offset,
                "Section virtual address exceeds declared image size"
            ));
        }

        image.sections.push_back(std::move(section));
    }

    // --------------------------------------------------------
    // Normalized metadata
    // --------------------------------------------------------

    image.metadata.format = BinaryFormat::PortableExecutable;

    image.metadata.kind = image.is_dll()
        ? BinaryKind::SharedLibrary
        : BinaryKind::Executable;

    image.metadata.architecture = get_architecture(
        image.coff_header.machine,
        pe32_plus
    );

    image.metadata.file_size = data.size();
    image.metadata.entry_point =
        opt.address_of_entry_point;
    image.metadata.image_base = opt.image_base;
    image.metadata.format_version =
        pe32_plus ? "PE32+" : "PE32";
    image.metadata.operating_system = "Windows";

    image.metadata.subsystem =
        std::to_string(opt.subsystem);

    image.metadata.is_position_independent =
        (opt.dll_characteristics & 0x0040U) != 0;

    image.metadata.detected_features.push_back(
        pe32_plus ? "PE32+" : "PE32"
    );

    if (image.is_dll()) {
        image.metadata.detected_features.push_back("DLL");
    }

    if ((opt.dll_characteristics & 0x0100U) != 0) {
        image.metadata.detected_features.push_back("NX_COMPAT");
    }

    if ((opt.dll_characteristics & 0x0040U) != 0) {
        image.metadata.detected_features.push_back("DYNAMIC_BASE");
    }

    if ((opt.dll_characteristics & 0x4000U) != 0) {
        image.metadata.detected_features.push_back("GUARD_CF");
    }

    return image;
}

} // namespace uncompile
