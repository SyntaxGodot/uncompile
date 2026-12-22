#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <string_view>

namespace uncompile {
namespace {

constexpr std::uint16_t PE_DOS_MAGIC = 0x5A4D;
constexpr std::uint32_t PE_SIGNATURE = 0x00004550;
constexpr std::uint16_t PE32_MAGIC = 0x010B;
constexpr std::uint16_t PE32_PLUS_MAGIC = 0x020B;

constexpr std::uint32_t IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002;
constexpr std::uint32_t IMAGE_FILE_DLL = 0x2000;

constexpr std::uint32_t IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
constexpr std::uint32_t IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020;

[[nodiscard]]
bool has_range(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length
) noexcept {
    return offset <= data.size()
        && length <= data.size() - offset;
}

[[nodiscard]]
std::uint16_t u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset])
        | (static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1U])
        ) << 8U)
    );
}

[[nodiscard]]
std::uint32_t u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint32_t>(
        std::to_integer<std::uint8_t>(data[offset])
        | (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 1U])
        ) << 8U)
        | (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 2U])
        ) << 16U)
        | (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 3U])
        ) << 24U)
    );
}

[[nodiscard]]
std::uint64_t u64(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint64_t>(u32(data, offset))
        | (static_cast<std::uint64_t>(u32(data, offset + 4U)) << 32U);
}

[[nodiscard]]
PEError error(
    PEErrorCode code,
    std::size_t offset,
    std::string message
) {
    return PEError{code, offset, std::move(message)};
}

[[nodiscard]]
Architecture architecture_from_machine(
    std::uint16_t machine
) noexcept {
    switch (machine) {
        case 0x014C:
            return Architecture::X86;
        case 0x8664:
            return Architecture::X86_64;
        case 0x01C0:
        case 0x01C4:
            return Architecture::ARM;
        case 0xAA64:
            return Architecture::ARM64;
        case 0x0166:
            return Architecture::MIPS;
        case 0x01F0:
            return Architecture::PowerPC;
        default:
            return Architecture::Unknown;
    }
}

[[nodiscard]]
std::string section_name(
    std::span<const std::byte> data,
    std::size_t offset
) {
    std::string name;
    name.reserve(8);

    for (std::size_t index = 0; index < 8; ++index) {
        const auto value =
            std::to_integer<std::uint8_t>(data[offset + index]);

        if (value == 0) {
            break;
        }

        name.push_back(static_cast<char>(value));
    }

    return name;
}

} // namespace

PEParser::PEParser(PEParserOptions options) noexcept
    : options_(options) {}

const PEParserOptions& PEParser::options() const noexcept {
    return options_;
}

bool PEImage::has_import_directory() const noexcept {
    return optional_header.data_directories.size() > 1U
        && optional_header.data_directories[1].present();
}

bool PEImage::has_export_directory() const noexcept {
    return !optional_header.data_directories.empty()
        && optional_header.data_directories[0].present();
}

bool PEImage::has_resource_directory() const noexcept {
    return optional_header.data_directories.size() > 2U
        && optional_header.data_directories[2].present();
}

bool PEImage::has_debug_directory() const noexcept {
    return optional_header.data_directories.size() > 6U
        && optional_header.data_directories[6].present();
}

std::expected<PEImage, PEError>
PEParser::parse(std::span<const std::byte> data) const {
    if (data.empty()) {
        return std::unexpected(error(
            PEErrorCode::EmptyInput, 0, "Input is empty"
        ));
    }

    if (!has_range(data, 0, 64)) {
        return std::unexpected(error(
            PEErrorCode::TruncatedHeader, 0,
            "DOS header is truncated"
        ));
    }

    if (u16(data, 0) != PE_DOS_MAGIC) {
        return std::unexpected(error(
            PEErrorCode::InvalidDOSSignature, 0,
            "Invalid DOS MZ signature"
        ));
    }

    const std::uint32_t pe_offset = u32(data, 0x3C);

    if (pe_offset > data.size() ||
        data.size() - pe_offset < 24U) {
        return std::unexpected(error(
            PEErrorCode::InvalidPEOffset, 0x3C,
            "PE header offset is outside the file"
        ));
    }

    const std::size_t pe = static_cast<std::size_t>(pe_offset);

    if (u32(data, pe) != PE_SIGNATURE) {
        return std::unexpected(error(
            PEErrorCode::InvalidPESignature, pe,
            "Invalid PE signature"
        ));
    }

    const std::size_t coff = pe + 4U;

    PEImage image;
    image.pe_header_offset = pe_offset;
    image.dos_header.magic = u16(data, 0);
    image.dos_header.pe_header_offset = pe_offset;

    image.file_header.machine = u16(data, coff);
    image.file_header.number_of_sections = u16(data, coff + 2U);
    image.file_header.timestamp = u32(data, coff + 4U);
    image.file_header.symbol_table_offset = u32(data, coff + 8U);
    image.file_header.number_of_symbols = u32(data, coff + 12U);
    image.file_header.optional_header_size = u16(data, coff + 16U);
    image.file_header.characteristics = u16(data, coff + 18U);

    if (image.file_header.number_of_sections == 0 ||
        image.file_header.number_of_sections > options_.maximum_sections) {
        return std::unexpected(error(
            PEErrorCode::InvalidSectionTable, coff + 2U,
            "Invalid or excessive PE section count"
        ));
    }

    const std::size_t optional_offset = coff + 20U;
    const std::size_t optional_size =
        image.file_header.optional_header_size;

    if (!has_range(data, optional_offset, optional_size) ||
        optional_size < 2U) {
        return std::unexpected(error(
            PEErrorCode::TruncatedHeader, optional_offset,
            "Optional header is truncated"
        ));
    }

    const std::uint16_t magic = u16(data, optional_offset);

    if (magic != PE32_MAGIC && magic != PE32_PLUS_MAGIC) {
        return std::unexpected(error(
            PEErrorCode::UnsupportedOptionalHeader, optional_offset,
            "Unsupported PE optional header magic"
        ));
    }

    const bool is_plus = magic == PE32_PLUS_MAGIC;
    const std::size_t minimum_optional_size = is_plus ? 112U : 96U;

    if (optional_size < minimum_optional_size) {
        return std::unexpected(error(
            PEErrorCode::InvalidOptionalHeader, optional_offset,
            "Optional header is smaller than the required fixed fields"
        ));
    }

    auto& opt = image.optional_header;
    opt.magic = magic;
    opt.is_pe32_plus = is_plus;
    opt.linker_major_version =
        std::to_integer<std::uint8_t>(data[optional_offset + 2U]);
    opt.linker_minor_version =
        std::to_integer<std::uint8_t>(data[optional_offset + 3U]);
    opt.size_of_code = u32(data, optional_offset + 4U);
    opt.size_of_initialized_data = u32(data, optional_offset + 8U);
    opt.size_of_uninitialized_data = u32(data, optional_offset + 12U);
    opt.address_of_entry_point = u32(data, optional_offset + 16U);
    opt.base_of_code = u32(data, optional_offset + 20U);

    if (is_plus) {
        opt.image_base = u64(data, optional_offset + 24U);
    } else {
        if (optional_size < 32U) {
            return std::unexpected(error(
                PEErrorCode::InvalidOptionalHeader, optional_offset,
                "PE32 optional header is truncated"
            ));
        }
        opt.image_base = u32(data, optional_offset + 28U);
    }

    const std::size_t common_offset = optional_offset + 32U;
    opt.section_alignment = u32(data, common_offset);
    opt.file_alignment = u32(data, common_offset + 4U);
    opt.operating_system_major_version = u16(data, common_offset + 8U);
    opt.operating_system_minor_version = u16(data, common_offset + 10U);
    opt.image_major_version = u16(data, common_offset + 12U);
    opt.image_minor_version = u16(data, common_offset + 14U);
    opt.subsystem_major_version = u16(data, common_offset + 16U);
    opt.subsystem_minor_version = u16(data, common_offset + 18U);
    opt.size_of_image = u32(data, common_offset + 20U);
    opt.size_of_headers = u32(data, common_offset + 24U);
    opt.checksum = u32(data, common_offset + 28U);
    opt.subsystem = u16(data, common_offset + 32U);
    opt.dll_characteristics = u16(data, common_offset + 34U);

    const std::size_t stack_offset = optional_offset + (is_plus ? 72U : 72U);

    if (is_plus) {
        opt.stack_reserve_size = u64(data, stack_offset);
        opt.stack_commit_size = u64(data, stack_offset + 8U);
        opt.heap_reserve_size = u64(data, stack_offset + 16U);
        opt.heap_commit_size = u64(data, stack_offset + 24U);
        opt.loader_flags = u32(data, stack_offset + 32U);
        opt.number_of_rva_and_sizes = u32(data, stack_offset + 36U);
    } else {
        opt.stack_reserve_size = u32(data, stack_offset);
        opt.stack_commit_size = u32(data, stack_offset + 4U);
        opt.heap_reserve_size = u32(data, stack_offset + 8U);
        opt.heap_commit_size = u32(data, stack_offset + 12U);
        opt.loader_flags = u32(data, stack_offset + 16U);
        opt.number_of_rva_and_sizes = u32(data, stack_offset + 20U);
    }

    const std::size_t directory_offset =
        optional_offset + (is_plus ? 112U : 96U);

    const std::size_t available_directory_bytes =
        optional_size - (is_plus ? 112U : 96U);

    const std::size_t directory_capacity =
        available_directory_bytes / 8U;

    const std::size_t directory_count = std::min({
        static_cast<std::size_t>(opt.number_of_rva_and_sizes),
        options_.maximum_data_directories,
        directory_capacity
    });

    opt.data_directories.reserve(directory_count);

    for (std::size_t index = 0; index < directory_count; ++index) {
        const std::size_t offset = directory_offset + index * 8U;

        opt.data_directories.push_back(PEDataDirectory{
            u32(data, offset),
            u32(data, offset + 4U)
        });
    }

    const std::size_t section_table =
        optional_offset + optional_size;

    constexpr std::size_t section_header_size = 40U;

    const std::size_t section_count =
        image.file_header.number_of_sections;

    if (section_count >
        (std::numeric_limits<std::size_t>::max() - section_table)
            / section_header_size) {
        return std::unexpected(error(
            PEErrorCode::ArithmeticOverflow, section_table,
            "Section table size calculation overflow"
        ));
    }

    const std::size_t section_table_size =
        section_count * section_header_size;

    if (!has_range(data, section_table, section_table_size)) {
        return std::unexpected(error(
            PEErrorCode::InvalidSectionTable, section_table,
            "Section table exceeds file bounds"
        ));
    }

    image.sections.reserve(section_count);

    for (std::size_t index = 0; index < section_count; ++index) {
        const std::size_t offset =
            section_table + index * section_header_size;

        PESection section;
        section.name = section_name(data, offset);
        section.virtual_size = u32(data, offset + 8U);
        section.virtual_address = u32(data, offset + 12U);
        section.raw_data_size = u32(data, offset + 16U);
        section.raw_data_offset = u32(data, offset + 20U);
        section.relocation_offset = u32(data, offset + 24U);
        section.line_number_offset = u32(data, offset + 28U);
        section.relocation_count = u16(data, offset + 32U);
        section.line_number_count = u16(data, offset + 34U);
        section.characteristics = u32(data, offset + 36U);

        if (options_.validate_section_ranges &&
            section.raw_data_size != 0U) {
            if (section.raw_data_offset > data.size() ||
                section.raw_data_size >
                    data.size() - section.raw_data_offset) {
                return std::unexpected(error(
                    PEErrorCode::InvalidSectionTable, offset + 20U,
                    "Section raw data extends beyond file bounds"
                ));
            }
        }

        image.sections.push_back(std::move(section));
    }

    const Architecture arch =
        architecture_from_machine(image.file_header.machine);

    image.metadata.format = BinaryFormat::PortableExecutable;
    image.metadata.architecture.architecture = arch;
    image.metadata.architecture.bitness =
        is_plus ? Bitness::Bits64 : Bitness::Bits32;
    image.metadata.architecture.endianness =
        BinaryEndianness::Little;
    image.metadata.architecture.machine_id =
        image.file_header.machine;
    image.metadata.architecture.name = to_string(arch);
    image.metadata.file_size = data.size();
    image.metadata.entry_point =
        opt.address_of_entry_point;
    image.metadata.image_base = opt.image_base;
    image.metadata.operating_system = "Windows";

    if ((image.file_header.characteristics &
         IMAGE_FILE_DLL) != 0U) {
        image.metadata.kind = BinaryKind::SharedLibrary;
    } else if ((image.file_header.characteristics &
                IMAGE_FILE_EXECUTABLE_IMAGE) != 0U) {
        image.metadata.kind = BinaryKind::Executable;
    }

    image.metadata.is_position_independent =
        (opt.dll_characteristics &
         IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0U;

    image.metadata.subsystem =
        opt.subsystem == 2U ? "Windows GUI" :
        opt.subsystem == 3U ? "Windows Console" :
        "Other";

    if ((opt.dll_characteristics &
         IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA) != 0U) {
        image.metadata.detected_features.emplace_back(
            "High entropy virtual addresses"
        );
    }

    return image;
}

std::expected<std::uint64_t, PEError>
PEParser::rva_to_offset(
    const PEImage& image,
    std::uint32_t rva,
    std::size_t file_size
) const noexcept {
    if (rva < image.optional_header.size_of_headers) {
        if (rva >= file_size) {
            return std::unexpected(error(
                PEErrorCode::InvalidRVA, rva,
                "Header RVA lies outside file bounds"
            ));
        }

        return static_cast<std::uint64_t>(rva);
    }

    for (const auto& section : image.sections) {
        const std::uint64_t section_start =
            section.virtual_address;

        const std::uint64_t virtual_extent =
            std::max(
                section.virtual_size,
                section.raw_data_size
            );

        const std::uint64_t requested = rva;

        if (requested < section_start ||
            requested - section_start >= virtual_extent) {
            continue;
        }

        const std::uint64_t delta =
            requested - section_start;

        if (delta >= section.raw_data_size) {
            return std::unexpected(error(
                PEErrorCode::InvalidRVA, rva,
                "RVA refers to uninitialized virtual section data"
            ));
        }

        const std::uint64_t offset =
            static_cast<std::uint64_t>(section.raw_data_offset) + delta;

        if (offset >= file_size) {
            return std::unexpected(error(
                PEErrorCode::InvalidRVA, rva,
                "Translated file offset is outside file bounds"
            ));
        }

        return offset;
    }

    return std::unexpected(error(
        PEErrorCode::InvalidRVA, rva,
        "RVA does not belong to a mapped PE section"
    ));
}

} // namespace uncompile
