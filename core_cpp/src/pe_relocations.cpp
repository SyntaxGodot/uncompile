#include "uncompile/pe_relocations.hpp"

#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t RELOCATION_DIRECTORY_INDEX = 5;
constexpr std::size_t RELOCATION_BLOCK_HEADER_SIZE = 8;

constexpr std::uint16_t RELOCATION_TYPE_SHIFT = 12;
constexpr std::uint16_t RELOCATION_OFFSET_MASK = 0x0FFF;

constexpr std::uint16_t MACHINE_I386 = 0x014C;
constexpr std::uint16_t MACHINE_R3000 = 0x0162;
constexpr std::uint16_t MACHINE_R4000 = 0x0166;
constexpr std::uint16_t MACHINE_R10000 = 0x0168;
constexpr std::uint16_t MACHINE_ALPHA = 0x0184;
constexpr std::uint16_t MACHINE_POWERPC = 0x01F0;
constexpr std::uint16_t MACHINE_POWERPCFP = 0x01F1;
constexpr std::uint16_t MACHINE_IA64 = 0x0200;
constexpr std::uint16_t MACHINE_ARM = 0x01C0;
constexpr std::uint16_t MACHINE_ARMNT = 0x01C4;
constexpr std::uint16_t MACHINE_ARM64 = 0xAA64;
constexpr std::uint16_t MACHINE_AMD64 = 0x8664;
constexpr std::uint16_t MACHINE_RISCV32 = 0x5032;
constexpr std::uint16_t MACHINE_RISCV64 = 0x5064;
constexpr std::uint16_t MACHINE_RISCV128 = 0x5128;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

[[nodiscard]]
std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8)
    );
}

[[nodiscard]]
std::uint32_t read_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint32_t value = 0;

    for (std::size_t i = 0; i < 4; ++i) {
        value |=
            static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(data[offset + i])
            ) << (i * 8);
    }

    return value;
}

[[nodiscard]]
PERelocationError make_error(
    PERelocationErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PERelocationError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

[[nodiscard]]
std::uint16_t machine_type(const PEImage& image) noexcept {
    return image.coff_header.machine;
}

[[nodiscard]]
std::uint8_t relocation_width(
    std::uint8_t type,
    const PEImage& image
) noexcept {
    const auto machine = machine_type(image);

    if (type == 0) {
        return 0;
    }

    if (type == 10) {
        return 8;
    }

    if (type == 3) {
        return 4;
    }

    if (type == 1 || type == 2 || type == 4) {
        return 2;
    }

    if ((machine == MACHINE_ARM ||
         machine == MACHINE_ARMNT) &&
        (type == 5 || type == 7)) {
        return 4;
    }

    if ((machine == MACHINE_RISCV32 ||
         machine == MACHINE_RISCV64 ||
         machine == MACHINE_RISCV128) &&
        (type == 5 || type == 7 || type == 8)) {
        return 4;
    }

    if ((machine == MACHINE_R3000 ||
         machine == MACHINE_R4000 ||
         machine == MACHINE_R10000) &&
        type == 5) {
        return 4;
    }

    return 0;
}

[[nodiscard]]
PERelocationType decode_relocation_type(
    std::uint8_t type,
    const PEImage& image
) noexcept {
    const auto machine = machine_type(image);

    switch (type) {
        case 0:
            return PERelocationType::Absolute;

        case 1:
            return PERelocationType::High;

        case 2:
            return PERelocationType::Low;

        case 3:
            return PERelocationType::HighLow;

        case 4:
            return PERelocationType::HighAdj;

        case 5:
            if (machine == MACHINE_ARM ||
                machine == MACHINE_ARMNT) {
                return PERelocationType::ArmMov32;
            }

            if (machine == MACHINE_RISCV32 ||
                machine == MACHINE_RISCV64 ||
                machine == MACHINE_RISCV128) {
                return PERelocationType::RiscVHigh20;
            }

            if (machine == MACHINE_R3000 ||
                machine == MACHINE_R4000 ||
                machine == MACHINE_R10000) {
                return PERelocationType::MipsJmpAddr;
            }

            return PERelocationType::Reserved;

        case 7:
            if (machine == MACHINE_ARM ||
                machine == MACHINE_ARMNT) {
                return PERelocationType::ThumbMov32;
            }

            if (machine == MACHINE_RISCV32 ||
                machine == MACHINE_RISCV64 ||
                machine == MACHINE_RISCV128) {
                return PERelocationType::RiscVLow12I;
            }

            return PERelocationType::Reserved;

        case 8:
            if (machine == MACHINE_RISCV32 ||
                machine == MACHINE_RISCV64 ||
                machine == MACHINE_RISCV128) {
                return PERelocationType::RiscVLow12S;
            }

            return PERelocationType::Reserved;

        case 9:
            if (machine == MACHINE_R3000 ||
                machine == MACHINE_R4000 ||
                machine == MACHINE_R10000) {
                return PERelocationType::MipsJmpAddr16;
            }

            return PERelocationType::Reserved;

        case 10:
            return PERelocationType::Dir64;

        default:
            return PERelocationType::Reserved;
    }
}

[[nodiscard]]
bool architecture_supports_common_relocations(
    const PEImage& image
) noexcept {
    const auto machine = machine_type(image);

    return machine == MACHINE_I386 ||
           machine == MACHINE_AMD64 ||
           machine == MACHINE_IA64 ||
           machine == MACHINE_ARM64 ||
           machine == MACHINE_POWERPC ||
           machine == MACHINE_POWERPCFP ||
           machine == MACHINE_ALPHA;
}

} // namespace

PERelocationParser::PERelocationParser(
    PERelocationParserOptions options
) noexcept
    : options_(std::move(options)) {
}

bool PERelocationParser::is_supported_type(
    std::uint8_t type,
    const PEImage& image
) const noexcept {
    const auto machine = machine_type(image);

    if (type == 0 || type == 10) {
        return true;
    }

    if (machine == MACHINE_I386 ||
        machine == MACHINE_AMD64 ||
        machine == MACHINE_IA64 ||
        machine == MACHINE_ARM64 ||
        machine == MACHINE_POWERPC ||
        machine == MACHINE_POWERPCFP ||
        machine == MACHINE_ALPHA) {
        return type >= 1 && type <= 4;
    }

    if (machine == MACHINE_ARM ||
        machine == MACHINE_ARMNT) {
        return type == 1 || type == 2 ||
               type == 3 || type == 4 ||
               type == 5 || type == 7;
    }

    if (machine == MACHINE_R3000 ||
        machine == MACHINE_R4000 ||
        machine == MACHINE_R10000) {
        return type == 1 || type == 2 ||
               type == 3 || type == 4 ||
               type == 5 || type == 9;
    }

    if (machine == MACHINE_RISCV32 ||
        machine == MACHINE_RISCV64 ||
        machine == MACHINE_RISCV128) {
        return type == 1 || type == 2 ||
               type == 3 || type == 4 ||
               type == 5 || type == 7 ||
               type == 8;
    }

    return false;
}

std::expected<PERelocationBlock, PERelocationError>
PERelocationParser::parse_block(
    const PEImage& image,
    std::span<const std::byte> file_data,
    std::uint64_t block_offset,
    std::uint64_t remaining_size,
    std::size_t remaining_entry_budget
) const {
    if (remaining_size < RELOCATION_BLOCK_HEADER_SIZE ||
        !range_fits(
            block_offset,
            RELOCATION_BLOCK_HEADER_SIZE,
            file_data.size())) {
        return std::unexpected(make_error(
            PERelocationErrorCode::InvalidBlock,
            block_offset,
            "Relocation block header is truncated."
        ));
    }

    const std::size_t offset =
        static_cast<std::size_t>(block_offset);

    PERelocationBlock block;

    block.page_rva = read_u32(file_data, offset);
    block.block_size = read_u32(file_data, offset + 4);

    if (block.block_size < RELOCATION_BLOCK_HEADER_SIZE) {
        return std::unexpected(make_error(
            PERelocationErrorCode::InvalidBlockSize,
            block_offset,
            "Relocation block is smaller than its header."
        ));
    }

    if ((block.block_size - RELOCATION_BLOCK_HEADER_SIZE) % 2 != 0) {
        return std::unexpected(make_error(
            PERelocationErrorCode::InvalidBlockSize,
            block_offset,
            "Relocation block payload is not aligned to 16-bit entries."
        ));
    }

    if (block.block_size > remaining_size ||
        !range_fits(
            block_offset,
            block.block_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PERelocationErrorCode::InvalidBlockSize,
            block_offset,
            "Relocation block extends beyond its directory."
        ));
    }

    const std::size_t raw_entry_count =
        (block.block_size - RELOCATION_BLOCK_HEADER_SIZE) / 2;

    if (raw_entry_count > remaining_entry_budget) {
        return std::unexpected(make_error(
            PERelocationErrorCode::ResourceLimitExceeded,
            block_offset,
            "Relocation entry limit exceeded."
        ));
    }

    block.entries.reserve(std::min<std::size_t>(
        raw_entry_count,
        4096
    ));

    for (std::size_t i = 0; i < raw_entry_count; ++i) {
        const std::size_t entry_offset =
            offset + RELOCATION_BLOCK_HEADER_SIZE + i * 2;

        const std::uint16_t raw_entry =
            read_u16(file_data, entry_offset);

        const std::uint8_t type = static_cast<std::uint8_t>(
            raw_entry >> RELOCATION_TYPE_SHIFT
        );

        const std::uint16_t page_offset =
            raw_entry & RELOCATION_OFFSET_MASK;

        if (type == 0 && !options_.include_absolute_entries) {
            continue;
        }

        if (!is_supported_type(type, image)) {
            if (options_.reject_unknown_types) {
                return std::unexpected(make_error(
                    PERelocationErrorCode::UnsupportedRelocationType,
                    entry_offset,
                    "Unsupported relocation type for this PE architecture."
                ));
            }
        }

        if (block.page_rva >
            std::numeric_limits<std::uint32_t>::max() - page_offset) {
            return std::unexpected(make_error(
                PERelocationErrorCode::AddressOverflow,
                entry_offset,
                "Relocation target RVA overflows 32-bit address space."
            ));
        }

        const std::uint32_t target_rva =
            block.page_rva + page_offset;

        PERelocationEntry entry;

        entry.raw_type = type;
        entry.type = decode_relocation_type(type, image);
        entry.offset = page_offset;
        entry.target_rva = target_rva;

        if (type == 4 && options_.parse_highadj_pairs) {
            if (i + 1 >= raw_entry_count) {
                return std::unexpected(make_error(
                    PERelocationErrorCode::InvalidHighAdjPair,
                    entry_offset,
                    "HIGHADJ relocation is missing its paired adjustment entry."
                ));
            }

            const std::size_t pair_offset = entry_offset + 2;

            entry.has_highadj_pair = true;
            entry.highadj_pair = read_u16(file_data, pair_offset);

            // The following 16-bit value is signed adjustment data,
            // not an independent relocation entry.
            ++i;
        }

        if (options_.validate_target_rvas && type != 0) {
            const std::uint8_t width =
                relocation_width(type, image);

            if (width != 0) {
                PEUtils utils(image);

                if (!utils.is_valid_rva_range(target_rva, width)) {
                    return std::unexpected(make_error(
                        PERelocationErrorCode::InvalidTargetRva,
                        target_rva,
                        "Relocation target does not reference a valid PE image range."
                    ));
                }
            }
        }

        block.entries.push_back(std::move(entry));
    }

    return block;
}

std::expected<PERelocationTable, PERelocationError>
PERelocationParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PERelocationErrorCode::InvalidImage,
            0,
            "Cannot parse relocations from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        RELOCATION_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PERelocationErrorCode::MissingRelocationDirectory,
            RELOCATION_DIRECTORY_INDEX,
            "PE image does not contain a base-relocation directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            RELOCATION_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 || directory.size == 0) {
        return std::unexpected(make_error(
            PERelocationErrorCode::MissingRelocationDirectory,
            directory.virtual_address,
            "PE base-relocation directory is empty."
        ));
    }

    PEUtils utils(image);

    auto directory_offset_result = utils.rva_to_file_offset(
        directory.virtual_address,
        directory.size
    );

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PERelocationErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to translate base-relocation directory RVA."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    if (!range_fits(
            directory_offset,
            directory.size,
            file_data.size())) {
        return std::unexpected(make_error(
            PERelocationErrorCode::InvalidDirectory,
            directory_offset,
            "Base-relocation directory exceeds the input file."
        ));
    }

    if (!architecture_supports_common_relocations(image) &&
        options_.reject_unknown_types) {
        // Architecture-specific entries are still checked individually.
        // This is deliberately not a blanket rejection.
    }

    PERelocationTable result;
    result.directory_rva = directory.virtual_address;
    result.directory_size = directory.size;

    std::uint64_t consumed = 0;

    while (consumed < directory.size) {
        if (result.blocks.size() >= options_.max_blocks) {
            return std::unexpected(make_error(
                PERelocationErrorCode::ResourceLimitExceeded,
                directory_offset + consumed,
                "Maximum relocation block count exceeded."
            ));
        }

        const std::size_t remaining_entry_budget =
            options_.max_entries -
            std::min(
                result.total_entries,
                options_.max_entries
            );

        auto block_result = parse_block(
            image,
            file_data,
            directory_offset + consumed,
            directory.size - consumed,
            remaining_entry_budget
        );

        if (!block_result) {
            return std::unexpected(block_result.error());
        }

        const std::uint32_t block_size =
            block_result->block_size;

        if (block_size == 0) {
            return std::unexpected(make_error(
                PERelocationErrorCode::InvalidBlockSize,
                directory_offset + consumed,
                "Relocation block has zero size."
            ));
        }

        result.total_entries += block_result->entry_count();

        result.blocks.push_back(std::move(*block_result));

        consumed += block_size;
    }

    return result;
}

} // namespace uncompile
