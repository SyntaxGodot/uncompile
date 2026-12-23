#include "uncompile/pe_debug.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t DEBUG_DIRECTORY_INDEX = 6;
constexpr std::size_t DEBUG_DIRECTORY_ENTRY_SIZE = 28;

constexpr std::uint32_t CODEVIEW_RSDS = 0x53445352U;
constexpr std::uint32_t CODEVIEW_NB10 = 0x3031424EU;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t length,
    std::uint64_t total
) noexcept {
    return offset <= total && length <= total - offset;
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
PEDebugError make_error(
    PEDebugErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PEDebugError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

[[nodiscard]]
PEDebugType decode_debug_type(std::uint32_t value) noexcept {
    switch (value) {
        case 1: return PEDebugType::COFF;
        case 2: return PEDebugType::CodeView;
        case 3: return PEDebugType::FPO;
        case 4: return PEDebugType::Misc;
        case 5: return PEDebugType::Exception;
        case 6: return PEDebugType::Fixup;
        case 7: return PEDebugType::OMAPToSource;
        case 8: return PEDebugType::OMAPFromSource;
        case 9: return PEDebugType::Borland;
        case 10: return PEDebugType::Reserved10;
        case 11: return PEDebugType::CLSID;
        case 12: return PEDebugType::VCFeature;
        case 13: return PEDebugType::POGO;
        case 14: return PEDebugType::ILTCG;
        case 15: return PEDebugType::MPX;
        case 16: return PEDebugType::Reproducible;
        case 17: return PEDebugType::EmbeddedPortablePdb;
        case 19: return PEDebugType::PDBChecksum;
        case 20: return PEDebugType::ExtendedDLLCharacteristics;
        default: return PEDebugType::Unknown;
    }
}

} // namespace

PEDebugParser::PEDebugParser(
    PEDebugParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::vector<std::string> PEDebugDirectory::pdb_paths() const {
    std::vector<std::string> result;

    for (const auto& entry : entries) {
        if (entry.codeview.has_pdb_path()) {
            result.push_back(entry.codeview.pdb_path);
        }
    }

    return result;
}

std::expected<PECodeViewRecord, PEDebugError>
PEDebugParser::parse_codeview(
    std::span<const std::byte> debug_data,
    std::uint64_t record_rva
) const {
    if (debug_data.size() < sizeof(std::uint32_t)) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidCodeViewRecord,
            record_rva,
            "CodeView record is too small to contain a signature."
        ));
    }

    const std::uint32_t signature = read_u32(debug_data, 0);

    PECodeViewRecord result;

    std::size_t path_offset = 0;

    if (signature == CODEVIEW_RSDS) {
        constexpr std::size_t RSDS_HEADER_SIZE = 24;

        if (debug_data.size() < RSDS_HEADER_SIZE + 1) {
            return std::unexpected(make_error(
                PEDebugErrorCode::InvalidCodeViewRecord,
                record_rva,
                "RSDS record is truncated."
            ));
        }

        result.format = PECodeViewFormat::RSDS;

        result.guid.assign(
            debug_data.begin() + 4,
            debug_data.begin() + 20
        );

        result.age = read_u32(debug_data, 20);
        result.signature = signature;

        path_offset = RSDS_HEADER_SIZE;
    } else if (signature == CODEVIEW_NB10) {
        constexpr std::size_t NB10_HEADER_SIZE = 16;

        if (debug_data.size() < NB10_HEADER_SIZE + 1) {
            return std::unexpected(make_error(
                PEDebugErrorCode::InvalidCodeViewRecord,
                record_rva,
                "NB10 record is truncated."
            ));
        }

        result.format = PECodeViewFormat::NB10;

        // NB10 layout:
        // Signature (4), Offset (4), Timestamp (4), Age (4).
        result.signature = read_u32(debug_data, 4);
        result.timestamp = read_u32(debug_data, 8);
        result.age = read_u32(debug_data, 12);

        path_offset = NB10_HEADER_SIZE;
    } else {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidCodeViewRecord,
            record_rva,
            "Unrecognized CodeView signature."
        ));
    }

    const std::size_t available =
        debug_data.size() - path_offset;

    const std::size_t limit =
        std::min(available, options_.max_pdb_path_length);

    bool terminated = false;
    result.pdb_path.reserve(std::min<std::size_t>(limit, 512));

    for (std::size_t i = 0; i < limit; ++i) {
        const auto character = std::to_integer<std::uint8_t>(
            debug_data[path_offset + i]
        );

        if (character == 0) {
            terminated = true;
            break;
        }

        result.pdb_path.push_back(static_cast<char>(character));
    }

    if (!terminated) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidPdbPath,
            record_rva + path_offset,
            "PDB path is not null-terminated within the configured limit."
        ));
    }

    if (result.pdb_path.empty()) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidPdbPath,
            record_rva + path_offset,
            "CodeView record contains an empty PDB path."
        ));
    }

    return result;
}

std::expected<std::vector<std::byte>, PEDebugError>
PEDebugParser::read_debug_data(
    const PEImage& image,
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::uint32_t pointer_to_raw_data,
    std::uint32_t address_of_raw_data,
    std::uint32_t size_of_data
) const {
    if (size_of_data > options_.max_debug_data_size) {
        return std::unexpected(make_error(
            PEDebugErrorCode::ResourceLimitExceeded,
            pointer_to_raw_data,
            "Debug record exceeds the configured per-record size limit."
        ));
    }

    if (size_of_data == 0) {
        return std::vector<std::byte>{};
    }

    std::uint64_t offset = 0;
    bool resolved = false;

    // PointerToRawData is a file offset, not an RVA.
    if (pointer_to_raw_data != 0 &&
        range_fits(
            pointer_to_raw_data,
            size_of_data,
            file_data.size())) {
        offset = pointer_to_raw_data;
        resolved = true;
    }

    // Some images may have a usable RVA when the raw pointer is absent
    // or invalid. Resolve it only as a fallback.
    if (!resolved && address_of_raw_data != 0) {
        auto translated = utils.rva_to_file_offset(
            address_of_raw_data,
            size_of_data
        );

        if (translated &&
            range_fits(*translated, size_of_data, file_data.size())) {
            offset = *translated;
            resolved = true;
        }
    }

    if (!resolved) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidDebugData,
            address_of_raw_data,
            "Debug data cannot be resolved to a valid file range."
        ));
    }

    const auto begin = file_data.begin() +
        static_cast<std::ptrdiff_t>(offset);

    const auto end = begin +
        static_cast<std::ptrdiff_t>(size_of_data);

    (void)image;

    return std::vector<std::byte>(begin, end);
}

std::expected<PEDebugDirectory, PEDebugError>
PEDebugParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidImage,
            0,
            "Cannot parse debug information from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        DEBUG_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PEDebugErrorCode::MissingDebugDirectory,
            DEBUG_DIRECTORY_INDEX,
            "PE image does not contain a debug-directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            DEBUG_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 || directory.size == 0) {
        return std::unexpected(make_error(
            PEDebugErrorCode::MissingDebugDirectory,
            directory.virtual_address,
            "PE debug directory is empty."
        ));
    }

    if (directory.size % DEBUG_DIRECTORY_ENTRY_SIZE != 0) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidDirectory,
            directory.virtual_address,
            "Debug directory size is not a multiple of 28 bytes."
        ));
    }

    const std::size_t entry_count =
        directory.size / DEBUG_DIRECTORY_ENTRY_SIZE;

    if (entry_count > options_.max_entries) {
        return std::unexpected(make_error(
            PEDebugErrorCode::ResourceLimitExceeded,
            directory.virtual_address,
            "Debug directory contains too many entries."
        ));
    }

    PEUtils utils(image);

    auto directory_offset_result = utils.rva_to_file_offset(
        directory.virtual_address,
        directory.size
    );

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PEDebugErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to translate debug-directory RVA."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    if (!range_fits(
            directory_offset,
            directory.size,
            file_data.size())) {
        return std::unexpected(make_error(
            PEDebugErrorCode::InvalidDirectory,
            directory_offset,
            "Debug directory exceeds the input file."
        ));
    }

    PEDebugDirectory result;
    result.directory_rva = directory.virtual_address;
    result.directory_size = directory.size;
    result.entries.reserve(entry_count);

    std::size_t total_data_size = 0;

    for (std::size_t i = 0; i < entry_count; ++i) {
        const std::size_t offset =
            static_cast<std::size_t>(directory_offset) +
            i * DEBUG_DIRECTORY_ENTRY_SIZE;

        PEDebugEntry entry;

        entry.characteristics = read_u32(file_data, offset);
        entry.timestamp = read_u32(file_data, offset + 4);
        entry.major_version = read_u16(file_data, offset + 8);
        entry.minor_version = read_u16(file_data, offset + 10);

        entry.type = decode_debug_type(
            read_u32(file_data, offset + 12)
        );

        entry.size_of_data = read_u32(file_data, offset + 16);
        entry.address_of_raw_data = read_u32(file_data, offset + 20);
        entry.pointer_to_raw_data = read_u32(file_data, offset + 24);

        if (entry.size_of_data >
            options_.max_total_data_size -
                std::min(
                    total_data_size,
                    options_.max_total_data_size
                )) {
            return std::unexpected(make_error(
                PEDebugErrorCode::ResourceLimitExceeded,
                offset,
                "Total debug-data extraction limit exceeded."
            ));
        }

        if (options_.extract_raw_data &&
            entry.size_of_data != 0) {
            auto data_result = read_debug_data(
                image,
                utils,
                file_data,
                entry.pointer_to_raw_data,
                entry.address_of_raw_data,
                entry.size_of_data
            );

            if (!data_result) {
                if (options_.require_valid_debug_data) {
                    return std::unexpected(data_result.error());
                }
            } else {
                total_data_size += data_result->size();
                entry.data = std::move(*data_result);
            }
        }

        if (entry.type == PEDebugType::CodeView &&
            options_.decode_codeview &&
            !entry.data.empty()) {
            auto codeview_result = parse_codeview(
                entry.data,
                entry.address_of_raw_data
            );

            if (!codeview_result) {
                if (options_.require_valid_debug_data) {
                    return std::unexpected(codeview_result.error());
                }
            } else {
                entry.codeview = std::move(*codeview_result);
            }
        }

        result.entries.push_back(std::move(entry));
    }

    return result;
}

} // namespace uncompile
