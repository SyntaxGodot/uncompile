#pragma once

#include "uncompile/pe_parser.hpp"
#include "uncompile/pe_utils.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEDebugErrorCode {
    InvalidImage,
    MissingDebugDirectory,
    InvalidDirectory,
    InvalidDebugEntry,
    InvalidCodeViewRecord,
    InvalidPdbPath,
    InvalidDebugData,
    AddressTranslationFailed,
    ResourceLimitExceeded,
    UnsupportedFormat
};

struct PEDebugError {
    PEDebugErrorCode code{
        PEDebugErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

/// IMAGE_DEBUG_TYPE values defined by the PE specification.
enum class PEDebugType : std::uint32_t {
    Unknown = 0,
    COFF = 1,
    CodeView = 2,
    FPO = 3,
    Misc = 4,
    Exception = 5,
    Fixup = 6,
    OMAPToSource = 7,
    OMAPFromSource = 8,
    Borland = 9,
    Reserved10 = 10,
    CLSID = 11,
    VCFeature = 12,
    POGO = 13,
    ILTCG = 14,
    MPX = 15,
    Reproducible = 16,
    EmbeddedPortablePdb = 17,
    PDBChecksum = 19,
    ExtendedDLLCharacteristics = 20
};

/// CodeView record signature.
enum class PECodeViewFormat {
    Unknown,
    NB10,
    RSDS
};

/// Represents the CodeView RSDS or NB10 record.
struct PECodeViewRecord {
    PECodeViewFormat format{PECodeViewFormat::Unknown};

    /// PDB path stored in the debug record.
    std::string pdb_path;

    /// RSDS GUID, represented as its raw 16-byte sequence.
    std::vector<std::byte> guid;

    /// NB10 signature or RSDS age.
    std::uint32_t signature{0};

    /// PDB age.
    std::uint32_t age{0};

    /// NB10 timestamp.
    std::uint32_t timestamp{0};

    [[nodiscard]]
    bool has_pdb_path() const noexcept {
        return !pdb_path.empty();
    }

    [[nodiscard]]
    bool is_rsds() const noexcept {
        return format == PECodeViewFormat::RSDS;
    }

    [[nodiscard]]
    bool is_nb10() const noexcept {
        return format == PECodeViewFormat::NB10;
    }
};

/// Represents one PE debug-directory entry.
struct PEDebugEntry {
    std::uint32_t characteristics{0};

    std::uint32_t timestamp{0};

    std::uint16_t major_version{0};

    std::uint16_t minor_version{0};

    PEDebugType type{PEDebugType::Unknown};

    std::uint32_t size_of_data{0};

    std::uint32_t address_of_raw_data{0};

    std::uint32_t pointer_to_raw_data{0};

    /// Decoded CodeView information, when applicable.
    PECodeViewRecord codeview;

    /// Raw debug data for formats without a dedicated decoder.
    std::vector<std::byte> data;

    [[nodiscard]]
    bool is_codeview() const noexcept {
        return type == PEDebugType::CodeView;
    }

    [[nodiscard]]
    bool has_raw_data() const noexcept {
        return !data.empty();
    }

    [[nodiscard]]
    bool has_pdb_reference() const noexcept {
        return codeview.has_pdb_path();
    }
};

/// Parser resource and validation limits.
struct PEDebugParserOptions {
    std::size_t max_entries{4096};

    std::size_t max_debug_data_size{64 * 1024 * 1024};

    std::size_t max_total_data_size{128 * 1024 * 1024};

    std::size_t max_pdb_path_length{32768};

    bool extract_raw_data{true};

    bool decode_codeview{true};

    bool require_valid_debug_data{true};
};

/// Complete PE debug-directory information.
struct PEDebugDirectory {
    std::vector<PEDebugEntry> entries;

    std::uint64_t directory_rva{0};

    std::uint64_t directory_size{0};

    [[nodiscard]]
    std::size_t entry_count() const noexcept {
        return entries.size();
    }

    [[nodiscard]]
    bool empty() const noexcept {
        return entries.empty();
    }

    [[nodiscard]]
    std::vector<std::string> pdb_paths() const;
};

/// Parses the PE Debug Directory and recognized debug records.
class PEDebugParser {
public:
    explicit PEDebugParser(
        PEDebugParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEDebugDirectory, PEDebugError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<PECodeViewRecord, PEDebugError>
    parse_codeview(
        std::span<const std::byte> debug_data,
        std::uint64_t record_rva
    ) const;

    [[nodiscard]]
    std::expected<std::vector<std::byte>, PEDebugError>
    read_debug_data(
        const PEImage& image,
        const PEUtils& utils,
        std::span<const std::byte> file_data,
        std::uint32_t pointer_to_raw_data,
        std::uint32_t address_of_raw_data,
        std::uint32_t size_of_data
    ) const;

    PEDebugParserOptions options_;
};

} // namespace uncompile
