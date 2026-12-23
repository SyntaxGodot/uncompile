#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PECLRErrorCode {
    InvalidImage,
    MissingDirectory,
    InvalidDirectory,
    InvalidHeader,
    InvalidMetadata,
    InvalidMetadataRoot,
    InvalidMetadataStream,
    InvalidEntryPoint,
    InvalidStrongNameSignature,
    AddressTranslationFailed,
    ResourceLimitExceeded,
    UnsupportedMetadataVersion
};

struct PECLRError {
    PECLRErrorCode code{
        PECLRErrorCode::InvalidImage
    };

    std::uint64_t address{0};
    std::string message;
};

enum class PECLRMetadataStreamKind {
    Unknown,
    Tables,
    TablesCompressed,
    Strings,
    UserStrings,
    Blob,
    Guid,
    Pdb,
    Jtd
};

enum class PECLREntryPointKind {
    None,
    ManagedToken,
    NativeRVA
};

struct PECLRMetadataStream {
    std::string name;

    PECLRMetadataStreamKind kind{
        PECLRMetadataStreamKind::Unknown
    };

    std::uint32_t offset{0};
    std::uint32_t size{0};

    std::uint64_t file_offset{0};

    bool valid{false};
};

struct PECLRMetadataRoot {
    std::uint32_t signature{0};
    std::uint16_t major_version{0};
    std::uint16_t minor_version{0};

    std::uint32_t reserved{0};
    std::uint32_t version_length{0};

    std::string version_string;

    std::uint16_t flags{0};
    std::uint16_t stream_count{0};

    std::uint64_t file_offset{0};
    std::uint32_t total_size{0};

    bool valid{false};

    std::vector<PECLRMetadataStream> streams;
};

struct PECLRStrongNameSignature {
    std::uint32_t rva{0};
    std::uint32_t size{0};

    std::uint64_t file_offset{0};

    bool present{false};
    bool file_backed{false};
};

struct PECLRManagedResources {
    std::uint32_t rva{0};
    std::uint32_t size{0};

    std::uint64_t file_offset{0};

    bool present{false};
    bool file_backed{false};
};

struct PECLRHeader {
    std::uint32_t cb{0};

    std::uint16_t major_runtime_version{0};
    std::uint16_t minor_runtime_version{0};

    std::uint32_t metadata_rva{0};
    std::uint32_t metadata_size{0};

    std::uint32_t flags{0};
    std::uint32_t entry_point_token_or_rva{0};

    PECLRManagedResources resources;
    PECLRStrongNameSignature strong_name_signature;

    std::uint32_t code_manager_table_rva{0};
    std::uint32_t code_manager_table_size{0};

    std::uint32_t vtable_fixups_rva{0};
    std::uint32_t vtable_fixups_size{0};

    std::uint32_t export_address_table_jumps_rva{0};
    std::uint32_t export_address_table_jumps_size{0};

    std::uint32_t managed_native_header_rva{0};
    std::uint32_t managed_native_header_size{0};

    PECLREntryPointKind entry_point_kind{
        PECLREntryPointKind::None
    };

    bool il_only{false};
    bool requires_32bit{false};
    bool prefers_32bit{false};
    bool strong_name_signed{false};
    bool native_entry_point{false};

    bool valid{false};
};

struct PECLRAssembly {
    PECLRHeader header;
    PECLRMetadataRoot metadata;

    std::uint32_t clr_directory_rva{0};
    std::uint32_t clr_directory_size{0};

    std::uint64_t clr_header_file_offset{0};

    bool managed{false};
    bool metadata_valid{false};

    std::vector<std::string> warnings;
};

struct PECLRParserOptions {
    std::uint32_t max_metadata_size{
        256U * 1024U * 1024U
    };

    std::size_t max_streams{64};

    std::size_t max_version_string_size{1024};

    bool parse_metadata{true};
    bool parse_streams{true};
    bool validate_stream_ranges{true};
    bool extract_stream_names{true};

    bool validate_strong_name_signature{true};
};

class PECLRParser {
public:
    explicit PECLRParser(
        PECLRParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PECLRAssembly, PECLRError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::uint64_t, PECLRError>
    rva_to_file_offset(
        const PEImage& image,
        std::uint64_t rva,
        std::uint64_t size
    ) const;

    [[nodiscard]]
    std::expected<PECLRMetadataRoot, PECLRError>
    parse_metadata_root(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint32_t metadata_rva,
        std::uint32_t metadata_size
    ) const;

    [[nodiscard]]
    PECLRMetadataStreamKind classify_stream(
        const std::string& name
    ) const noexcept;

    PECLRParserOptions options_;
};

} // namespace uncompile
