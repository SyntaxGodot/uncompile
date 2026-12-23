#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PELoadConfigErrorCode {
    InvalidImage,
    MissingDirectory,
    InvalidDirectory,
    InvalidDirectorySize,
    AddressTranslationFailed,
    InvalidTable,
    InvalidTableEntry,
    InvalidSecurityCookie,
    InvalidGuardTable,
    UnsupportedStructure,
    ResourceLimitExceeded
};

struct PELoadConfigError {
    PELoadConfigErrorCode code{
        PELoadConfigErrorCode::InvalidImage
    };

    std::uint64_t address{0};
    std::string message;
};

enum class PELoadConfigVersion {
    Unknown,
    WindowsXP,
    WindowsVista,
    Windows7,
    Windows8,
    Windows81,
    Windows10,
    Windows11
};

struct PELoadConfigTable {
    std::uint64_t virtual_address{0};
    std::uint64_t rva{0};
    std::uint64_t file_offset{0};

    std::uint64_t entry_count{0};
    std::uint32_t entry_size{0};

    bool present{false};
    bool file_backed{false};
    std::vector<std::uint64_t> entries;
};

struct PELoadConfigGuardMetadata {
    std::uint64_t check_function_pointer{0};
    std::uint64_t dispatch_function_pointer{0};

    std::uint64_t function_table_pointer{0};
    std::uint64_t function_table_count{0};

    std::uint64_t address_taken_iat_table_pointer{0};
    std::uint64_t address_taken_iat_table_count{0};

    std::uint64_t long_jump_table_pointer{0};
    std::uint64_t long_jump_table_count{0};

    std::uint64_t dynamic_value_relocation_table{0};
    std::uint64_t hybrid_metadata_pointer{0};

    std::uint32_t guard_flags{0};
    std::uint32_t guard_function_table_entry_size{0};

    bool control_flow_guard_enabled{false};
    bool export_suppression_enabled{false};
    bool long_jump_table_present{false};
    bool address_taken_iat_table_present{false};
    bool security_cookie_present{false};
};

struct PELoadConfigDirectory {
    std::uint32_t declared_size{0};

    PELoadConfigVersion version{
        PELoadConfigVersion::Unknown
    };

    bool is_pe32_plus{false};

    std::uint64_t security_cookie{0};
    std::uint64_t security_cookie_rva{0};

    std::uint64_t seh_table_pointer{0};
    std::uint64_t seh_table_count{0};

    std::uint64_t guard_cf_check_function_pointer{0};
    std::uint64_t guard_cf_dispatch_function_pointer{0};

    std::uint64_t guard_cf_function_table_pointer{0};
    std::uint64_t guard_cf_function_count{0};

    std::uint64_t guard_address_taken_iat_table_pointer{0};
    std::uint64_t guard_address_taken_iat_table_count{0};

    std::uint64_t guard_long_jump_table_pointer{0};
    std::uint64_t guard_long_jump_table_count{0};

    std::uint64_t guard_rf_failure_routine{0};
    std::uint64_t guard_rf_failure_routine_function_pointer{0};

    std::uint64_t dynamic_value_relocation_table{0};
    std::uint64_t chpe_metadata_pointer{0};

    std::uint64_t guard_rf_verify_stack_pointer_function_pointer{0};
    std::uint64_t hot_patch_table_offset{0};

    std::uint32_t time_date_stamp{0};
    std::uint32_t major_version{0};
    std::uint32_t minor_version{0};
    std::uint32_t global_flags_clear{0};
    std::uint32_t global_flags_set{0};
    std::uint32_t critical_section_default_timeout{0};

    std::uint32_t decommit_free_block_threshold{0};
    std::uint32_t decommit_total_free_threshold{0};

    std::uint32_t maximum_allocation_size{0};
    std::uint32_t virtual_memory_threshold{0};

    std::uint32_t process_affinity_mask{0};
    std::uint32_t process_heap_flags{0};

    std::uint16_t csd_version{0};
    std::uint16_t dependent_load_flags{0};

    std::uint32_t guard_flags{0};

    std::uint64_t edit_list{0};
    std::uint64_t security_cookie_address{0};

    PELoadConfigGuardMetadata guard_metadata;

    PELoadConfigTable seh_handlers;
    PELoadConfigTable guard_cf_functions;
    PELoadConfigTable guard_address_taken_iat_entries;
    PELoadConfigTable guard_long_jump_targets;

    std::vector<std::string> warnings;
};

struct PELoadConfigParserOptions {
    std::size_t max_table_entries{1'000'000};

    std::uint64_t max_table_size{
        64ULL * 1024ULL * 1024ULL
    };

    bool parse_seh_table{true};
    bool parse_guard_cf_table{true};
    bool parse_address_taken_iat_table{true};
    bool parse_long_jump_table{true};

    bool validate_table_addresses{true};
    bool preserve_unknown_fields{false};
};

class PELoadConfigParser {
public:
    explicit PELoadConfigParser(
        PELoadConfigParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PELoadConfigDirectory, PELoadConfigError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::uint64_t, PELoadConfigError>
    va_to_rva(
        const PEImage& image,
        std::uint64_t virtual_address
    ) const;

    [[nodiscard]]
    std::expected<std::uint64_t, PELoadConfigError>
    va_to_file_offset(
        const PEImage& image,
        std::uint64_t virtual_address,
        std::uint64_t size
    ) const;

    [[nodiscard]]
    std::expected<PELoadConfigTable, PELoadConfigError>
    parse_table(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint64_t table_va,
        std::uint64_t entry_count,
        std::uint32_t entry_size,
        bool decode_rva_entries
    ) const;

    [[nodiscard]]
    PELoadConfigVersion classify_version(
        std::uint32_t declared_size,
        bool is_pe32_plus
    ) const noexcept;

    PELoadConfigParserOptions options_;
};

} // namespace uncompile
