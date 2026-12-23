#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEVersionInfoErrorCode {
    InvalidImage,
    InvalidResource,
    ResourceNotFound,
    InvalidHeader,
    InvalidLength,
    InvalidString,
    InvalidStringTable,
    InvalidTranslation,
    ResourceLimitExceeded,
    AddressOverflow
};

struct PEVersionInfoError {
    PEVersionInfoErrorCode code{
        PEVersionInfoErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

struct PEVersionNumber {
    std::uint16_t major{0};
    std::uint16_t minor{0};
    std::uint16_t build{0};
    std::uint16_t revision{0};

    [[nodiscard]]
    std::string to_string() const;

    [[nodiscard]]
    bool is_zero() const noexcept {
        return major == 0 &&
               minor == 0 &&
               build == 0 &&
               revision == 0;
    }
};

struct PEFixedFileInfo {
    std::uint32_t signature{0};
    std::uint32_t structure_version{0};

    PEVersionNumber file_version;
    PEVersionNumber product_version;

    std::uint32_t file_flags_mask{0};
    std::uint32_t file_flags{0};

    std::uint32_t file_os{0};
    std::uint32_t file_type{0};
    std::uint32_t file_subtype{0};

    std::uint32_t file_date_ms{0};
    std::uint32_t file_date_ls{0};

    bool present{false};
    bool signature_valid{false};
};

struct PEVersionString {
    std::string key;
    std::string value;
};

struct PEVersionStringTable {
    std::uint16_t language_id{0};
    std::uint16_t code_page{0};

    std::string table_key;
    std::vector<PEVersionString> strings;
};

struct PEVersionTranslation {
    std::uint16_t language_id{0};
    std::uint16_t code_page{0};
};

struct PEVersionInfo {
    std::uint16_t structure_length{0};
    std::uint16_t value_length{0};
    std::uint16_t type{0};

    std::string root_key;

    PEFixedFileInfo fixed_file_info;

    std::vector<PEVersionStringTable> string_tables;
    std::vector<PEVersionTranslation> translations;

    std::uint64_t resource_file_offset{0};
    std::uint64_t resource_size{0};

    bool found{false};
    bool valid{false};

    std::vector<std::string> warnings;

    [[nodiscard]]
    const std::string* find_string(
        const std::string& key,
        std::uint16_t language_id = 0,
        std::uint16_t code_page = 0
    ) const noexcept;
};

struct PEVersionInfoParserOptions {
    std::size_t max_resource_size{
        16U * 1024U * 1024U
    };

    std::size_t max_string_tables{128};
    std::size_t max_strings_per_table{256};
    std::size_t max_translations{256};

    std::size_t max_key_length{256};
    std::size_t max_string_length{65536};

    bool parse_fixed_file_info{true};
    bool parse_string_tables{true};
    bool parse_translations{true};

    bool reject_invalid_utf16{false};
};

class PEVersionInfoParser {
public:
    explicit PEVersionInfoParser(
        PEVersionInfoParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEVersionInfo, PEVersionInfoError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEVersionInfo, PEVersionInfoError> parse_resource(
        std::span<const std::byte> resource_data,
        std::uint64_t file_offset = 0
    ) const;

private:
    PEVersionInfoParserOptions options_;
};

} // namespace uncompile
