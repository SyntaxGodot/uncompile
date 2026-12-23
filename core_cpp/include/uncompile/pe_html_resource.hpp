#pragma once

#include "uncompile/pe_image.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PEHtmlResourceEncoding : std::uint8_t {
    Unknown,
    ASCII,
    UTF8,
    UTF8BOM,
    UTF16LE,
    UTF16BE
};

enum class PEHtmlResourceErrorCode : std::uint8_t {
    InvalidData,
    EmptyResource,
    ResourceLimitExceeded,
    InvalidEncoding,
    InvalidHtml,
    ResourceDirectoryMissing,
    ResourceNotFound,
    UnsupportedResource
};

struct PEHtmlResourceError {
    PEHtmlResourceErrorCode code{
        PEHtmlResourceErrorCode::InvalidData
    };

    std::size_t offset{0};
    std::string message;
};

struct PEHtmlResourceInfo {
    PEHtmlResourceEncoding encoding{
        PEHtmlResourceEncoding::Unknown
    };

    std::size_t resource_size{0};
    std::size_t inspected_size{0};

    bool has_bom{false};
    bool encoding_valid{false};
    bool looks_like_html{false};
    bool has_doctype{false};
    bool has_html_element{false};
    bool has_head_element{false};
    bool has_body_element{false};
    bool has_script_element{false};
    bool has_style_element{false};

    bool inspection_truncated{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEHtmlResource {
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    PEHtmlResourceInfo info;

    std::vector<std::byte> raw_data;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEHtmlResourceSummary {
    std::vector<PEHtmlResource> resources;

    std::size_t resource_count{0};
    std::size_t valid_count{0};
    std::size_t invalid_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEHtmlResourceParserOptions {
    std::size_t max_resources{4096};
    std::size_t max_resource_size{32 * 1024 * 1024};
    std::size_t max_inspection_size{2 * 1024 * 1024};

    bool include_raw_data{false};
    bool include_invalid_resources{true};

    bool detect_utf16{true};
    bool validate_utf8{true};
    bool require_html_structure{false};
};

class PEHtmlResourceParser {
public:
    explicit PEHtmlResourceParser(
        PEHtmlResourceParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEHtmlResourceSummary, PEHtmlResourceError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEHtmlResource, PEHtmlResourceError>
    parse_resource_data(
        std::span<const std::byte> resource_data,
        std::uint32_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

    [[nodiscard]]
    const PEHtmlResourceParserOptions& options() const noexcept {
        return options_;
    }

private:
    PEHtmlResourceParserOptions options_;
};

} // namespace uncompile
