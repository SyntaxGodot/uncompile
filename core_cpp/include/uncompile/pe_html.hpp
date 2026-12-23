#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEHtmlEncoding {
    Unknown,
    UTF8,
    UTF8WithBOM,
    UTF16LE,
    UTF16BE,
    ASCII,
    Binary
};

enum class PEHtmlErrorCode {
    InvalidImage,
    ResourceDirectoryMissing,
    TruncatedData,
    InvalidEncoding,
    InvalidDocument,
    ResourceLimitExceeded,
    DataOutOfBounds
};

struct PEHtmlError {
    PEHtmlErrorCode code{PEHtmlErrorCode::InvalidImage};
    std::uint64_t file_offset{0};
    std::string message;
};

struct PEHtmlInfo {
    PEHtmlEncoding encoding{PEHtmlEncoding::Unknown};

    std::size_t resource_size{0};
    std::size_t document_size{0};

    bool has_bom{false};
    bool has_html_element{false};
    bool has_doctype{false};
    bool appears_to_be_html{false};

    bool valid_encoding{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEHtmlResource {
    std::uint16_t resource_id{0};
    std::uint16_t language_id{0};

    PEHtmlInfo html;

    std::vector<std::byte> raw_data;

    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEHtmlSummary {
    std::vector<PEHtmlResource> documents;

    std::size_t document_count{0};
    std::size_t valid_document_count{0};
    std::size_t invalid_document_count{0};

    bool directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEHtmlParserOptions {
    std::size_t max_documents{4096};
    std::size_t max_resource_size{32U * 1024U * 1024U};
    std::size_t max_total_size{256U * 1024U * 1024U};

    bool include_raw_data{true};
    bool include_invalid_documents{true};

    bool require_valid_encoding{false};
    bool require_html_marker{false};
};

class PEHtmlParser {
public:
    explicit PEHtmlParser(PEHtmlParserOptions options = {}) noexcept;

    [[nodiscard]]
    std::expected<PEHtmlSummary, PEHtmlError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEHtmlResource, PEHtmlError> parse_html_data(
        std::span<const std::byte> html_data,
        std::uint16_t resource_id = 0,
        std::uint16_t language_id = 0
    ) const;

private:
    PEHtmlParserOptions options_;
};

} // namespace uncompile
