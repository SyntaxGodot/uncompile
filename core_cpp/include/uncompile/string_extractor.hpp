#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// Character encoding detected for an extracted binary string.
enum class StringEncoding : std::uint8_t {
    ASCII,
    UTF8,
    UTF16LE,
    UTF16BE
};

/// Error categories for binary string extraction.
enum class StringExtractionErrorCode : std::uint8_t {
    EmptyInput,
    InvalidOptions,
    InputTooLarge,
    ExtractionLimitExceeded,
    UnsupportedEncoding
};

/// Structured extraction error.
struct StringExtractionError {
    StringExtractionErrorCode code{
        StringExtractionErrorCode::InvalidOptions
    };

    std::size_t offset{0};

    std::string message;
};

/// One extracted string and its original file location.
struct ExtractedString {
    std::string value;

    std::uint64_t offset{0};

    std::uint64_t byte_length{0};

    StringEncoding encoding{StringEncoding::ASCII};

    [[nodiscard]]
    bool is_ascii() const noexcept {
        return encoding == StringEncoding::ASCII;
    }

    [[nodiscard]]
    bool is_utf16() const noexcept {
        return encoding == StringEncoding::UTF16LE ||
               encoding == StringEncoding::UTF16BE;
    }
};

/// Controls extraction behavior and resource limits.
struct StringExtractorOptions {
    std::size_t minimum_length{4};

    std::size_t maximum_string_length{1024 * 1024};

    std::size_t maximum_input_size{512U * 1024U * 1024U};

    std::size_t maximum_results{1000000};

    bool extract_ascii{true};

    bool extract_utf8{true};

    bool extract_utf16le{true};

    bool extract_utf16be{true};

    bool include_ascii_only_utf8{false};

    bool stop_at_null_terminator{true};

    bool deduplicate_overlapping{true};
};

/// Extracts printable strings from binary data.
class StringExtractor {
public:
    explicit StringExtractor(
        StringExtractorOptions options = {}
    ) noexcept;

    /// Extract strings from an in-memory binary.
    [[nodiscard]]
    std::expected<std::vector<ExtractedString>, StringExtractionError>
    extract(std::span<const std::byte> data) const;

    /// Extract only ASCII-compatible printable strings.
    [[nodiscard]]
    std::expected<std::vector<ExtractedString>, StringExtractionError>
    extract_ascii(std::span<const std::byte> data) const;

    /// Extract UTF-16LE strings.
    [[nodiscard]]
    std::expected<std::vector<ExtractedString>, StringExtractionError>
    extract_utf16le(std::span<const std::byte> data) const;

    /// Extract UTF-16BE strings.
    [[nodiscard]]
    std::expected<std::vector<ExtractedString>, StringExtractionError>
    extract_utf16be(std::span<const std::byte> data) const;

    [[nodiscard]]
    const StringExtractorOptions& options() const noexcept;

private:
    StringExtractorOptions options_;
};

/// Human-readable encoding name.
[[nodiscard]]
const char* to_string(StringEncoding encoding) noexcept;

} // namespace uncompile
