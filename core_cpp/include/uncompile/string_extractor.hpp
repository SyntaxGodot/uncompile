#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class StringEncoding : std::uint8_t {
    ASCII,
    UTF8,
    UTF16LE,
    UTF16BE
};

struct ExtractedString {
    std::string value;
    StringEncoding encoding{StringEncoding::ASCII};

    // Offset of the first encoded byte in the input binary.
    std::size_t offset{0};

    // Number of encoded bytes, excluding the terminator.
    std::size_t byte_length{0};

    [[nodiscard]] bool empty() const noexcept {
        return value.empty();
    }
};

enum class StringExtractionErrorCode : std::uint8_t {
    InvalidInput,
    InvalidOptions,
    ExtractionLimitExceeded
};

struct StringExtractionError {
    StringExtractionErrorCode code{
        StringExtractionErrorCode::InvalidInput
    };

    std::size_t offset{0};
    std::string message;
};

struct StringExtractorOptions {
    std::size_t minimum_string_length{4};
    std::size_t maximum_string_length{4096};
    std::size_t maximum_strings{100000};

    bool extract_ascii{true};
    bool extract_utf8{true};
    bool extract_utf16le{true};
    bool extract_utf16be{true};

    bool include_ascii_only_utf8{false};

    // Stop decoding at a null terminator. When false, null bytes
    // terminate individual candidate strings but are not included.
    bool stop_at_null_terminator{true};

    // Remove duplicate results with identical encoding, offset,
    // and decoded value.
    bool deduplicate_overlapping{true};
};

class StringExtractor {
public:
    explicit StringExtractor(
        StringExtractorOptions options = {}
    );

    [[nodiscard]]
    const StringExtractorOptions& options() const noexcept;

    [[nodiscard]]
    std::expected<std::vector<ExtractedString>, StringExtractionError>
    extract(std::span<const std::byte> data) const;

private:
    StringExtractorOptions options_;
};

[[nodiscard]]
const char* to_string(StringEncoding encoding) noexcept;

[[nodiscard]]
const char* to_string(
    StringExtractionErrorCode code
) noexcept;

} // namespace uncompile
