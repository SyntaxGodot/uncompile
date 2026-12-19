#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// Encoding detected for an extracted string.
enum class StringEncoding : std::uint8_t {
    ASCII,
    UTF8,
    UTF16LE,
    UTF16BE,
    Unknown
};

/// A string extracted from a binary file.
struct ExtractedString {
    /// Byte offset of the string in the original file.
    std::uint64_t file_offset{0};

    /// Number of bytes occupied by the original encoded string.
    std::uint64_t byte_length{0};

    /// Decoded UTF-8 representation of the string.
    std::string value;

    /// Encoding detected by the extractor.
    StringEncoding encoding{StringEncoding::Unknown};

    /// True when the string contains only printable characters.
    bool printable{true};

    /// True when the source string was terminated by a null character.
    bool null_terminated{false};
};

/// Configuration for binary string extraction.
struct StringExtractorOptions {
    /// Minimum number of decoded characters required.
    std::size_t minimum_length{4};

    /// Maximum number of decoded characters accepted.
    std::size_t maximum_length{4096};

    /// Extract single-byte ASCII strings.
    bool extract_ascii{true};

    /// Extract UTF-8 strings.
    bool extract_utf8{true};

    /// Extract little-endian UTF-16 strings.
    bool extract_utf16_le{true};

    /// Extract big-endian UTF-16 strings.
    bool extract_utf16_be{true};

    /// Keep strings containing non-printable characters.
    bool include_non_printable{false};

    /// Keep strings that are not null-terminated.
    bool include_unterminated{true};

    /// Maximum number of strings returned.
    std::size_t maximum_results{1'000'000};
};

/// Extracts human-readable strings from binary data.
class StringExtractor {
public:
    /// Construct an extractor with the supplied options.
    explicit StringExtractor(
        StringExtractorOptions options = {}
    );

    /// Extract strings from a binary byte span.
    ///
    /// The input is borrowed only for the duration of this call.
    [[nodiscard]]
    std::vector<ExtractedString> extract(
        std::span<const std::byte> data
    ) const;

    /// Return the active extraction options.
    [[nodiscard]]
    const StringExtractorOptions& options() const noexcept;

private:
    StringExtractorOptions options_;
};

/// Convert an encoding identifier into a readable name.
[[nodiscard]]
const char* to_string(StringEncoding encoding) noexcept;

} // namespace uncompile
