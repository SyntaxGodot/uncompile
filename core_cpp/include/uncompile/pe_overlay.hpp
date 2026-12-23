#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEOverlayErrorCode {
    InvalidImage,
    InvalidSectionRange,
    InvalidCertificateDirectory,
    InvalidOverlayRange,
    ResourceLimitExceeded,
    AddressOverflow
};

struct PEOverlayError {
    PEOverlayErrorCode code{
        PEOverlayErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

enum class PEFileRegionKind {
    DOSHeader,
    PEHeaders,
    SectionData,
    CertificateTable,
    Overlay,
    Gap,
    Unknown
};

struct PEFileRegion {
    PEFileRegionKind kind{
        PEFileRegionKind::Unknown
    };

    std::uint64_t offset{0};
    std::uint64_t size{0};
    std::string name;

    [[nodiscard]]
    std::uint64_t end_offset() const noexcept {
        return offset + size;
    }

    [[nodiscard]]
    bool contains(std::uint64_t file_offset) const noexcept {
        return file_offset >= offset &&
               file_offset - offset < size;
    }

    [[nodiscard]]
    bool is_empty() const noexcept {
        return size == 0;
    }
};

struct PEOverlayCertificateTable {
    std::uint32_t file_offset{0};
    std::uint32_t size{0};

    bool present{false};
    bool valid{false};
    bool overlaps_section_data{false};

    [[nodiscard]]
    std::uint64_t end_offset() const noexcept {
        return static_cast<std::uint64_t>(file_offset) + size;
    }
};

struct PEOverlayInfo {
    std::uint64_t file_size{0};

    std::uint64_t headers_end{0};
    std::uint64_t section_data_end{0};
    std::uint64_t image_data_end{0};

    std::uint64_t overlay_offset{0};
    std::uint64_t overlay_size{0};

    PEOverlayCertificateTable certificate_table;

    bool has_overlay{false};
    bool has_certificate_table{false};
    bool overlay_contains_certificate{false};
    bool has_gaps{false};
    bool valid{false};

    std::vector<PEFileRegion> regions;
    std::vector<std::string> warnings;
};

struct PEOverlayParserOptions {
    std::uint64_t max_file_size{
        4ULL * 1024ULL * 1024ULL * 1024ULL
    };

    std::size_t max_regions{4096};

    bool include_headers{true};
    bool include_section_data{true};
    bool include_certificate_table{true};
    bool include_overlay{true};
    bool include_gaps{true};

    bool validate_section_ranges{true};
    bool validate_certificate_table{true};
    bool detect_overlapping_sections{true};
};

class PEOverlayParser {
public:
    explicit PEOverlayParser(
        PEOverlayParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEOverlayInfo, PEOverlayError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::uint64_t, PEOverlayError>
    calculate_headers_end(
        const PEImage& image,
        std::uint64_t file_size
    ) const;

    [[nodiscard]]
    std::expected<std::uint64_t, PEOverlayError>
    calculate_section_data_end(
        const PEImage& image,
        std::uint64_t file_size
    ) const;

    [[nodiscard]]
    std::expected<PEOverlayCertificateTable, PEOverlayError>
    parse_certificate_table(
        const PEImage& image,
        std::uint64_t file_size
    ) const;

    [[nodiscard]]
    std::expected<void, PEOverlayError>
    add_region(
        PEOverlayInfo& result,
        PEFileRegionKind kind,
        std::uint64_t offset,
        std::uint64_t size,
        std::string name
    ) const;

    PEOverlayParserOptions options_;
};

} // namespace uncompile
