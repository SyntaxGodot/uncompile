#include "uncompile/pe_overlay.hpp"

#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace uncompile {
namespace {

constexpr std::size_t SECURITY_DIRECTORY_INDEX = 4;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

[[nodiscard]]
PEOverlayError make_error(
    PEOverlayErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEOverlayError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

struct FileRange {
    std::uint64_t begin{0};
    std::uint64_t end{0};
};

} // namespace

PEOverlayParser::PEOverlayParser(
    PEOverlayParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::uint64_t, PEOverlayError>
PEOverlayParser::calculate_headers_end(
    const PEImage& image,
    std::uint64_t file_size
) const {
    std::uint64_t headers_end = 0;

    // The DOS header is 64 bytes. e_lfanew points to the PE signature.
    headers_end = 64;

    if (image.dos_header.pe_header_offset >
        std::numeric_limits<std::uint64_t>::max() - 24) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::AddressOverflow,
            image.dos_header.pe_header_offset,
            "PE header offset overflows."
        ));
    }

    const std::uint64_t coff_end =
        static_cast<std::uint64_t>(
            image.dos_header.pe_header_offset
        ) + 24;

    headers_end = std::max(headers_end, coff_end);

    if (image.optional_header.size >
        std::numeric_limits<std::uint64_t>::max() - coff_end) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::AddressOverflow,
            coff_end,
            "Optional-header boundary overflows."
        ));
    }

    const std::uint64_t optional_end =
        coff_end + image.optional_header.size;

    headers_end = std::max(headers_end, optional_end);

    for (const auto& section : image.sections) {
        if (section.pointer_to_raw_data == 0 ||
            section.size_of_raw_data == 0) {
            continue;
        }

        if (section.pointer_to_raw_data <
            image.optional_header.size + coff_end) {
            return std::unexpected(make_error(
                PEOverlayErrorCode::InvalidSectionRange,
                section.pointer_to_raw_data,
                "Section raw data overlaps the PE headers."
            ));
        }
    }

    if (headers_end > file_size) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::InvalidImage,
            headers_end,
            "Calculated PE headers extend beyond the file."
        ));
    }

    return headers_end;
}

std::expected<std::uint64_t, PEOverlayError>
PEOverlayParser::calculate_section_data_end(
    const PEImage& image,
    std::uint64_t file_size
) const {
    std::uint64_t section_end = 0;

    std::vector<FileRange> ranges;
    ranges.reserve(image.sections.size());

    for (const auto& section : image.sections) {
        if (section.size_of_raw_data == 0) {
            continue;
        }

        const std::uint64_t offset =
            section.pointer_to_raw_data;

        const std::uint64_t size =
            section.size_of_raw_data;

        if (!range_fits(offset, size, file_size)) {
            if (options_.validate_section_ranges) {
                return std::unexpected(make_error(
                    PEOverlayErrorCode::InvalidSectionRange,
                    offset,
                    "Section raw-data range exceeds file boundaries."
                ));
            }

            continue;
        }

        if (size >
            std::numeric_limits<std::uint64_t>::max() - offset) {
            return std::unexpected(make_error(
                PEOverlayErrorCode::AddressOverflow,
                offset,
                "Section raw-data end overflows."
            ));
        }

        const std::uint64_t end = offset + size;

        section_end = std::max(section_end, end);

        ranges.push_back(FileRange{
            .begin = offset,
            .end = end
        });
    }

    if (options_.detect_overlapping_sections) {
        std::sort(
            ranges.begin(),
            ranges.end(),
            [](const FileRange& left, const FileRange& right) {
                return left.begin < right.begin;
            }
        );

        for (std::size_t i = 1; i < ranges.size(); ++i) {
            if (ranges[i].begin < ranges[i - 1].end) {
                // Overlap is reported by the caller as a warning.
                // It is not necessarily fatal for unusual or packed files.
                break;
            }
        }
    }

    return section_end;
}

std::expected<PEOverlayCertificateTable, PEOverlayError>
PEOverlayParser::parse_certificate_table(
    const PEImage& image,
    std::uint64_t file_size
) const {
    PEOverlayCertificateTable result;

    if (image.optional_header.data_directories.size() <=
        SECURITY_DIRECTORY_INDEX) {
        return result;
    }

    const auto& directory =
        image.optional_header.data_directories[
            SECURITY_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 &&
        directory.size == 0) {
        return result;
    }

    result.present = true;
    result.file_offset = directory.virtual_address;
    result.size = directory.size;

    if (directory.virtual_address == 0 ||
        directory.size == 0) {
        if (options_.validate_certificate_table) {
            return std::unexpected(make_error(
                PEOverlayErrorCode::InvalidCertificateDirectory,
                directory.virtual_address,
                "Certificate directory has only one of offset and size."
            ));
        }

        return result;
    }

    if ((directory.virtual_address & 7U) != 0) {
        if (options_.validate_certificate_table) {
            return std::unexpected(make_error(
                PEOverlayErrorCode::InvalidCertificateDirectory,
                directory.virtual_address,
                "Authenticode certificate table is not 8-byte aligned."
            ));
        }
    }

    if (!range_fits(
            directory.virtual_address,
            directory.size,
            file_size)) {
        if (options_.validate_certificate_table) {
            return std::unexpected(make_error(
                PEOverlayErrorCode::InvalidCertificateDirectory,
                directory.virtual_address,
                "Certificate table extends beyond file boundaries."
            ));
        }

        return result;
    }

    result.valid = true;
    return result;
}

std::expected<void, PEOverlayError>
PEOverlayParser::add_region(
    PEOverlayInfo& result,
    PEFileRegionKind kind,
    std::uint64_t offset,
    std::uint64_t size,
    std::string name
) const {
    if (size == 0) {
        return {};
    }

    if (result.regions.size() >= options_.max_regions) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::ResourceLimitExceeded,
            offset,
            "PE region count exceeds configured limit."
        ));
    }

    if (!range_fits(offset, size, result.file_size)) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::InvalidOverlayRange,
            offset,
            "File region exceeds file boundaries."
        ));
    }

    result.regions.push_back(PEFileRegion{
        .kind = kind,
        .offset = offset,
        .size = size,
        .name = std::move(name)
    });

    return {};
}

std::expected<PEOverlayInfo, PEOverlayError>
PEOverlayParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    const std::uint64_t file_size = file_data.size();

    if (file_size == 0) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::InvalidImage,
            0,
            "Cannot analyze an empty PE file."
        ));
    }

    if (file_size > options_.max_file_size) {
        return std::unexpected(make_error(
            PEOverlayErrorCode::ResourceLimitExceeded,
            file_size,
            "PE file exceeds configured maximum size."
        ));
    }

    PEOverlayInfo result;
    result.file_size = file_size;

    auto headers_result =
        calculate_headers_end(image, file_size);

    if (!headers_result) {
        return std::unexpected(headers_result.error());
    }

    result.headers_end = *headers_result;

    auto section_end_result =
        calculate_section_data_end(image, file_size);

    if (!section_end_result) {
        return std::unexpected(section_end_result.error());
    }

    result.section_data_end = *section_end_result;

    result.image_data_end = std::max(
        result.headers_end,
        result.section_data_end
    );

    auto certificate_result =
        parse_certificate_table(image, file_size);

    if (!certificate_result) {
        return std::unexpected(certificate_result.error());
    }

    result.certificate_table = *certificate_result;

    result.has_certificate_table =
        result.certificate_table.present &&
        result.certificate_table.valid;

    // A certificate table is stored in the file, not in an RVA-mapped
    // section. Determine whether it intersects any section raw-data range.
    if (result.certificate_table.valid) {
        const std::uint64_t cert_begin =
            result.certificate_table.file_offset;

        const std::uint64_t cert_end =
            result.certificate_table.end_offset();

        for (const auto& section : image.sections) {
            if (section.size_of_raw_data == 0) {
                continue;
            }

            const std::uint64_t section_begin =
                section.pointer_to_raw_data;

            const std::uint64_t section_end =
                section_begin + section.size_of_raw_data;

            if (cert_begin < section_end &&
                section_begin < cert_end) {
                result.certificate_table.overlaps_section_data =
                    true;

                result.warnings.emplace_back(
                    "Certificate table overlaps section raw data."
                );

                break;
            }
        }
    }

    const std::uint64_t cert_begin =
        result.certificate_table.valid
            ? result.certificate_table.file_offset
            : 0;

    const std::uint64_t cert_end =
        result.certificate_table.valid
            ? result.certificate_table.end_offset()
            : 0;

    if (result.certificate_table.valid &&
        cert_begin < result.image_data_end) {
        result.warnings.emplace_back(
            "Certificate table begins before the end of section data."
        );
    }

    if (result.image_data_end < file_size) {
        result.has_overlay = true;
        result.overlay_offset = result.image_data_end;
        result.overlay_size = file_size - result.image_data_end;
    }

    if (result.certificate_table.valid &&
        result.has_overlay) {
        result.overlay_contains_certificate =
            cert_begin >= result.overlay_offset &&
            cert_end <= file_size;
    }

    if (options_.include_headers) {
        auto dos_region = add_region(
            result,
            PEFileRegionKind::DOSHeader,
            0,
            std::min<std::uint64_t>(64, file_size),
            "DOS header"
        );

        if (!dos_region) {
            return std::unexpected(dos_region.error());
        }

        if (result.headers_end > 64) {
            auto pe_headers = add_region(
                result,
                PEFileRegionKind::PEHeaders,
                64,
                result.headers_end - 64,
                "PE and optional headers"
            );

            if (!pe_headers) {
                return std::unexpected(pe_headers.error());
            }
        }
    }

    std::vector<FileRange> occupied;

    occupied.push_back(FileRange{
        .begin = 0,
        .end = result.headers_end
    });

    if (options_.include_section_data) {
        for (std::size_t index = 0;
             index < image.sections.size();
             ++index) {

            const auto& section = image.sections[index];

            if (section.size_of_raw_data == 0) {
                continue;
            }

            const std::uint64_t offset =
                section.pointer_to_raw_data;

            const std::uint64_t size =
                section.size_of_raw_data;

            if (!range_fits(offset, size, file_size)) {
                continue;
            }

            const std::string name =
                "Section " + std::to_string(index);

            auto added = add_region(
                result,
                PEFileRegionKind::SectionData,
                offset,
                size,
                name
            );

            if (!added) {
                return std::unexpected(added.error());
            }

            occupied.push_back(FileRange{
                .begin = offset,
                .end = offset + size
            });
        }
    }

    if (result.certificate_table.valid &&
        options_.include_certificate_table) {

        auto added = add_region(
            result,
            PEFileRegionKind::CertificateTable,
            result.certificate_table.file_offset,
            result.certificate_table.size,
            "Authenticode certificate table"
        );

        if (!added) {
            return std::unexpected(added.error());
        }

        occupied.push_back(FileRange{
            .begin = cert_begin,
            .end = cert_end
        });
    }

    if (result.has_overlay && options_.include_overlay) {
        // Overlay is the byte range after the last section/header byte.
        // It may include a certificate table; the certificate is also
        // represented separately above for classification.
        auto added = add_region(
            result,
            PEFileRegionKind::Overlay,
            result.overlay_offset,
            result.overlay_size,
            "PE overlay"
        );

        if (!added) {
            return std::unexpected(added.error());
        }
    }

    // Merge occupied ranges before calculating gaps. This avoids treating
    // intentional overlaps between the overlay and certificate records as
    // multiple independent gaps.
    std::sort(
        occupied.begin(),
        occupied.end(),
        [](const FileRange& left, const FileRange& right) {
            return left.begin < right.begin;
        }
    );

    std::vector<FileRange> merged;

    for (const auto& range : occupied) {
        if (range.begin >= range.end) {
            continue;
        }

        if (merged.empty() ||
            range.begin > merged.back().end) {
            merged.push_back(range);
        } else {
            merged.back().end =
                std::max(merged.back().end, range.end);
        }
    }

    if (options_.include_gaps) {
        std::uint64_t cursor = 0;

        for (const auto& range : merged) {
            if (range.begin > cursor) {
                result.has_gaps = true;

                auto added = add_region(
                    result,
                    PEFileRegionKind::Gap,
                    cursor,
                    range.begin - cursor,
                    "Unclassified file gap"
                );

                if (!added) {
                    return std::unexpected(added.error());
                }
            }

            cursor = std::max(cursor, range.end);
        }

        if (cursor < file_size) {
            // Trailing bytes are classified as overlay rather than gap.
            if (!result.has_overlay) {
                result.has_gaps = true;

                auto added = add_region(
                    result,
                    PEFileRegionKind::Gap,
                    cursor,
                    file_size - cursor,
                    "Trailing unclassified data"
                );

                if (!added) {
                    return std::unexpected(added.error());
                }
            }
        }
    }

    std::sort(
        result.regions.begin(),
        result.regions.end(),
        [](const PEFileRegion& left, const PEFileRegion& right) {
            if (left.offset != right.offset) {
                return left.offset < right.offset;
            }

            return static_cast<int>(left.kind) <
                   static_cast<int>(right.kind);
        }
    );

    result.valid = true;
    return result;
}

} // namespace uncompile
