#include "uncompile/pe_resource_extractor.hpp"

#include "uncompile/pe_rva_mapper.hpp"

#include <algorithm>
#include <fstream>
#include <limits>
#include <set>
#include <system_error>
#include <utility>
#include <vector>

namespace uncompile {
namespace {

void record_failure(
    PEResourceExtractionReport& report,
    const std::string& path,
    PEResourceExtractionStatus status,
    std::string message) {

    report.records.push_back({
        path,
        status,
        0,
        std::move(message)
    });
    ++report.failed_count;
}

bool is_within_directory(
    const std::filesystem::path& root,
    const std::filesystem::path& candidate) {

    auto root_it = root.begin();
    auto candidate_it = candidate.begin();

    for (; root_it != root.end(); ++root_it, ++candidate_it) {
        if (candidate_it == candidate.end() ||
            *root_it != *candidate_it) {
            return false;
        }
    }

    return true;
}

} // namespace

PEResourceExtractor::PEResourceExtractor(
    PEResourceExtractionOptions options)
    : options_(std::move(options)) {}

PEResourceExtractionReport PEResourceExtractor::extract(
    const PEImage& image,
    const PEResourceTree& tree,
    const std::filesystem::path& output_directory) const {

    PEResourceExtractionReport report;
    report.output_directory = output_directory;

    (void)image;

    std::error_code error;
    std::filesystem::create_directories(output_directory, error);

    if (error) {
        record_failure(
            report,
            output_directory.string(),
            PEResourceExtractionStatus::WriteFailure,
            "Could not create extraction directory: " + error.message());
        return report;
    }

    const auto canonical_root =
        std::filesystem::weakly_canonical(output_directory, error);

    if (error) {
        record_failure(
            report,
            output_directory.string(),
            PEResourceExtractionStatus::UnsafeDestination,
            "Could not canonicalize extraction directory.");
        return report;
    }

    std::set<std::filesystem::path> seen_paths;

    for (const auto& type : tree.types) {
        for (const auto& name : type.names) {
            for (const auto& language : name.languages) {
                if (report.records.size() >= options_.max_resource_count) {
                    record_failure(
                        report,
                        {},
                        PEResourceExtractionStatus::SizeLimitExceeded,
                        "Maximum resource count reached.");
                    return report;
                }

                const std::string relative_text = make_resource_path(
                    type,
                    name,
                    language,
                    options_.path_options);

                const std::filesystem::path relative_path(relative_text);

                if (relative_path.empty() ||
                    relative_path.is_absolute() ||
                    relative_path.has_root_name() ||
                    relative_path.has_root_directory()) {

                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::UnsafeDestination,
                        "Resource path is absolute or empty.");
                    continue;
                }

                bool traversal = false;
                for (const auto& component : relative_path) {
                    if (component == ".." || component == ".") {
                        traversal = true;
                        break;
                    }
                }

                if (traversal) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::UnsafeDestination,
                        "Resource path contains traversal components.");
                    continue;
                }

                const auto destination =
                    canonical_root / relative_path;

                const auto normalized_destination =
                    destination.lexically_normal();

                if (!is_within_directory(
                        canonical_root,
                        normalized_destination)) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::UnsafeDestination,
                        "Destination escapes extraction directory.");
                    continue;
                }

                if (!seen_paths.insert(normalized_destination).second) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::DuplicatePath,
                        "Multiple resources resolve to the same path.");
                    continue;
                }

                const auto& data = language.data;

                if (!data.is_valid()) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::InvalidEntry,
                        "Resource data entry has not passed validation.");
                    continue;
                }

                if (data.declared_size > options_.max_resource_size) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::SizeLimitExceeded,
                        "Resource exceeds the configured per-resource limit.");
                    continue;
                }

                if (data.declared_size == 0 &&
                    !options_.preserve_empty_resources) {
                    report.records.push_back({
                        relative_text,
                        PEResourceExtractionStatus::Skipped,
                        0,
                        "Empty resource preservation is disabled."
                    });
                    ++report.skipped_count;
                    continue;
                }

                if (data.declared_size != 0 && !data.file_offset) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::MissingMapping,
                        "Resource has no validated file offset.");
                    continue;
                }

                if (data.declared_size >
                    options_.max_total_extracted_bytes -
                        std::min(
                            report.total_bytes_written,
                            options_.max_total_extracted_bytes)) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::SizeLimitExceeded,
                        "Total extraction byte limit would be exceeded.");
                    continue;
                }

                if (std::filesystem::exists(normalized_destination, error)) {
                    if (!options_.overwrite_existing) {
                        report.records.push_back({
                            relative_text,
                            PEResourceExtractionStatus::Skipped,
                            0,
                            "Destination already exists."
                        });
                        ++report.skipped_count;
                        continue;
                    }
                }

                error.clear();
                std::filesystem::create_directories(
                    normalized_destination.parent_path(),
                    error);

                if (error) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::WriteFailure,
                        "Could not create resource parent directory.");
                    continue;
                }

                // Recheck after directory creation to reduce symlink escape risk.
                const auto canonical_parent =
                    std::filesystem::weakly_canonical(
                        normalized_destination.parent_path(),
                        error);

                if (error ||
                    !is_within_directory(canonical_root, canonical_parent)) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::UnsafeDestination,
                        "Resolved parent directory escapes extraction root.");
                    continue;
                }

                std::ofstream output(
                    normalized_destination,
                    std::ios::binary | std::ios::trunc);

                if (!output) {
                    record_failure(
                        report,
                        relative_text,
                        PEResourceExtractionStatus::WriteFailure,
                        "Could not open resource output file.");
                    continue;
                }

                // This implementation requires the PEImage byte-access API
                // to be integrated before payload bytes can be copied.
                output.close();

                record_failure(
                    report,
                    relative_text,
                    PEResourceExtractionStatus::ReadFailure,
                    "PEImage byte-access integration is not implemented; "
                    "no payload bytes were extracted.");
            }
        }
    }

    return report;
}

} // namespace uncompile
