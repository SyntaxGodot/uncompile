#pragma once

#include "uncompile/pe_resource_tree.hpp"
#include "uncompile/pe_resource_tree_utils.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace uncompile {

struct PEResourceExtractionOptions {
    std::uint64_t max_resource_size{
        64ULL * 1024ULL * 1024ULL
    };

    std::uint64_t max_total_extracted_bytes{
        512ULL * 1024ULL * 1024ULL
    };

    std::size_t max_resource_count{10000};

    bool overwrite_existing{false};
    bool create_type_directories{true};
    bool preserve_empty_resources{true};

    PEResourcePathOptions path_options{};
};

enum class PEResourceExtractionStatus {
    Extracted,
    Skipped,
    InvalidEntry,
    MissingMapping,
    SizeLimitExceeded,
    DuplicatePath,
    UnsafeDestination,
    ReadFailure,
    WriteFailure
};

struct PEResourceExtractionRecord {
    std::string resource_path;
    PEResourceExtractionStatus status{
        PEResourceExtractionStatus::Skipped
    };

    std::uint64_t bytes_written{0};
    std::string message;
};

struct PEResourceExtractionReport {
    std::filesystem::path output_directory;

    std::vector<PEResourceExtractionRecord> records;

    std::uint64_t total_bytes_written{0};
    std::size_t extracted_count{0};
    std::size_t skipped_count{0};
    std::size_t failed_count{0};

    [[nodiscard]] bool success() const noexcept {
        return failed_count == 0;
    }
};

class PEImage;

class PEResourceExtractor {
public:
    explicit PEResourceExtractor(
        PEResourceExtractionOptions options = {});

    [[nodiscard]] PEResourceExtractionReport extract(
        const PEImage& image,
        const PEResourceTree& tree,
        const std::filesystem::path& output_directory) const;

private:
    PEResourceExtractionOptions options_;
};

} // namespace uncompile
