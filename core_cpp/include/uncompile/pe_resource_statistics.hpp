#pragma once

#include "uncompile/pe_resource_tree.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace uncompile {

struct PEResourceTypeStatistic {
    PEResourceIdentifier identifier;
    std::size_t resource_count{0};
    std::uint64_t payload_bytes{0};
};

struct PEResourceLanguageStatistic {
    PEResourceIdentifier identifier;
    std::size_t resource_count{0};
    std::uint64_t payload_bytes{0};
};

struct PEResourceSizeStatistic {
    std::uint64_t minimum_bytes{0};
    std::uint64_t maximum_bytes{0};
    std::uint64_t total_bytes{0};
    double average_bytes{0.0};
    std::size_t sample_count{0};
};

struct PEResourceLargestEntry {
    PEResourceIdentifier type;
    PEResourceIdentifier name;
    PEResourceIdentifier language;
    std::uint64_t payload_bytes{0};
};

struct PEResourceStatistics {
    std::size_t type_count{0};
    std::size_t resource_count{0};
    std::size_t language_count{0};

    std::uint64_t total_payload_bytes{0};

    PEResourceSizeStatistic payload_sizes;

    std::vector<PEResourceTypeStatistic> types;
    std::vector<PEResourceLanguageStatistic> languages;
    std::vector<PEResourceLargestEntry> largest_resources;
};

struct PEResourceStatisticsOptions {
    std::size_t maximum_largest_entries{10};
    bool include_type_statistics{true};
    bool include_language_statistics{true};
};

class PEResourceStatisticsBuilder {
public:
    explicit PEResourceStatisticsBuilder(
        PEResourceStatisticsOptions options = {});

    [[nodiscard]] PEResourceStatistics calculate(
        const PEResourceTree& tree) const;

private:
    PEResourceStatisticsOptions options_;
};

} // namespace uncompile
