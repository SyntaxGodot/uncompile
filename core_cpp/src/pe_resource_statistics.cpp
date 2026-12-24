#include "uncompile/pe_resource_statistics.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

bool identifiers_equal(
    const PEResourceIdentifier& lhs,
    const PEResourceIdentifier& rhs) {

    if (lhs.value.index() != rhs.value.index()) {
        return false;
    }

    if (lhs.is_numeric()) {
        return lhs.numeric_value() == rhs.numeric_value();
    }

    const auto* left = lhs.name_value();
    const auto* right = rhs.name_value();

    return left != nullptr &&
           right != nullptr &&
           *left == *right;
}

void add_saturated(
    std::uint64_t& target,
    std::uint64_t value) noexcept {

    if (value > std::numeric_limits<std::uint64_t>::max() - target) {
        target = std::numeric_limits<std::uint64_t>::max();
        return;
    }

    target += value;
}

template <typename Statistic>
Statistic* find_statistic(
    std::vector<Statistic>& values,
    const PEResourceIdentifier& identifier) {

    const auto iterator = std::find_if(
        values.begin(),
        values.end(),
        [&](const Statistic& item) {
            return identifiers_equal(item.identifier, identifier);
        });

    return iterator == values.end() ? nullptr : &*iterator;
}

} // namespace

PEResourceStatisticsBuilder::PEResourceStatisticsBuilder(
    PEResourceStatisticsOptions options)
    : options_(std::move(options)) {}

PEResourceStatistics PEResourceStatisticsBuilder::calculate(
    const PEResourceTree& tree) const {

    PEResourceStatistics result;
    result.type_count = tree.types.size();

    std::uint64_t minimum =
        std::numeric_limits<std::uint64_t>::max();

    for (const auto& type : tree.types) {
        PEResourceTypeStatistic* type_statistic = nullptr;

        if (options_.include_type_statistics) {
            type_statistic = find_statistic(
                result.types,
                type.identifier);

            if (type_statistic == nullptr) {
                result.types.push_back({
                    type.identifier,
                    0,
                    0
                });
                type_statistic = &result.types.back();
            }
        }

        for (const auto& name : type.names) {
            for (const auto& language : name.languages) {
                const std::uint64_t size =
                    language.data.declared_size;

                ++result.resource_count;
                ++result.language_count;

                add_saturated(result.total_payload_bytes, size);

                ++result.payload_sizes.sample_count;
                minimum = std::min(minimum, size);
                result.payload_sizes.maximum_bytes =
                    std::max(result.payload_sizes.maximum_bytes, size);

                add_saturated(result.payload_sizes.total_bytes, size);

                if (type_statistic != nullptr) {
                    ++type_statistic->resource_count;
                    add_saturated(type_statistic->payload_bytes, size);
                }

                if (options_.include_language_statistics) {
                    auto* language_statistic = find_statistic(
                        result.languages,
                        language.identifier);

                    if (language_statistic == nullptr) {
                        result.languages.push_back({
                            language.identifier,
                            0,
                            0
                        });
                        language_statistic = &result.languages.back();
                    }

                    ++language_statistic->resource_count;
                    add_saturated(
                        language_statistic->payload_bytes,
                        size);
                }

                if (options_.maximum_largest_entries > 0) {
                    result.largest_resources.push_back({
                        type.identifier,
                        name.identifier,
                        language.identifier,
                        size
                    });

                    std::sort(
                        result.largest_resources.begin(),
                        result.largest_resources.end(),
                        [](const auto& lhs, const auto& rhs) {
                            return lhs.payload_bytes > rhs.payload_bytes;
                        });

                    if (result.largest_resources.size() >
                        options_.maximum_largest_entries) {
                        result.largest_resources.pop_back();
                    }
                }
            }
        }
    }

    if (result.payload_sizes.sample_count > 0) {
        result.payload_sizes.minimum_bytes = minimum;
        result.payload_sizes.average_bytes =
            static_cast<double>(result.payload_sizes.total_bytes) /
            static_cast<double>(result.payload_sizes.sample_count);
    }

    return result;
}

} // namespace uncompile
