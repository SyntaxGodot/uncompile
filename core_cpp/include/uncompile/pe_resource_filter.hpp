#pragma once

#include "uncompile/pe_resource_tree.hpp"

#include <cstdint>
#include <optional>
#include <vector>

namespace uncompile {

struct PEResourceFilter {
    std::vector<PEResourceIdentifier> types;
    std::vector<PEResourceIdentifier> names;
    std::vector<PEResourceIdentifier> languages;

    std::optional<std::uint64_t> minimum_payload_size;
    std::optional<std::uint64_t> maximum_payload_size;

    bool include_empty_payloads{true};
    bool include_invalid_payloads{false};

    [[nodiscard]] bool has_type_filter() const noexcept {
        return !types.empty();
    }

    [[nodiscard]] bool has_name_filter() const noexcept {
        return !names.empty();
    }

    [[nodiscard]] bool has_language_filter() const noexcept {
        return !languages.empty();
    }

    [[nodiscard]] bool has_size_filter() const noexcept {
        return minimum_payload_size.has_value() ||
               maximum_payload_size.has_value();
    }

    [[nodiscard]] bool valid() const noexcept {
        return !minimum_payload_size.has_value() ||
               !maximum_payload_size.has_value() ||
               *minimum_payload_size <= *maximum_payload_size;
    }
};

struct PEResourceFilterResult {
    std::vector<std::size_t> matching_type_indices;
    std::size_t matching_resource_count{0};
    std::size_t rejected_resource_count{0};

    [[nodiscard]] bool empty() const noexcept {
        return matching_resource_count == 0;
    }
};

class PEResourceFilterEngine {
public:
    [[nodiscard]] PEResourceFilterResult apply(
        const PEResourceTree& tree,
        const PEResourceFilter& filter) const;
};

} // namespace uncompile
