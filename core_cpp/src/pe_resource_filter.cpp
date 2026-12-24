#include "uncompile/pe_resource_filter.hpp"

#include <algorithm>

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

bool matches_identifier(
    const std::vector<PEResourceIdentifier>& allowed,
    const PEResourceIdentifier& actual) {

    if (allowed.empty()) {
        return true;
    }

    return std::any_of(
        allowed.begin(),
        allowed.end(),
        [&](const PEResourceIdentifier& candidate) {
            return identifiers_equal(candidate, actual);
        });
}

bool matches_size(
    std::uint64_t size,
    const PEResourceFilter& filter) {

    if (filter.minimum_payload_size &&
        size < *filter.minimum_payload_size) {
        return false;
    }

    if (filter.maximum_payload_size &&
        size > *filter.maximum_payload_size) {
        return false;
    }

    if (!filter.include_empty_payloads && size == 0) {
        return false;
    }

    return true;
}

} // namespace

PEResourceFilterResult PEResourceFilterEngine::apply(
    const PEResourceTree& tree,
    const PEResourceFilter& filter) const {

    PEResourceFilterResult result;

    if (!filter.valid()) {
        result.rejected_resource_count = 1;
        return result;
    }

    for (std::size_t ti = 0; ti < tree.types.size(); ++ti) {
        const auto& type = tree.types[ti];

        if (!matches_identifier(filter.types, type.identifier)) {
            for (const auto& name : type.names) {
                result.rejected_resource_count += name.languages.size();
            }
            continue;
        }

        const std::size_t previous_count =
            result.matching_resource_count;

        for (const auto& name : type.names) {
            if (!matches_identifier(filter.names, name.identifier)) {
                result.rejected_resource_count += name.languages.size();
                continue;
            }

            for (const auto& language : name.languages) {
                const auto& payload = language.data;

                const bool valid_payload = payload.is_valid();

                const bool matches =
                    matches_identifier(filter.languages,
                                        language.identifier) &&
                    matches_size(payload.declared_size, filter) &&
                    (filter.include_invalid_payloads || valid_payload);

                if (matches) {
                    ++result.matching_resource_count;
                } else {
                    ++result.rejected_resource_count;
                }
            }
        }

        if (result.matching_resource_count > previous_count) {
            result.matching_type_indices.push_back(ti);
        }
    }

    return result;
}

} // namespace uncompile
