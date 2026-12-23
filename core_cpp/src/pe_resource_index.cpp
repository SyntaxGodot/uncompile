#include "uncompile/pe_resource_index.hpp"

namespace uncompile {
namespace {

bool identifier_equal(
    const PEResourceIdentifier& lhs,
    const PEResourceIdentifier& rhs) {

    if (lhs.value.index() != rhs.value.index()) {
        return false;
    }

    if (lhs.is_numeric()) {
        return lhs.numeric_value() == rhs.numeric_value();
    }

    const auto* left_name = lhs.name_value();
    const auto* right_name = rhs.name_value();

    return left_name != nullptr &&
           right_name != nullptr &&
           *left_name == *right_name;
}

} // namespace

PEResourceIndex::PEResourceIndex(const PEResourceTree& tree) {
    for (std::size_t type_index = 0;
         type_index < tree.types.size();
         ++type_index) {

        const auto& type = tree.types[type_index];

        for (std::size_t name_index = 0;
             name_index < type.names.size();
             ++name_index) {

            const auto& name = type.names[name_index];

            for (std::size_t language_index = 0;
                 language_index < name.languages.size();
                 ++language_index) {

                entries_.push_back({
                    type_index,
                    name_index,
                    language_index
                });
            }
        }
    }
}

std::optional<PEResourceIndexEntry> PEResourceIndex::find(
    const PEResourceTree& tree,
    const PEResourceIdentifier& type_identifier,
    const PEResourceIdentifier& name_identifier,
    const PEResourceIdentifier& language_identifier) const {

    for (const auto& entry : entries_) {
        if (entry.type_index >= tree.types.size()) {
            continue;
        }

        const auto& type = tree.types[entry.type_index];

        if (!identifier_equal(type.identifier, type_identifier) ||
            entry.name_index >= type.names.size()) {
            continue;
        }

        const auto& name = type.names[entry.name_index];

        if (!identifier_equal(name.identifier, name_identifier) ||
            entry.language_index >= name.languages.size()) {
            continue;
        }

        const auto& language =
            name.languages[entry.language_index];

        if (identifier_equal(
                language.identifier,
                language_identifier)) {
            return entry;
        }
    }

    return std::nullopt;
}

std::vector<PEResourceIndexEntry> PEResourceIndex::find_by_type(
    const PEResourceTree& tree,
    const PEResourceIdentifier& identifier) const {

    std::vector<PEResourceIndexEntry> result;

    for (const auto& entry : entries_) {
        if (entry.type_index >= tree.types.size()) {
            continue;
        }

        if (identifier_equal(
                tree.types[entry.type_index].identifier,
                identifier)) {
            result.push_back(entry);
        }
    }

    return result;
}

std::vector<PEResourceIndexEntry> PEResourceIndex::find_by_name(
    const PEResourceTree& tree,
    const PEResourceIdentifier& identifier) const {

    std::vector<PEResourceIndexEntry> result;

    for (const auto& entry : entries_) {
        if (entry.type_index >= tree.types.size()) {
            continue;
        }

        const auto& type = tree.types[entry.type_index];

        if (entry.name_index >= type.names.size()) {
            continue;
        }

        if (identifier_equal(
                type.names[entry.name_index].identifier,
                identifier)) {
            result.push_back(entry);
        }
    }

    return result;
}

} // namespace uncompile
