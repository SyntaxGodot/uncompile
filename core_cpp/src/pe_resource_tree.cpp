#include "uncompile/pe_resource_tree.hpp"

#include <algorithm>
#include <cstddef>

namespace uncompile {
namespace {

bool identifier_equal(
    const PEResourceIdentifier& lhs,
    const PEResourceIdentifier& rhs) {

    if (lhs.value.index() != rhs.value.index()) {
        return false;
    }

    if (lhs.is_numeric()) {
        return std::get<std::uint16_t>(lhs.value) ==
               std::get<std::uint16_t>(rhs.value);
    }

    return std::get<std::u16string>(lhs.value) ==
           std::get<std::u16string>(rhs.value);
}

template <typename Range>
bool contains_identifier(
    const Range& range,
    const PEResourceIdentifier& identifier) {

    return std::any_of(
        range.begin(),
        range.end(),
        [&identifier](const auto& item) {
            return identifier_equal(item.identifier, identifier);
        });
}

} // namespace

PEResourceType* find_resource_type(
    PEResourceTree& tree,
    const PEResourceIdentifier& identifier) {

    const auto it = std::find_if(
        tree.types.begin(),
        tree.types.end(),
        [&identifier](const PEResourceType& item) {
            return identifier_equal(item.identifier, identifier);
        });

    return it == tree.types.end() ? nullptr : &*it;
}

const PEResourceType* find_resource_type(
    const PEResourceTree& tree,
    const PEResourceIdentifier& identifier) {

    const auto it = std::find_if(
        tree.types.begin(),
        tree.types.end(),
        [&identifier](const PEResourceType& item) {
            return identifier_equal(item.identifier, identifier);
        });

    return it == tree.types.end() ? nullptr : &*it;
}

PEResourceName* find_resource_name(
    PEResourceType& type,
    const PEResourceIdentifier& identifier) {

    const auto it = std::find_if(
        type.names.begin(),
        type.names.end(),
        [&identifier](const PEResourceName& item) {
            return identifier_equal(item.identifier, identifier);
        });

    return it == type.names.end() ? nullptr : &*it;
}

PEResourceLanguage* find_resource_language(
    PEResourceName& name,
    const PEResourceIdentifier& identifier) {

    const auto it = std::find_if(
        name.languages.begin(),
        name.languages.end(),
        [&identifier](const PEResourceLanguage& item) {
            return identifier_equal(item.identifier, identifier);
        });

    return it == name.languages.end() ? nullptr : &*it;
}

bool has_duplicate_resource_types(const PEResourceTree& tree) {
    for (std::size_t i = 0; i < tree.types.size(); ++i) {
        for (std::size_t j = i + 1; j < tree.types.size(); ++j) {
            if (identifier_equal(
                    tree.types[i].identifier,
                    tree.types[j].identifier)) {
                return true;
            }
        }
    }
    return false;
}

bool has_duplicate_resource_names(const PEResourceType& type) {
    for (std::size_t i = 0; i < type.names.size(); ++i) {
        for (std::size_t j = i + 1; j < type.names.size(); ++j) {
            if (identifier_equal(
                    type.names[i].identifier,
                    type.names[j].identifier)) {
                return true;
            }
        }
    }
    return false;
}

bool has_duplicate_resource_languages(const PEResourceName& name) {
    for (std::size_t i = 0; i < name.languages.size(); ++i) {
        for (std::size_t j = i + 1; j < name.languages.size(); ++j) {
            if (identifier_equal(
                    name.languages[i].identifier,
                    name.languages[j].identifier)) {
                return true;
            }
        }
    }
    return false;
}

} // namespace uncompile
