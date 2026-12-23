#pragma once

#include "uncompile/pe_resource_tree.hpp"

#include <cstddef>
#include <optional>
#include <vector>

namespace uncompile {

struct PEResourceIndexEntry {
    std::size_t type_index{0};
    std::size_t name_index{0};
    std::size_t language_index{0};
};

class PEResourceIndex {
public:
    PEResourceIndex() = default;

    explicit PEResourceIndex(const PEResourceTree& tree);

    [[nodiscard]] const std::vector<PEResourceIndexEntry>&
    entries() const noexcept {
        return entries_;
    }

    [[nodiscard]] std::size_t size() const noexcept {
        return entries_.size();
    }

    [[nodiscard]] bool empty() const noexcept {
        return entries_.empty();
    }

    [[nodiscard]] std::optional<PEResourceIndexEntry>
    find(
        const PEResourceTree& tree,
        const PEResourceIdentifier& type,
        const PEResourceIdentifier& name,
        const PEResourceIdentifier& language) const;

    [[nodiscard]] std::vector<PEResourceIndexEntry>
    find_by_type(
        const PEResourceTree& tree,
        const PEResourceIdentifier& type) const;

    [[nodiscard]] std::vector<PEResourceIndexEntry>
    find_by_name(
        const PEResourceTree& tree,
        const PEResourceIdentifier& name) const;

private:
    std::vector<PEResourceIndexEntry> entries_;
};

} // namespace uncompile
