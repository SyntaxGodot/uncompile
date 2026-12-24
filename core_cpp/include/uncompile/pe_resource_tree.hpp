#pragma once

#include <cstddef>

#include "uncompile/pe_resource_data.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace uncompile {

struct PEResourceIdentifier {
    std::variant<std::uint16_t, std::u16string> value;

    [[nodiscard]] bool is_numeric() const noexcept {
        return std::holds_alternative<std::uint16_t>(value);
    }

    [[nodiscard]] std::optional<std::uint16_t>
    numeric_value() const noexcept {
        if (!is_numeric()) {
            return std::nullopt;
        }
        return std::get<std::uint16_t>(value);
    }

    [[nodiscard]] const std::u16string*
    name_value() const noexcept {
        return std::get_if<std::u16string>(&value);
    }
};

struct PEResourceLanguage {
    PEResourceIdentifier identifier;
    PEResourceDataEntry data;
};

struct PEResourceName {
    PEResourceIdentifier identifier;
    std::vector<PEResourceLanguage> languages;
};

struct PEResourceType {
    PEResourceIdentifier identifier;
    std::vector<PEResourceName> names;
};

struct PEResourceTree {
    std::vector<PEResourceType> types;

    [[nodiscard]] bool empty() const noexcept {
        return types.empty();
    }

    [[nodiscard]] std::size_t type_count() const noexcept {
        return types.size();
    }

    [[nodiscard]] std::size_t name_count() const noexcept {
        std::size_t count = 0;
        for (const auto& type : types) {
            count += type.names.size();
        }
        return count;
    }

    [[nodiscard]] std::size_t language_count() const noexcept {
        std::size_t count = 0;
        for (const auto& type : types) {
            for (const auto& name : type.names) {
                count += name.languages.size();
            }
        }
        return count;
    }
};


// Resource-tree utility declarations.
[[nodiscard]] std::string make_resource_path(
    const PEResourceTree& tree,
    std::size_t type_index,
    std::size_t name_index,
    std::size_t language_index);

} // namespace uncompile
