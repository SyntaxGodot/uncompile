#pragma once

#include "uncompile/pe_resource_tree.hpp"

#include <string>
#include <string_view>

namespace uncompile {

struct PEResourcePathOptions {
    std::string separator{"/"};
    std::string numeric_prefix{"id-"};
    std::string named_prefix{"name-"};
    bool include_type_label{true};
    bool lowercase_hex{true};
};

[[nodiscard]] std::string format_resource_identifier(
    const PEResourceIdentifier& identifier,
    const PEResourcePathOptions& options = {});

[[nodiscard]] std::string make_resource_path(
    const PEResourceType& type,
    const PEResourceName& name,
    const PEResourceLanguage& language,
    const PEResourcePathOptions& options = {});

[[nodiscard]] std::string sanitize_resource_path_component(
    std::string_view input);

[[nodiscard]] std::string utf16_to_utf8_lossy(
    std::u16string_view input);

} // namespace uncompile
