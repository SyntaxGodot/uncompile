#include "uncompile/pe_resource_tree_utils.hpp"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

namespace uncompile {
namespace {

void append_utf8(std::string& output, std::uint32_t code_point) {
    if (code_point <= 0x7F) {
        output.push_back(static_cast<char>(code_point));
    } else if (code_point <= 0x7FF) {
        output.push_back(static_cast<char>(0xC0 | (code_point >> 6)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    } else if (code_point <= 0xFFFF) {
        output.push_back(static_cast<char>(0xE0 | (code_point >> 12)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    } else {
        output.push_back(static_cast<char>(0xF0 | (code_point >> 18)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 12) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | ((code_point >> 6) & 0x3F)));
        output.push_back(static_cast<char>(0x80 | (code_point & 0x3F)));
    }
}

std::string format_numeric(
    std::uint16_t value,
    const PEResourcePathOptions& options) {

    std::ostringstream stream;
    stream << options.numeric_prefix
           << std::hex
           << std::setfill('0')
           << std::setw(4)
           << static_cast<unsigned int>(value);

    std::string result = stream.str();

    if (!options.lowercase_hex) {
        for (char& ch : result) {
            if (ch >= 'a' && ch <= 'f') {
                ch = static_cast<char>(ch - 'a' + 'A');
            }
        }
    }

    return result;
}

} // namespace

std::string utf16_to_utf8_lossy(std::u16string_view input) {
    std::string output;
    output.reserve(input.size());

    for (std::size_t i = 0; i < input.size(); ++i) {
        std::uint32_t code_point = input[i];

        if (code_point >= 0xD800 && code_point <= 0xDBFF) {
            if (i + 1 < input.size()) {
                const std::uint32_t low = input[i + 1];

                if (low >= 0xDC00 && low <= 0xDFFF) {
                    code_point = 0x10000 +
                        ((code_point - 0xD800) << 10) +
                        (low - 0xDC00);
                    ++i;
                } else {
                    code_point = 0xFFFD;
                }
            } else {
                code_point = 0xFFFD;
            }
        } else if (code_point >= 0xDC00 && code_point <= 0xDFFF) {
            code_point = 0xFFFD;
        }

        append_utf8(output, code_point);
    }

    return output;
}

std::string sanitize_resource_path_component(std::string_view input) {
    std::string output;
    output.reserve(input.size());

    for (unsigned char ch : input) {
        const bool unsafe =
            ch < 0x20 ||
            ch == '<' || ch == '>' ||
            ch == ':' || ch == '"' ||
            ch == '/' || ch == '\\' ||
            ch == '|' || ch == '?' ||
            ch == '*';

        if (unsafe) {
            output.push_back('_');
        } else {
            output.push_back(static_cast<char>(ch));
        }
    }

    while (!output.empty() &&
           (output.back() == '.' || output.back() == ' ')) {
        output.back() = '_';
    }

    if (output.empty() || output == "." || output == "..") {
        return "_";
    }

    return output;
}

std::string format_resource_identifier(
    const PEResourceIdentifier& identifier,
    const PEResourcePathOptions& options) {

    if (identifier.is_numeric()) {
        const auto value = identifier.numeric_value();
        return value ? format_numeric(*value, options) : "_";
    }

    const auto* name = identifier.name_value();
    if (name == nullptr) {
        return "_";
    }

    const std::string utf8 = utf16_to_utf8_lossy(*name);
    return options.named_prefix +
           sanitize_resource_path_component(utf8);
}

std::string make_resource_path(
    const PEResourceType& type,
    const PEResourceName& name,
    const PEResourceLanguage& language,
    const PEResourcePathOptions& options) {

    const std::string type_component =
        format_resource_identifier(type.identifier, options);

    const std::string name_component =
        format_resource_identifier(name.identifier, options);

    const std::string language_component =
        format_resource_identifier(language.identifier, options);

    if (options.include_type_label) {
        return type_component + options.separator +
               name_component + options.separator +
               language_component;
    }

    return name_component + options.separator + language_component;
}

} // namespace uncompile
