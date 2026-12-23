#include "uncompile/pe_manifest.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace uncompile {
namespace {

struct XMLAttribute {
    std::string name;
    std::string value;
};

struct XMLTag {
    std::string name;
    std::vector<XMLAttribute> attributes;
    bool closing{false};
    bool self_closing{false};
};

PEManifestError make_error(
    PEManifestErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEManifestError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

bool is_space(char c) noexcept {
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

bool is_name_char(char c) noexcept {
    const unsigned char value = static_cast<unsigned char>(c);
    return std::isalnum(value) != 0 ||
           c == '_' || c == '-' || c == ':' || c == '.';
}

std::string_view local_name(std::string_view name) noexcept {
    const std::size_t colon = name.rfind(':');

    if (colon == std::string_view::npos) {
        return name;
    }

    return name.substr(colon + 1);
}

void skip_space(std::string_view xml, std::size_t& cursor) noexcept {
    while (cursor < xml.size() && is_space(xml[cursor])) {
        ++cursor;
    }
}

std::string lowercase(std::string value) {
    std::transform(
        value.begin(),
        value.end(),
        value.begin(),
        [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        }
    );

    return value;
}

std::string trim(std::string_view value) {
    while (!value.empty() && is_space(value.front())) {
        value.remove_prefix(1);
    }

    while (!value.empty() && is_space(value.back())) {
        value.remove_suffix(1);
    }

    return std::string(value);
}

std::string decode_entities(std::string_view input) {
    std::string output;
    output.reserve(input.size());

    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] != '&') {
            output.push_back(input[i]);
            continue;
        }

        const std::size_t semicolon = input.find(';', i + 1);

        if (semicolon == std::string_view::npos) {
            output.push_back('&');
            continue;
        }

        const std::string_view entity =
            input.substr(i + 1, semicolon - i - 1);

        if (entity == "amp") {
            output.push_back('&');
        } else if (entity == "lt") {
            output.push_back('<');
        } else if (entity == "gt") {
            output.push_back('>');
        } else if (entity == "quot") {
            output.push_back('"');
        } else if (entity == "apos") {
            output.push_back('\'');
        } else {
            // Numeric and custom entities are intentionally not expanded.
            output.append(input.substr(i, semicolon - i + 1));
        }

        i = semicolon;
    }

    return output;
}

std::expected<XMLTag, PEManifestError> parse_tag(
    std::string_view xml,
    std::size_t& cursor,
    std::uint64_t base_offset,
    const PEManifestParserOptions& options
) {
    if (cursor >= xml.size() || xml[cursor] != '<') {
        return std::unexpected(make_error(
            PEManifestErrorCode::InvalidXml,
            base_offset + cursor,
            "Expected XML opening delimiter."
        ));
    }

    ++cursor;

    XMLTag tag;

    if (cursor < xml.size() && xml[cursor] == '/') {
        tag.closing = true;
        ++cursor;
    }

    skip_space(xml, cursor);

    const std::size_t name_start = cursor;

    while (cursor < xml.size() && is_name_char(xml[cursor])) {
        ++cursor;
    }

    if (cursor == name_start) {
        return std::unexpected(make_error(
            PEManifestErrorCode::InvalidXml,
            base_offset + cursor,
            "XML tag has no valid name."
        ));
    }

    tag.name = std::string(
        xml.substr(name_start, cursor - name_start)
    );

    if (tag.closing) {
        skip_space(xml, cursor);

        if (cursor >= xml.size() || xml[cursor] != '>') {
            return std::unexpected(make_error(
                PEManifestErrorCode::InvalidXml,
                base_offset + cursor,
                "Malformed XML closing tag."
            ));
        }

        ++cursor;
        return tag;
    }

    while (cursor < xml.size()) {
        skip_space(xml, cursor);

        if (cursor >= xml.size()) {
            break;
        }

        if (xml[cursor] == '>') {
            ++cursor;
            return tag;
        }

        if (xml[cursor] == '/' &&
            cursor + 1 < xml.size() &&
            xml[cursor + 1] == '>') {
            cursor += 2;
            tag.self_closing = true;
            return tag;
        }

        const std::size_t attribute_start = cursor;

        while (cursor < xml.size() &&
               is_name_char(xml[cursor])) {
            ++cursor;
        }

        if (cursor == attribute_start) {
            return std::unexpected(make_error(
                PEManifestErrorCode::InvalidXml,
                base_offset + cursor,
                "Malformed XML attribute name."
            ));
        }

        XMLAttribute attribute;

        attribute.name = std::string(
            xml.substr(attribute_start, cursor - attribute_start)
        );

        skip_space(xml, cursor);

        if (cursor >= xml.size() || xml[cursor] != '=') {
            return std::unexpected(make_error(
                PEManifestErrorCode::InvalidXml,
                base_offset + cursor,
                "Expected '=' after XML attribute name."
            ));
        }

        ++cursor;
        skip_space(xml, cursor);

        if (cursor >= xml.size() ||
            (xml[cursor] != '"' && xml[cursor] != '\'')) {
            return std::unexpected(make_error(
                PEManifestErrorCode::InvalidXml,
                base_offset + cursor,
                "XML attribute value must be quoted."
            ));
        }

        const char quote = xml[cursor++];
        const std::size_t value_start = cursor;

        while (cursor < xml.size() && xml[cursor] != quote) {
            ++cursor;
        }

        if (cursor >= xml.size()) {
            return std::unexpected(make_error(
                PEManifestErrorCode::InvalidXml,
                base_offset + value_start,
                "Unterminated XML attribute value."
            ));
        }

        if (cursor - value_start > options.max_attribute_length) {
            return std::unexpected(make_error(
                PEManifestErrorCode::ResourceLimitExceeded,
                base_offset + value_start,
                "XML attribute exceeds configured length limit."
            ));
        }

        attribute.value = decode_entities(
            xml.substr(value_start, cursor - value_start)
        );

        ++cursor;
        tag.attributes.push_back(std::move(attribute));
    }

    return std::unexpected(make_error(
        PEManifestErrorCode::InvalidXml,
        base_offset + cursor,
        "Unterminated XML tag."
    ));
}

const std::string* attribute(
    const XMLTag& tag,
    std::string_view wanted
) noexcept {
    for (const auto& item : tag.attributes) {
        if (local_name(item.name) == wanted) {
            return &item.value;
        }
    }

    return nullptr;
}

bool contains_ci(
    std::string_view value,
    std::string_view needle
) {
    return lowercase(std::string(value)).find(
        lowercase(std::string(needle))
    ) != std::string::npos;
}

void process_tag(
    const XMLTag& tag,
    const std::vector<std::string>& parents,
    PEManifest& result,
    const PEManifestParserOptions& options
) {
    const std::string_view name = local_name(tag.name);

    auto parent_is = [&](std::string_view wanted) {
        return !parents.empty() &&
               local_name(parents.back()) == wanted;
    };

    if (name == "assemblyIdentity" && options.parse_identity) {
        const bool is_root_identity = parents.empty() ||
            parent_is("assembly");

        if (is_root_identity) {
            auto& identity = result.identity;

            if (const auto* value = attribute(tag, "name")) {
                identity.name = *value;
            }

            if (const auto* value =
                    attribute(tag, "processorArchitecture")) {
                identity.processor_architecture = *value;
            }

            if (const auto* value = attribute(tag, "version")) {
                identity.version = *value;
            }

            if (const auto* value = attribute(tag, "type")) {
                identity.type = *value;
            }

            if (const auto* value = attribute(tag, "publicKeyToken")) {
                identity.public_key_token = *value;
            }

            identity.present = true;
        } else {
            PEManifestDependency dependency;

            if (const auto* value = attribute(tag, "name")) {
                dependency.name = *value;
            }

            if (const auto* value =
                    attribute(tag, "processorArchitecture")) {
                dependency.processor_architecture = *value;
            }

            if (const auto* value = attribute(tag, "version")) {
                dependency.version = *value;
            }

            if (const auto* value = attribute(tag, "publicKeyToken")) {
                dependency.public_key_token = *value;
            }

            dependency.present = true;

            if (options.parse_dependencies) {
                result.dependencies.push_back(
                    std::move(dependency)
                );
            }
        }
    }

    if (name == "requestedExecutionLevel" &&
        options.parse_execution) {
        auto& execution = result.execution;

        if (const auto* value = attribute(tag, "level")) {
            const std::string level = lowercase(*value);

            if (level == "asinvoker") {
                execution.level = PEExecutionLevel::AsInvoker;
            } else if (level == "highestavailable") {
                execution.level = PEExecutionLevel::HighestAvailable;
            } else if (level == "requireadministrator") {
                execution.level =
                    PEExecutionLevel::RequireAdministrator;
            }
        }

        if (const auto* value = attribute(tag, "uiAccess")) {
            execution.ui_access =
                lowercase(*value) == "true" || *value == "1";
        }

        execution.present = true;
    }

    if (name == "supportedOS" && options.parse_compatibility) {
        if (const auto* value = attribute(tag, "Id")) {
            result.compatibility.supported_os_ids.push_back(*value);
            result.compatibility.present = true;
        }
    }

    if (name == "dpiAware" && options.parse_dpi) {
        result.dpi.present = true;

        result.dpi.legacy_dpi_aware = true;

        if (const auto* value = attribute(tag, "value")) {
            (void)value;
        }
    }

    if (name == "dpiAwareness" && options.parse_dpi) {
        result.dpi.present = true;
    }
}

PEDPIAwareness parse_dpi_text(std::string_view text) {
    const std::string value = lowercase(trim(text));

    if (value == "false" || value == "unaware") {
        return PEDPIAwareness::Unaware;
    }

    if (value == "true" || value == "system") {
        return PEDPIAwareness::SystemAware;
    }

    if (contains_ci(value, "permonitorv2")) {
        return PEDPIAwareness::PerMonitorV2;
    }

    if (contains_ci(value, "permonitor")) {
        return PEDPIAwareness::PerMonitor;
    }

    return PEDPIAwareness::Unknown;
}

} // namespace

PEManifestParser::PEManifestParser(
    PEManifestParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<PEManifest, PEManifestError>
PEManifestParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(make_error(
        PEManifestErrorCode::ResourceNotFound,
        0,
        "PE resource-directory integration is pending. Use parse_xml() with extracted RT_MANIFEST resource bytes."
    ));
}

std::expected<PEManifest, PEManifestError>
PEManifestParser::parse_xml(
    std::span<const std::byte> xml_data,
    std::uint64_t file_offset
) const {
    if (xml_data.empty()) {
        return std::unexpected(make_error(
            PEManifestErrorCode::InvalidResource,
            file_offset,
            "Manifest resource is empty."
        ));
    }

    if (xml_data.size() > options_.max_manifest_size) {
        return std::unexpected(make_error(
            PEManifestErrorCode::ResourceLimitExceeded,
            file_offset,
            "Manifest exceeds configured size limit."
        ));
    }

    std::string xml;
    xml.reserve(xml_data.size());

    for (const std::byte byte : xml_data) {
        const char c = static_cast<char>(
            std::to_integer<unsigned char>(byte)
        );

        if (c == '\0') {
            continue;
        }

        xml.push_back(c);
    }

    // Reject DTD and entity declarations before scanning tags.
    if (options_.reject_doctype &&
        contains_ci(xml, "<!doctype")) {
        return std::unexpected(make_error(
            PEManifestErrorCode::InvalidXml,
            file_offset,
            "DOCTYPE declarations are not permitted."
        ));
    }

    if (options_.reject_external_entities &&
        contains_ci(xml, "<!entity")) {
        return std::unexpected(make_error(
            PEManifestErrorCode::InvalidXml,
            file_offset,
            "XML entity declarations are not permitted."
        ));
    }

    PEManifest result;

    result.found = true;
    result.embedded = true;
    result.resource_file_offset = file_offset;
    result.resource_size = xml_data.size();

    if (options_.preserve_raw_xml) {
        result.raw_xml = xml;
    }

    std::vector<std::string> stack;

    std::size_t cursor = 0;
    std::size_t nodes = 0;
    std::size_t total_text = 0;

    while (cursor < xml.size()) {
        const std::size_t opening = xml.find('<', cursor);

        if (opening == std::string::npos) {
            break;
        }

        if (opening > cursor) {
            const std::string_view text =
                std::string_view(xml).substr(
                    cursor,
                    opening - cursor
                );

            total_text += text.size();

            if (total_text > options_.max_text_length) {
                return std::unexpected(make_error(
                    PEManifestErrorCode::ResourceLimitExceeded,
                    file_offset + cursor,
                    "Manifest text exceeds configured size limit."
                ));
            }

            if (!stack.empty()) {
                const std::string_view current =
                    local_name(stack.back());

                if (current == "dpiAware") {
                    result.dpi.legacy_dpi_aware = true;

                    result.dpi.awareness =
                        parse_dpi_text(text);
                } else if (current == "dpiAwareness") {
                    result.dpi.awareness =
                        parse_dpi_text(text);
                }
            }
        }

        cursor = opening;

        // XML comments.
        if (xml.compare(cursor, 4, "<!--") == 0) {
            const std::size_t end =
                xml.find("-->", cursor + 4);

            if (end == std::string::npos) {
                return std::unexpected(make_error(
                    PEManifestErrorCode::InvalidXml,
                    file_offset + cursor,
                    "Unterminated XML comment."
                ));
            }

            cursor = end + 3;
            continue;
        }

        // XML processing instructions.
        if (xml.compare(cursor, 2, "<?") == 0) {
            const std::size_t end =
                xml.find("?>", cursor + 2);

            if (end == std::string::npos) {
                return std::unexpected(make_error(
                    PEManifestErrorCode::InvalidXml,
                    file_offset + cursor,
                    "Unterminated XML processing instruction."
                ));
            }

            cursor = end + 2;
            continue;
        }

        // Reject CDATA and other declaration forms in this small parser.
        if (xml.compare(cursor, 2, "<!") == 0) {
            return std::unexpected(make_error(
                PEManifestErrorCode::InvalidXml,
                file_offset + cursor,
                "Unsupported XML declaration."
            ));
        }

        auto parsed = parse_tag(
            xml,
            cursor,
            file_offset,
            options_
        );

        if (!parsed) {
            return std::unexpected(parsed.error());
        }

        if (++nodes > options_.max_xml_nodes) {
            return std::unexpected(make_error(
                PEManifestErrorCode::ResourceLimitExceeded,
                file_offset + cursor,
                "Manifest contains too many XML nodes."
            ));
        }

        if (parsed->closing) {
            if (stack.empty() ||
                local_name(stack.back()) != local_name(parsed->name)) {
                return std::unexpected(make_error(
                    PEManifestErrorCode::InvalidXml,
                    file_offset + cursor,
                    "Mismatched XML closing tag."
                ));
            }

            stack.pop_back();
            continue;
        }

        if (stack.size() >= options_.max_xml_depth) {
            return std::unexpected(make_error(
                PEManifestErrorCode::ResourceLimitExceeded,
                file_offset + cursor,
                "Manifest XML nesting depth exceeded."
            ));
        }

        process_tag(
            *parsed,
            stack,
            result,
            options_
        );

        if (!parsed->self_closing) {
            stack.push_back(parsed->name);
        }
    }

    if (!stack.empty()) {
        return std::unexpected(make_error(
            PEManifestErrorCode::InvalidXml,
            file_offset + xml.size(),
            "Manifest contains unclosed XML elements."
        ));
    }

    if (result.execution.present &&
        result.execution.level == PEExecutionLevel::Unknown) {
        result.warnings.emplace_back(
            "Requested execution level is missing or unrecognized."
        );
    }

    if (!result.identity.present) {
        result.warnings.emplace_back(
            "No application assembly identity was extracted."
        );
    }

    result.valid = true;
    return result;
}

} // namespace uncompile
