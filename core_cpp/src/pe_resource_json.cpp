#include "uncompile/pe_resource_json.hpp"

#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string_view>
#include <utility>

namespace uncompile {
namespace {

class JsonWriter {
public:
    explicit JsonWriter(const PEResourceJsonOptions& options)
        : options_(options) {}

    void append(std::string_view value) {
        output_ << value;
    }

    void newline(std::size_t depth) {
        if (!options_.pretty) {
            return;
        }

        output_ << '\n'
                << std::string(depth * options_.indentation_width, ' ');
    }

    void string(std::string_view value) {
        output_ << '"';

        for (const unsigned char character : value) {
            switch (character) {
                case '"': output_ << "\\\""; break;
                case '\\': output_ << "\\\\"; break;
                case '\b': output_ << "\\b"; break;
                case '\f': output_ << "\\f"; break;
                case '\n': output_ << "\\n"; break;
                case '\r': output_ << "\\r"; break;
                case '\t': output_ << "\\t"; break;
                default:
                    if (character < 0x20) {
                        output_ << "\\u"
                                << std::hex << std::setw(4)
                                << std::setfill('0')
                                << static_cast<unsigned int>(character)
                                << std::dec << std::setfill(' ');
                    } else {
                        output_ << static_cast<char>(character);
                    }
            }
        }

        output_ << '"';
    }

    template <typename Integer>
    void number(Integer value) {
        output_ << value;
    }

    [[nodiscard]] std::string finish() const {
        return output_.str();
    }

private:
    const PEResourceJsonOptions& options_;
    std::ostringstream output_;
};

void write_identifier(
    JsonWriter& writer,
    const PEResourceIdentifier& identifier) {

    if (identifier.is_numeric()) {
        writer.append("{\"kind\":\"numeric\",\"value\":");
        writer.number(identifier.numeric_value());
        writer.append("}");
        return;
    }

    writer.append("{\"kind\":\"name\",\"value\":");

    const auto* name = identifier.name_value();
    writer.string(name != nullptr ? *name : std::string_view{});

    writer.append("}");
}

void write_issue(
    JsonWriter& writer,
    const PEResourceValidationIssue& issue,
    std::size_t depth) {

    writer.append("{");
    writer.newline(depth + 1);

    writer.append("\"severity\":");
    writer.string(to_string(issue.severity));
    writer.append(",");
    writer.newline(depth + 1);

    writer.append("\"code\":");
    writer.string(to_string(issue.code));
    writer.append(",");
    writer.newline(depth + 1);

    writer.append("\"message\":");
    writer.string(issue.message);
    writer.append(",");
    writer.newline(depth + 1);

    writer.append("\"type_index\":");
    writer.number(issue.type_index);
    writer.append(",");
    writer.newline(depth + 1);

    writer.append("\"name_index\":");
    writer.number(issue.name_index);
    writer.append(",");
    writer.newline(depth + 1);

    writer.append("\"language_index\":");
    writer.number(issue.language_index);
    writer.newline(depth);

    writer.append("}");
}

} // namespace

PEResourceJsonSerializer::PEResourceJsonSerializer(
    PEResourceJsonOptions options)
    : options_(std::move(options)) {}

std::string PEResourceJsonSerializer::serialize(
    const PEResourceReport& report) const {

    JsonWriter writer(options_);

    writer.append("{");
    writer.newline(1);

    writer.append("\"valid\":");
    writer.append(report.valid() ? "true" : "false");
    writer.append(",");
    writer.newline(1);

    writer.append("\"statistics\":{");
    writer.newline(2);

    writer.append("\"type_count\":");
    writer.number(report.type_count);
    writer.append(",");
    writer.newline(2);

    writer.append("\"name_count\":");
    writer.number(report.name_count);
    writer.append(",");
    writer.newline(2);

    writer.append("\"language_count\":");
    writer.number(report.language_count);
    writer.append(",");
    writer.newline(2);

    writer.append("\"total_payload_bytes\":");
    writer.number(report.total_payload_bytes);
    writer.append(",");
    writer.newline(2);

    writer.append("\"largest_payload_bytes\":");
    writer.number(report.largest_payload_bytes);
    writer.newline(1);

    writer.append("}");

    if (options_.include_type_details) {
        writer.append(",");
        writer.newline(1);
        writer.append("\"types\":[");

        for (std::size_t i = 0; i < report.types.size(); ++i) {
            if (i != 0) {
                writer.append(",");
            }

            writer.newline(2);

            const auto& type = report.types[i];

            writer.append("{");
            writer.newline(3);

            writer.append("\"identifier\":");
            write_identifier(writer, type.identifier);
            writer.append(",");
            writer.newline(3);

            writer.append("\"name_count\":");
            writer.number(type.name_count);
            writer.append(",");
            writer.newline(3);

            writer.append("\"language_count\":");
            writer.number(type.language_count);
            writer.append(",");
            writer.newline(3);

            writer.append("\"total_payload_bytes\":");
            writer.number(type.total_payload_bytes);
            writer.newline(2);

            writer.append("}");
        }

        if (!report.types.empty()) {
            writer.newline(1);
        }

        writer.append("]");
    }

    if (options_.include_validation_issues) {
        writer.append(",");
        writer.newline(1);

        writer.append("\"validation\":{");
        writer.newline(2);

        writer.append("\"valid\":");
        writer.append(report.validation.valid() ? "true" : "false");
        writer.append(",");
        writer.newline(2);

        writer.append("\"error_count\":");
        writer.number(report.validation.error_count());
        writer.append(",");
        writer.newline(2);

        writer.append("\"issues\":[");

        for (std::size_t i = 0;
             i < report.validation.issues.size();
             ++i) {

            if (i != 0) {
                writer.append(",");
            }

            writer.newline(3);
            write_issue(
                writer,
                report.validation.issues[i],
                3);
        }

        if (!report.validation.issues.empty()) {
            writer.newline(2);
        }

        writer.append("]");
        writer.newline(1);
        writer.append("}");
    }

    writer.newline(0);
    writer.append("}");

    return writer.finish();
}

} // namespace uncompile
