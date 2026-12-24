#include "uncompile/pe_resource_report.hpp"

#include <limits>
#include <utility>

namespace uncompile {
namespace {

void add_saturated(
    std::uint64_t& target,
    std::uint64_t value) noexcept {

    if (value > std::numeric_limits<std::uint64_t>::max() - target) {
        target = std::numeric_limits<std::uint64_t>::max();
        return;
    }

    target += value;
}

} // namespace

PEResourceReportBuilder::PEResourceReportBuilder(
    PEResourceReportOptions options)
    : options_(std::move(options)) {}

PEResourceReport PEResourceReportBuilder::build(
    const PEResourceTree& tree,
    const PEResourceValidationReport* validation) const {

    PEResourceReport report;
    report.type_count = tree.types.size();

    for (const auto& type : tree.types) {
        PEResourceTypeReport type_report;
        type_report.identifier = type.identifier;
        type_report.name_count = type.names.size();

        for (const auto& name : type.names) {
            ++report.name_count;
            type_report.language_count += name.languages.size();
            report.language_count += name.languages.size();

            for (const auto& language : name.languages) {
                const std::uint64_t payload_size =
                    language.data.declared_size;

                add_saturated(
                    report.total_payload_bytes,
                    payload_size);

                add_saturated(
                    type_report.total_payload_bytes,
                    payload_size);

                if (payload_size > report.largest_payload_bytes) {
                    report.largest_payload_bytes = payload_size;
                }
            }
        }

        if (options_.include_type_details) {
            report.types.push_back(std::move(type_report));
        }
    }

    if (options_.include_validation && validation != nullptr) {
        report.validation = *validation;
    }

    return report;
}

std::string to_string(PEResourceValidationSeverity severity) {
    switch (severity) {
        case PEResourceValidationSeverity::Warning:
            return "warning";
        case PEResourceValidationSeverity::Error:
            return "error";
    }

    return "unknown";
}

std::string to_string(PEResourceValidationCode code) {
    switch (code) {
        case PEResourceValidationCode::DuplicateType:
            return "duplicate_type";
        case PEResourceValidationCode::DuplicateName:
            return "duplicate_name";
        case PEResourceValidationCode::DuplicateLanguage:
            return "duplicate_language";
        case PEResourceValidationCode::EmptyType:
            return "empty_type";
        case PEResourceValidationCode::EmptyName:
            return "empty_name";
        case PEResourceValidationCode::EmptyLanguage:
            return "empty_language";
        case PEResourceValidationCode::InvalidPayload:
            return "invalid_payload";
        case PEResourceValidationCode::MissingPayloadMapping:
            return "missing_payload_mapping";
        case PEResourceValidationCode::ResourceCountExceeded:
            return "resource_count_exceeded";
        case PEResourceValidationCode::ExcessiveNesting:
            return "excessive_nesting";
    }

    return "unknown";
}

} // namespace uncompile
