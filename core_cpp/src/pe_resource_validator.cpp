#include "uncompile/pe_resource_validator.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>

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

void add_issue(
    PEResourceValidationReport& report,
    PEResourceValidationSeverity severity,
    PEResourceValidationCode code,
    std::string message,
    std::size_t type_index,
    std::size_t name_index = 0,
    std::size_t language_index = 0) {

    report.issues.push_back({
        severity,
        code,
        std::move(message),
        type_index,
        name_index,
        language_index
    });
}

template <typename Range>
bool has_duplicate_identifiers(const Range& range) {
    for (std::size_t i = 0; i < range.size(); ++i) {
        for (std::size_t j = i + 1; j < range.size(); ++j) {
            if (identifiers_equal(
                    range[i].identifier,
                    range[j].identifier)) {
                return true;
            }
        }
    }

    return false;
}

} // namespace

PEResourceValidator::PEResourceValidator(
    PEResourceValidationOptions options)
    : options_(std::move(options)) {}

PEResourceValidationReport PEResourceValidator::validate(
    const PEResourceTree& tree) const {

    PEResourceValidationReport report;

    if (tree.types.size() > options_.maximum_types) {
        add_issue(
            report,
            PEResourceValidationSeverity::Error,
            PEResourceValidationCode::ResourceCountExceeded,
            "Resource type count exceeds configured limit.",
            0);
    }

    if (options_.reject_duplicate_identifiers &&
        has_duplicate_identifiers(tree.types)) {
        add_issue(
            report,
            PEResourceValidationSeverity::Error,
            PEResourceValidationCode::DuplicateType,
            "Duplicate resource type identifiers detected.",
            0);
    }

    std::size_t total_names = 0;
    std::size_t total_languages = 0;

    for (std::size_t ti = 0; ti < tree.types.size(); ++ti) {
        const auto& type = tree.types[ti];
        ++report.checked_types;

        if (type.names.empty()) {
            add_issue(
                report,
                PEResourceValidationSeverity::Warning,
                PEResourceValidationCode::EmptyType,
                "Resource type has no resource names.",
                ti);
            continue;
        }

        if (type.names.size() >
            options_.maximum_names -
                std::min(total_names, options_.maximum_names)) {
            add_issue(
                report,
                PEResourceValidationSeverity::Error,
                PEResourceValidationCode::ResourceCountExceeded,
                "Resource name count exceeds configured limit.",
                ti);
        }

        total_names += type.names.size();

        if (options_.reject_duplicate_identifiers &&
            has_duplicate_identifiers(type.names)) {
            add_issue(
                report,
                PEResourceValidationSeverity::Error,
                PEResourceValidationCode::DuplicateName,
                "Duplicate resource name identifiers detected.",
                ti);
        }

        for (std::size_t ni = 0; ni < type.names.size(); ++ni) {
            const auto& name = type.names[ni];
            ++report.checked_names;

            if (name.languages.empty()) {
                const auto severity = options_.require_languages
                    ? PEResourceValidationSeverity::Error
                    : PEResourceValidationSeverity::Warning;

                add_issue(
                    report,
                    severity,
                    PEResourceValidationCode::EmptyLanguage,
                    "Resource name has no language entries.",
                    ti,
                    ni);
                continue;
            }

            if (name.languages.size() >
                options_.maximum_languages -
                    std::min(total_languages, options_.maximum_languages)) {
                add_issue(
                    report,
                    PEResourceValidationSeverity::Error,
                    PEResourceValidationCode::ResourceCountExceeded,
                    "Resource language count exceeds configured limit.",
                    ti,
                    ni);
            }

            total_languages += name.languages.size();

            if (options_.reject_duplicate_identifiers &&
                has_duplicate_identifiers(name.languages)) {
                add_issue(
                    report,
                    PEResourceValidationSeverity::Error,
                    PEResourceValidationCode::DuplicateLanguage,
                    "Duplicate resource language identifiers detected.",
                    ti,
                    ni);
            }

            for (std::size_t li = 0;
                 li < name.languages.size();
                 ++li) {

                const auto& language = name.languages[li];
                ++report.checked_languages;

                if (options_.require_valid_payloads &&
                    !language.data.is_valid()) {
                    add_issue(
                        report,
                        PEResourceValidationSeverity::Error,
                        PEResourceValidationCode::InvalidPayload,
                        "Resource payload has not passed validation.",
                        ti,
                        ni,
                        li);
                } else if (language.data.declared_size != 0 &&
                           !language.data.has_file_mapping()) {
                    add_issue(
                        report,
                        PEResourceValidationSeverity::Error,
                        PEResourceValidationCode::MissingPayloadMapping,
                        "Non-empty resource payload has no file mapping.",
                        ti,
                        ni,
                        li);
                }
            }
        }
    }

    return report;
}

} // namespace uncompile
