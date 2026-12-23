#pragma once

#include "uncompile/pe_resource_tree.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace uncompile {

enum class PEResourceValidationSeverity {
    Warning,
    Error
};

enum class PEResourceValidationCode {
    DuplicateType,
    DuplicateName,
    DuplicateLanguage,
    EmptyType,
    EmptyName,
    EmptyLanguage,
    InvalidPayload,
    MissingPayloadMapping,
    ResourceCountExceeded,
    ExcessiveNesting
};

struct PEResourceValidationIssue {
    PEResourceValidationSeverity severity{
        PEResourceValidationSeverity::Error
    };

    PEResourceValidationCode code{
        PEResourceValidationCode::InvalidPayload
    };

    std::string message;
    std::size_t type_index{0};
    std::size_t name_index{0};
    std::size_t language_index{0};
};

struct PEResourceValidationOptions {
    std::size_t maximum_types{4096};
    std::size_t maximum_names{65536};
    std::size_t maximum_languages{262144};

    bool require_languages{true};
    bool require_valid_payloads{true};
    bool reject_duplicate_identifiers{true};
};

struct PEResourceValidationReport {
    std::vector<PEResourceValidationIssue> issues;

    std::size_t checked_types{0};
    std::size_t checked_names{0};
    std::size_t checked_languages{0};

    [[nodiscard]] bool valid() const noexcept {
        for (const auto& issue : issues) {
            if (issue.severity ==
                PEResourceValidationSeverity::Error) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] std::size_t error_count() const noexcept {
        std::size_t count = 0;
        for (const auto& issue : issues) {
            if (issue.severity ==
                PEResourceValidationSeverity::Error) {
                ++count;
            }
        }
        return count;
    }
};

class PEResourceValidator {
public:
    explicit PEResourceValidator(
        PEResourceValidationOptions options = {});

    [[nodiscard]] PEResourceValidationReport validate(
        const PEResourceTree& tree) const;

private:
    PEResourceValidationOptions options_;
};

} // namespace uncompile
