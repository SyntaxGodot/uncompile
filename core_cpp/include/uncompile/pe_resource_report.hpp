#pragma once

#include "uncompile/pe_resource_validator.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace uncompile {

struct PEResourceTypeReport {
    PEResourceIdentifier identifier;
    std::size_t name_count{0};
    std::size_t language_count{0};
    std::uint64_t total_payload_bytes{0};
};

struct PEResourceReport {
    std::size_t type_count{0};
    std::size_t name_count{0};
    std::size_t language_count{0};

    std::uint64_t total_payload_bytes{0};
    std::uint64_t largest_payload_bytes{0};

    std::vector<PEResourceTypeReport> types;
    PEResourceValidationReport validation;

    [[nodiscard]] bool valid() const noexcept {
        return validation.valid();
    }
};

struct PEResourceReportOptions {
    bool include_type_details{true};
    bool include_validation{true};
};

class PEResourceReportBuilder {
public:
    explicit PEResourceReportBuilder(
        PEResourceReportOptions options = {});

    [[nodiscard]] PEResourceReport build(
        const PEResourceTree& tree,
        const PEResourceValidationReport* validation = nullptr) const;

private:
    PEResourceReportOptions options_;
};

[[nodiscard]] std::string to_string(
    PEResourceValidationSeverity severity);

[[nodiscard]] std::string to_string(
    PEResourceValidationCode code);

} // namespace uncompile
