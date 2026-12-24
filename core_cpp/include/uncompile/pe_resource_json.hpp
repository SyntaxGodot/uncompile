#pragma once

#include "uncompile/pe_resource_report.hpp"

#include <cstddef>
#include <string>

namespace uncompile {

struct PEResourceJsonOptions {
    bool pretty{true};
    bool include_type_details{true};
    bool include_validation_issues{true};
    std::size_t indentation_width{2};
};

class PEResourceJsonSerializer {
public:
    explicit PEResourceJsonSerializer(
        PEResourceJsonOptions options = {});

    [[nodiscard]] std::string serialize(
        const PEResourceReport& report) const;

private:
    PEResourceJsonOptions options_;
};

} // namespace uncompile
