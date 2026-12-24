#pragma once

#include "uncompile/pe_resource_filter.hpp"
#include "uncompile/pe_resource_report.hpp"
#include "uncompile/pe_resource_statistics.hpp"
#include "uncompile/pe_resource_validator.hpp"

#include <optional>
#include <string>

namespace uncompile {

struct PEResourcePipelineOptions {
    PEResourceValidationOptions validation;
    PEResourceFilter filter;
    PEResourceStatisticsOptions statistics;
    PEResourceReportOptions report;

    bool stop_on_validation_error{false};
};

struct PEResourcePipelineResult {
    bool success{false};
    std::string error;

    PEResourceValidationReport validation;
    PEResourceFilterResult filtering;
    PEResourceStatistics statistics;
    std::optional<PEResourceReport> report;
};

class PEResourcePipeline {
public:
    explicit PEResourcePipeline(
        PEResourcePipelineOptions options = {});

    [[nodiscard]] PEResourcePipelineResult execute(
        const PEResourceTree& tree) const;

private:
    PEResourcePipelineOptions options_;
};

} // namespace uncompile
