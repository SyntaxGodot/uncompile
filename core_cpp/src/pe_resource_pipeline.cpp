#include "uncompile/pe_resource_pipeline.hpp"

#include <exception>
#include <utility>

namespace uncompile {

PEResourcePipeline::PEResourcePipeline(
    PEResourcePipelineOptions options)
    : options_(std::move(options)) {}

PEResourcePipelineResult PEResourcePipeline::execute(
    const PEResourceTree& tree) const {

    PEResourcePipelineResult result;

    try {
        PEResourceValidator validator(options_.validation);
        result.validation = validator.validate(tree);

        if (options_.stop_on_validation_error &&
            !result.validation.valid()) {
            result.error =
                "Resource validation failed; pipeline stopped by configuration.";
            return result;
        }

        PEResourceFilterEngine filter_engine;
        result.filtering = filter_engine.apply(
            tree,
            options_.filter);

        PEResourceStatisticsBuilder statistics_builder(
            options_.statistics);

        result.statistics = statistics_builder.calculate(tree);

        PEResourceReportBuilder report_builder(options_.report);

        result.report = report_builder.build(
            tree,
            &result.validation);

        result.success = true;
        return result;

    } catch (const std::exception& exception) {
        result.error = exception.what();
    } catch (...) {
        result.error = "Unknown exception during PE resource analysis.";
    }

    result.success = false;
    return result;
}

} // namespace uncompile
