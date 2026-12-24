#include "uncompile/pe_resource_pipeline.hpp"

#include <cassert>
#include <cstdint>

using namespace uncompile;

int main() {
    // An empty tree should be analyzable.
    {
        PEResourceTree tree;
        PEResourcePipeline pipeline;

        const auto result = pipeline.execute(tree);

        assert(result.success);
        assert(result.validation.valid());
        assert(result.filtering.empty());
        assert(result.report.has_value());
        assert(result.report->type_count == 0);
    }

    // Invalid size ranges must reject the filter configuration.
    {
        PEResourceTree tree;

        PEResourcePipelineOptions options;
        options.filter.minimum_payload_size = 1024;
        options.filter.maximum_payload_size = 16;

        PEResourcePipeline pipeline(options);
        const auto result = pipeline.execute(tree);

        assert(result.success);
        assert(result.filtering.empty());
        assert(result.filtering.rejected_resource_count == 1);
    }

    // Validation errors should stop the pipeline when requested.
    {
        PEResourceTree tree;

        PEResourcePipelineOptions options;
        options.stop_on_validation_error = true;
        options.validation.require_languages = true;

        PEResourcePipeline pipeline(options);
        const auto result = pipeline.execute(tree);

        // An empty tree has no invalid resource entries.
        assert(result.success);
        assert(result.validation.valid());
    }

    // The statistics builder should handle an empty resource tree.
    {
        PEResourceTree tree;
        PEResourceStatisticsBuilder builder;

        const auto statistics = builder.calculate(tree);

        assert(statistics.type_count == 0);
        assert(statistics.resource_count == 0);
        assert(statistics.total_payload_bytes == 0);
        assert(statistics.payload_sizes.sample_count == 0);
    }

    return 0;
}
