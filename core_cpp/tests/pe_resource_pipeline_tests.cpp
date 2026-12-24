#include <gtest/gtest.h>

#include "uncompile/pe_resource_filter.hpp"
#include "uncompile/pe_resource_pipeline.hpp"
#include "uncompile/pe_resource_statistics.hpp"
#include "uncompile/pe_resource_validator.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourcePipelineTests, EmptyTreeCanBeDefaultConstructed) {
    PEResourceTree tree;

    EXPECT_TRUE(tree.types.empty());
}

TEST(PEResourcePipelineTests, ValidatorAcceptsEmptyTree) {
    const PEResourceTree tree;

    const auto result = PEResourceValidator::validate(tree);

    EXPECT_TRUE(result.is_valid());
}

TEST(PEResourcePipelineTests, StatisticsHandleEmptyTree) {
    const PEResourceTree tree;

    const auto statistics = PEResourceStatisticsBuilder::build(tree);

    EXPECT_EQ(statistics.type_count, 0U);
    EXPECT_EQ(statistics.name_count, 0U);
    EXPECT_EQ(statistics.language_count, 0U);
    EXPECT_EQ(statistics.resource_count, 0U);
}

TEST(PEResourcePipelineTests, FilterHandlesEmptyTree) {
    const PEResourceTree tree;
    const PEResourceFilter filter;

    const auto result = PEResourceFilterEngine::apply(tree, filter);

    EXPECT_TRUE(result.tree.types.empty());
    EXPECT_EQ(result.matched_count, 0U);
}

TEST(PEResourcePipelineTests, PipelineHandlesEmptyTree) {
    const PEResourceTree tree;
    const PEResourcePipeline pipeline;

    const auto result = pipeline.run(tree);

    EXPECT_TRUE(result.validation.is_valid());
    EXPECT_EQ(result.statistics.type_count, 0U);
    EXPECT_EQ(result.statistics.resource_count, 0U);
}

TEST(PEResourcePipelineTests, TreeIsConstReadable) {
    static_assert(
        std::is_copy_constructible_v<PEResourceTree>,
        "PEResourceTree should be copy constructible"
    );

    const PEResourceTree tree;
    EXPECT_TRUE(tree.types.empty());
}

} // namespace
} // namespace uncompile::tests
