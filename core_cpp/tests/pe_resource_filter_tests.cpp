#include <gtest/gtest.h>

#include "uncompile/pe_resource_filter.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceFilterTests, FilterEngineIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceFilterEngine>,
        "Filter engine must be a class"
    );
}

TEST(PEResourceFilterTests, FilterCanBeDefaultConstructed) {
    static_assert(
        std::is_default_constructible_v<PEResourceFilter>,
        "PEResourceFilter must be default constructible"
    );

    const PEResourceFilter filter{};
    (void)filter;
}

TEST(PEResourceFilterTests, EmptyTreeProducesEmptyResult) {
    const PEResourceTree tree{};
    const PEResourceFilter filter{};

    const auto result = PEResourceFilterEngine::apply(tree, filter);

    EXPECT_TRUE(result.tree.types.empty());
    EXPECT_EQ(result.matched_count, 0U);
}

TEST(PEResourceFilterTests, FilteringEmptyTreeIsDeterministic) {
    const PEResourceTree tree{};
    const PEResourceFilter filter{};

    const auto first = PEResourceFilterEngine::apply(tree, filter);
    const auto second = PEResourceFilterEngine::apply(tree, filter);

    EXPECT_EQ(first.matched_count, second.matched_count);
    EXPECT_EQ(first.tree.types.size(), second.tree.types.size());
}

} // namespace
} // namespace uncompile::tests
