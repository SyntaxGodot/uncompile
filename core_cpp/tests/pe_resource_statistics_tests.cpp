#include <gtest/gtest.h>

#include "uncompile/pe_resource_statistics.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceStatisticsTests, BuilderIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceStatisticsBuilder>,
        "Statistics builder must be a class"
    );
}

TEST(PEResourceStatisticsTests, EmptyTreeHasZeroCounts) {
    const PEResourceTree tree{};

    const auto statistics = PEResourceStatisticsBuilder::build(tree);

    EXPECT_EQ(statistics.type_count, 0U);
    EXPECT_EQ(statistics.name_count, 0U);
    EXPECT_EQ(statistics.language_count, 0U);
    EXPECT_EQ(statistics.resource_count, 0U);
}

TEST(PEResourceStatisticsTests, EmptyTreeResultsAreDeterministic) {
    const PEResourceTree tree{};

    const auto first = PEResourceStatisticsBuilder::build(tree);
    const auto second = PEResourceStatisticsBuilder::build(tree);

    EXPECT_EQ(first.type_count, second.type_count);
    EXPECT_EQ(first.name_count, second.name_count);
    EXPECT_EQ(first.language_count, second.language_count);
    EXPECT_EQ(first.resource_count, second.resource_count);
}

TEST(PEResourceStatisticsTests, EmptyTreeHasNoPayloadBytes) {
    const PEResourceTree tree{};

    const auto statistics = PEResourceStatisticsBuilder::build(tree);

    EXPECT_EQ(statistics.total_declared_bytes, 0U);
}

} // namespace
} // namespace uncompile::tests
