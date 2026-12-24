#include <gtest/gtest.h>

#include "uncompile/pe_resource_report.hpp"

#include <string>
#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceReportTests, ReportBuilderIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceReportBuilder>,
        "Report builder must be a class"
    );
}

TEST(PEResourceReportTests, EmptyTreeReportIsDeterministic) {
    const PEResourceTree tree{};

    const auto first = PEResourceReportBuilder::build(tree);
    const auto second = PEResourceReportBuilder::build(tree);

    EXPECT_EQ(first, second);
}

TEST(PEResourceReportTests, EmptyTreeReportIsNotEmpty) {
    const PEResourceTree tree{};

    const auto report = PEResourceReportBuilder::build(tree);

    EXPECT_FALSE(report.empty());
}

TEST(PEResourceReportTests, ReportContainsResourceSummary) {
    const PEResourceTree tree{};

    const auto report = PEResourceReportBuilder::build(tree);

    EXPECT_NE(report.find("Resource"), std::string::npos);
}

} // namespace
} // namespace uncompile::tests
