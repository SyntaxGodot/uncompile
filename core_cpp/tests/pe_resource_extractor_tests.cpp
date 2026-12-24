#include <gtest/gtest.h>

#include "uncompile/pe_resource_extractor.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceExtractorTests, ExtractorTypeIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceExtractor>,
        "PEResourceExtractor must be a class"
    );
}

} // namespace
} // namespace uncompile::tests
