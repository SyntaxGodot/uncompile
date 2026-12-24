#include <gtest/gtest.h>

#include "uncompile/pe_rva_mapper.hpp"

#include <cstdint>
#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PERvaMapperTests, MapperTypeIsDeclared) {
    static_assert(
        std::is_class_v<PERvaMapper>,
        "PERvaMapper must be a class"
    );
}

TEST(PERvaMapperTests, MappingOptionsAreDefaultConstructible) {
    static_assert(
        std::is_default_constructible_v<PERvaMapperOptions>,
        "PERvaMapperOptions must be default constructible"
    );

    const PERvaMapperOptions options{};
    (void)options;
}

TEST(PERvaMapperTests, MapperRejectsUnmappedAddress) {
    const PERvaMapper mapper{};

    EXPECT_FALSE(mapper.rva_to_offset(0xFFFFFFFFU).has_value());
}

TEST(PERvaMapperTests, MapperRejectsZeroLengthRangeWhenUnsupported) {
    const PERvaMapper mapper{};

    const auto result = mapper.rva_range_to_offset(0x1000U, 0U);

    EXPECT_FALSE(result.has_value());
}

} // namespace
} // namespace uncompile::tests
