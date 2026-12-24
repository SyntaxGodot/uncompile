#include <gtest/gtest.h>

#include "uncompile/pe_resource_json.hpp"

#include <string>
#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceJsonTests, SerializerTypeIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceJsonSerializer>,
        "Serializer must be a class"
    );
}

TEST(PEResourceJsonTests, EmptyTreeSerializationIsDeterministic) {
    const PEResourceTree tree{};

    const auto first = PEResourceJsonSerializer::serialize(tree);
    const auto second = PEResourceJsonSerializer::serialize(tree);

    EXPECT_EQ(first, second);
}

TEST(PEResourceJsonTests, EmptyTreeSerializationIsNotEmpty) {
    const PEResourceTree tree{};

    const auto json = PEResourceJsonSerializer::serialize(tree);

    EXPECT_FALSE(json.empty());
}

TEST(PEResourceJsonTests, SerializedOutputHasJsonObjectDelimiters) {
    const PEResourceTree tree{};

    const auto json = PEResourceJsonSerializer::serialize(tree);

    ASSERT_GE(json.size(), 2U);
    EXPECT_EQ(json.front(), '{');
    EXPECT_EQ(json.back(), '}');
}

} // namespace
} // namespace uncompile::tests
