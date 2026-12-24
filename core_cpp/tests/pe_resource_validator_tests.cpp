#include <gtest/gtest.h>

#include "uncompile/pe_resource_validator.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceValidatorTests, ValidatorIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceValidator>,
        "Validator must be a class"
    );
}

TEST(PEResourceValidatorTests, EmptyTreeIsValid) {
    const PEResourceTree tree{};

    const auto result = PEResourceValidator::validate(tree);

    EXPECT_TRUE(result.is_valid());
}

TEST(PEResourceValidatorTests, EmptyTreeValidationIsDeterministic) {
    const PEResourceTree tree{};

    const auto first = PEResourceValidator::validate(tree);
    const auto second = PEResourceValidator::validate(tree);

    EXPECT_EQ(first.is_valid(), second.is_valid());
    EXPECT_EQ(first.errors.size(), second.errors.size());
}

TEST(PEResourceValidatorTests, ValidationDoesNotMutateTree) {
    const PEResourceTree tree{};
    const auto original_size = tree.types.size();

    (void)PEResourceValidator::validate(tree);

    EXPECT_EQ(tree.types.size(), original_size);
}

} // namespace
} // namespace uncompile::tests
