#include <gtest/gtest.h>

#include "uncompile/pe_resource_index.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceIndexTests, IndexTypeIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceIndex>,
        "PEResourceIndex must be a class"
    );
}

} // namespace
} // namespace uncompile::tests
