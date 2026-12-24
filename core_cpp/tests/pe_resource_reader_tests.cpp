#include <gtest/gtest.h>

#include "uncompile/pe_resource_reader.hpp"

#include <type_traits>

namespace uncompile::tests {
namespace {

TEST(PEResourceReaderTests, ReaderTypeIsAvailable) {
    static_assert(
        std::is_class_v<PEResourceReader>,
        "PEResourceReader must be a class"
    );
}

} // namespace
} // namespace uncompile::tests
