#include "uncompile/pe_imports.hpp"

#include <cassert>
#include <cstddef>
#include <expected>
#include <span>
#include <vector>

namespace {

using namespace uncompile;

void test_empty_input_is_rejected() {
    PEImportParser parser;
    PEImage image{};

    const std::vector<std::byte> bytes;

    const auto result = parser.parse(
        std::span<const std::byte>(bytes),
        image
    );

    assert(!result.has_value());
}

void test_missing_import_directory_returns_empty_result() {
    PEImportParser parser;
    PEImage image{};

    const std::vector<std::byte> bytes{
        std::byte{0x4D},
        std::byte{0x5A}
    };

    const auto result = parser.parse(
        std::span<const std::byte>(bytes),
        image
    );

    assert(result.has_value());
    assert(result->libraries.empty());
    assert(result->total_imports == 0);
}

void test_directory_with_invalid_rva_is_rejected() {
    PEImportParser parser;
    PEImage image{};

    PEDataDirectory directory{};
    directory.virtual_address = 0xFFFFFFF0U;
    directory.size = 40;

    image.optional_header.data_directories.resize(2);
    image.optional_header.data_directories[1] = directory;

    const std::vector<std::byte> bytes(64, std::byte{0});

    const auto result = parser.parse(
        std::span<const std::byte>(bytes),
        image
    );

    assert(!result.has_value());
}

void test_import_directory_with_truncated_descriptor_is_rejected() {
    PEImportParser parser;
    PEImage image{};

    PEDataDirectory directory{};
    directory.virtual_address = 0x1000U;
    directory.size = 40;

    image.optional_header.data_directories.resize(2);
    image.optional_header.data_directories[1] = directory;

    // The default PEImage has no sections mapping this RVA.
    const std::vector<std::byte> bytes(64, std::byte{0});

    const auto result = parser.parse(
        std::span<const std::byte>(bytes),
        image
    );

    assert(!result.has_value());
}

} // namespace

int main() {
    test_empty_input_is_rejected();
    test_missing_import_directory_returns_empty_result();
    test_directory_with_invalid_rva_is_rejected();
    test_import_directory_with_truncated_descriptor_is_rejected();

    return 0;
}
