#include "uncompile/binary_reader.hpp"
#include "uncompile/binary_format.hpp"
#include "uncompile/binary_detector.hpp"
#include "uncompile/pe_parser.hpp"
#include "uncompile/elf_parser.hpp"
#include "uncompile/string_extractor.hpp"
#include "uncompile/symbol_extractor.hpp"

#include <type_traits>

namespace {

static_assert(std::is_class_v<uncompile::BinaryReader>);
static_assert(std::is_class_v<uncompile::BinaryMetadata>);
static_assert(std::is_class_v<uncompile::FormatDetection>);
static_assert(std::is_class_v<uncompile::PEParser>);
static_assert(std::is_class_v<uncompile::ELFParser>);
static_assert(std::is_class_v<uncompile::ELFImage>);
static_assert(std::is_class_v<uncompile::StringExtractor>);
static_assert(std::is_class_v<uncompile::SymbolExtractor>);

static_assert(std::is_enum_v<uncompile::BinaryFormat>);
static_assert(std::is_enum_v<uncompile::Architecture>);
static_assert(std::is_enum_v<uncompile::Bitness>);

} // namespace

int main() {
    // Header/API compilation smoke test.
    // Behavioral tests will be added as the parser interfaces stabilize.
    return 0;
}
