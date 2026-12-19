#include "uncompile/binary_detector.hpp"
#include "uncompile/binary_format.hpp"
#include "uncompile/binary_reader.hpp"
#include "uncompile/string_extractor.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <vector>

namespace {

using uncompile::BinaryDetector;
using uncompile::BinaryDetectorOptions;
using uncompile::BinaryFormat;
using uncompile::BinaryReader;
using uncompile::ByteOrder;
using uncompile::StringExtractor;
using uncompile::StringExtractorOptions;

std::vector<std::byte> make_elf64_header() {
    std::vector<std::byte> bytes(64, std::byte{0});

    bytes[0] = std::byte{0x7f};
    bytes[1] = std::byte{'E'};
    bytes[2] = std::byte{'L'};
    bytes[3] = std::byte{'F'};
    bytes[4] = std::byte{2};
    bytes[5] = std::byte{1};
    bytes[6] = std::byte{1};

    return bytes;
}

std::vector<std::byte> make_pe_dos_header() {
    std::vector<std::byte> bytes(128, std::byte{0});

    bytes[0] = std::byte{'M'};
    bytes[1] = std::byte{'Z'};

    // e_lfanew = 64
    bytes[60] = std::byte{64};

    // PE signature
    bytes[64] = std::byte{'P'};
    bytes[65] = std::byte{'E'};
    bytes[66] = std::byte{0};
    bytes[67] = std::byte{0};

    // AMD64 machine
    bytes[68] = std::byte{0x64};
    bytes[69] = std::byte{0x86};

    return bytes;
}

void test_binary_reader() {
    const std::array<std::byte, 4> bytes{
        std::byte{0x78},
        std::byte{0x56},
        std::byte{0x34},
        std::byte{0x12}
    };

    BinaryReader reader(
        std::span<const std::byte>(bytes),
        ByteOrder::LittleEndian
    );

    const auto value = reader.read_u32();

    assert(value.has_value());
    assert(*value == 0x12345678U);

    const auto truncated = reader.read_u8();
    assert(!truncated.has_value());
}

void test_elf_detection() {
    const auto bytes = make_elf64_header();

    BinaryDetector detector;
    const auto result = detector.detect(bytes);

    assert(result.has_value());
    assert(result->format == BinaryFormat::ELF);
}

void test_pe_detection() {
    const auto bytes = make_pe_dos_header();

    BinaryDetector detector;
    const auto result = detector.detect(bytes);

    assert(result.has_value());
    assert(result->format == BinaryFormat::PE);
}

void test_unknown_detection() {
    const std::array<std::byte, 8> bytes{
        std::byte{'N'},
        std::byte{'O'},
        std::byte{'T'},
        std::byte{'B'},
        std::byte{'I'},
        std::byte{'N'},
        std::byte{'A'},
        std::byte{'R'}
    };

    BinaryDetector detector;
    const auto result = detector.detect(bytes);

    assert(!result.has_value());
}

void test_ascii_string_extraction() {
    const std::array<std::byte, 16> bytes{
        std::byte{'H'},
        std::byte{'e'},
        std::byte{'l'},
        std::byte{'l'},
        std::byte{'o'},
        std::byte{0},
        std::byte{0},
        std::byte{'W'},
        std::byte{'o'},
        std::byte{'r'},
        std::byte{'l'},
        std::byte{'d'},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0}
    };

    StringExtractorOptions options;
    options.minimum_length = 4;

    StringExtractor extractor(options);
    const auto strings = extractor.extract(bytes);

    assert(!strings.empty());

    bool found_hello = false;
    bool found_world = false;

    for (const auto& item : strings) {
        if (item.value == "Hello") {
            found_hello = true;
        }

        if (item.value == "World") {
            found_world = true;
        }
    }

    assert(found_hello);
    assert(found_world);
}

void test_empty_string_input() {
    const std::vector<std::byte> bytes;

    StringExtractor extractor;
    const auto strings = extractor.extract(bytes);

    assert(strings.empty());
}

void test_format_metadata() {
    assert(uncompile::to_string(BinaryFormat::ELF) != nullptr);
    assert(uncompile::to_string(BinaryFormat::PE) != nullptr);
}

} // namespace

int main() {
    test_binary_reader();
    test_elf_detection();
    test_pe_detection();
    test_unknown_detection();
    test_ascii_string_extraction();
    test_empty_string_input();
    test_format_metadata();

    std::cout << "uncompile native core tests passed\n";
    return 0;
}
