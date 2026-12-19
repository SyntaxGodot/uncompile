#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace uncompile {

/// Identifies a supported binary container format.
enum class BinaryFormat : std::uint8_t {
    Unknown = 0,
    PortableExecutable,
    ELF,
    APK,
    MachO,
    WebAssembly,
    NintendoRom
};

/// Describes the processor architecture.
enum class Architecture : std::uint8_t {
    Unknown = 0,
    X86,
    X86_64,
    ARM,
    ARM64,
    MIPS,
    MIPS64,
    PowerPC,
    PowerPC64,
    RISC_V32,
    RISC_V64,
    WebAssembly32,
    WebAssembly64
};

/// Describes the binary address width.
enum class Bitness : std::uint8_t {
    Unknown = 0,
    Bits32 = 32,
    Bits64 = 64
};

/// Describes the byte ordering of a binary.
enum class BinaryEndianness : std::uint8_t {
    Unknown = 0,
    Little,
    Big
};

/// Describes the executable or object-file classification.
enum class BinaryKind : std::uint8_t {
    Unknown = 0,
    Executable,
    SharedLibrary,
    RelocatableObject,
    CoreDump,
    Driver,
    Firmware,
    Archive,
    Package
};

/// Describes the result of binary format identification.
enum class DetectionConfidence : std::uint8_t {
    None = 0,
    Low,
    Medium,
    High,
    Certain
};

/// Identifies the origin of a binary format detection.
enum class DetectionMethod : std::uint8_t {
    None = 0,
    MagicBytes,
    HeaderValidation,
    StructuralValidation
};

/// Stores the result of a format detection attempt.
struct FormatDetection {
    BinaryFormat format{BinaryFormat::Unknown};

    DetectionConfidence confidence{
        DetectionConfidence::None
    };

    DetectionMethod method{
        DetectionMethod::None
    };

    std::string description;

    [[nodiscard]]
    bool detected() const noexcept {
        return format != BinaryFormat::Unknown;
    }

    [[nodiscard]]
    bool reliable() const noexcept {
        return confidence == DetectionConfidence::High
            || confidence == DetectionConfidence::Certain;
    }
};

/// Stores architecture and execution metadata.
struct ArchitectureInfo {
    Architecture architecture{Architecture::Unknown};

    Bitness bitness{Bitness::Unknown};

    BinaryEndianness endianness{
        BinaryEndianness::Unknown
    };

    std::uint16_t machine_id{0};

    std::string name;

    [[nodiscard]]
    bool is_64_bit() const noexcept {
        return bitness == Bitness::Bits64;
    }

    [[nodiscard]]
    bool is_32_bit() const noexcept {
        return bitness == Bitness::Bits32;
    }
};

/// Stores normalized metadata shared by binary parsers.
struct BinaryMetadata {
    BinaryFormat format{BinaryFormat::Unknown};

    BinaryKind kind{BinaryKind::Unknown};

    ArchitectureInfo architecture{};

    std::string file_name;

    std::string file_path;

    std::string format_version;

    std::string operating_system;

    std::string subsystem;

    std::uint64_t file_size{0};

    std::uint64_t entry_point{0};

    std::uint64_t image_base{0};

    bool is_stripped{false};

    bool is_position_independent{false};

    bool has_debug_information{false};

    std::vector<std::string> detected_features;

    [[nodiscard]]
    bool has_known_format() const noexcept {
        return format != BinaryFormat::Unknown;
    }

    [[nodiscard]]
    bool has_known_architecture() const noexcept {
        return architecture.architecture
            != Architecture::Unknown;
    }
};

/// Describes a section or segment in a binary.
struct BinaryRegion {
    std::string name;

    std::uint64_t file_offset{0};

    std::uint64_t file_size{0};

    std::uint64_t virtual_address{0};

    std::uint64_t virtual_size{0};

    bool readable{false};

    bool writable{false};

    bool executable{false};

    [[nodiscard]]
    bool contains_file_offset(
        std::uint64_t offset
    ) const noexcept {
        return offset >= file_offset
            && offset - file_offset < file_size;
    }

    [[nodiscard]]
    bool contains_virtual_address(
        std::uint64_t address
    ) const noexcept {
        return address >= virtual_address
            && address - virtual_address < virtual_size;
    }
};

/// Stores a normalized binary analysis summary.
struct BinaryFormatInfo {
    BinaryMetadata metadata{};

    FormatDetection detection{};

    std::vector<BinaryRegion> regions;

    [[nodiscard]]
    std::optional<std::size_t> find_region_by_offset(
        std::uint64_t offset
    ) const noexcept {
        for (std::size_t index = 0;
             index < regions.size();
             ++index) {
            if (regions[index].contains_file_offset(offset)) {
                return index;
            }
        }

        return std::nullopt;
    }

    [[nodiscard]]
    std::optional<std::size_t> find_region_by_address(
        std::uint64_t address
    ) const noexcept {
        for (std::size_t index = 0;
             index < regions.size();
             ++index) {
            if (regions[index].contains_virtual_address(address)) {
                return index;
            }
        }

        return std::nullopt;
    }
};

/// Converts a binary format identifier into a readable name.
[[nodiscard]]
inline const char* to_string(BinaryFormat format) noexcept {
    switch (format) {
        case BinaryFormat::PortableExecutable:
            return "PE";

        case BinaryFormat::ELF:
            return "ELF";

        case BinaryFormat::APK:
            return "APK";

        case BinaryFormat::MachO:
            return "Mach-O";

        case BinaryFormat::WebAssembly:
            return "WebAssembly";

        case BinaryFormat::NintendoRom:
            return "Nintendo ROM";

        case BinaryFormat::Unknown:
        default:
            return "Unknown";
    }
}

/// Converts an architecture identifier into a readable name.
[[nodiscard]]
inline const char* to_string(
    Architecture architecture
) noexcept {
    switch (architecture) {
        case Architecture::X86:
            return "x86";

        case Architecture::X86_64:
            return "x86_64";

        case Architecture::ARM:
            return "ARM";

        case Architecture::ARM64:
            return "ARM64";

        case Architecture::MIPS:
            return "MIPS";

        case Architecture::MIPS64:
            return "MIPS64";

        case Architecture::PowerPC:
            return "PowerPC";

        case Architecture::PowerPC64:
            return "PowerPC64";

        case Architecture::RISC_V32:
            return "RISC-V 32";

        case Architecture::RISC_V64:
            return "RISC-V 64";

        case Architecture::WebAssembly32:
            return "WebAssembly 32";

        case Architecture::WebAssembly64:
            return "WebAssembly 64";

        case Architecture::Unknown:
        default:
            return "Unknown";
    }
}

} // namespace uncompile
