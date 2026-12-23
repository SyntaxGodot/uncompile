#include "uncompile/binary_detector.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>

namespace uncompile {
namespace {

std::uint8_t byte_at(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return std::to_integer<std::uint8_t>(data[offset]);
}

bool matches(
    std::span<const std::byte> data,
    std::size_t offset,
    std::span<const std::uint8_t> signature
) noexcept {
    if (offset > data.size() ||
        signature.size() > data.size() - offset) {
        return false;
    }

    for (std::size_t i = 0; i < signature.size(); ++i) {
        if (byte_at(data, offset + i) != signature[i]) {
            return false;
        }
    }

    return true;
}

std::uint32_t read_u32_le(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint32_t>(byte_at(data, offset))
        | (static_cast<std::uint32_t>(byte_at(data, offset + 1)) << 8U)
        | (static_cast<std::uint32_t>(byte_at(data, offset + 2)) << 16U)
        | (static_cast<std::uint32_t>(byte_at(data, offset + 3)) << 24U);
}

FormatDetection result(
    BinaryFormat format,
    DetectionConfidence confidence,
    DetectionMethod method,
    const char* description
) {
    return FormatDetection{
        format,
        confidence,
        method,
        description
    };
}

bool contains_ascii(
    std::span<const std::byte> data,
    std::string_view needle
) noexcept {
    if (needle.empty() || needle.size() > data.size()) {
        return false;
    }

    for (std::size_t i = 0; i <= data.size() - needle.size(); ++i) {
        bool found = true;

        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (byte_at(data, i + j) !=
                static_cast<std::uint8_t>(
                    static_cast<unsigned char>(needle[j]))) {
                found = false;
                break;
            }
        }

        if (found) {
            return true;
        }
    }

    return false;
}

} // namespace

BinaryDetector::BinaryDetector(
    BinaryDetectionOptions options
) noexcept
    : options_(options) {}

const BinaryDetectionOptions&
BinaryDetector::options() const noexcept {
    return options_;
}

std::expected<FormatDetection, BinaryDetectionError>
BinaryDetector::detect(
    std::span<const std::byte> data
) const {
    if (data.empty()) {
        return std::unexpected(BinaryDetectionError{
            BinaryDetectionErrorCode::EmptyInput,
            "Cannot detect the format of an empty input"
        });
    }

    // Check strong, unambiguous signatures first.
    const auto pe = detect_pe(data);
    if (pe.detected()) {
        return pe;
    }

    const auto elf = detect_elf(data);
    if (elf.detected()) {
        return elf;
    }

    if (options_.detect_macho) {
        const auto macho = detect_macho(data);
        if (macho.detected()) {
            return macho;
        }
    }

    if (options_.detect_wasm) {
        const auto wasm = detect_wasm(data);
        if (wasm.detected()) {
            return wasm;
        }
    }

    if (options_.detect_apk) {
        const auto apk = detect_apk(data);
        if (apk.detected()) {
            return apk;
        }
    }

    return FormatDetection{};
}

std::expected<FormatDetection, BinaryDetectionError>
BinaryDetector::detect_format(
    std::span<const std::byte> data
) {
    return BinaryDetector{}.detect(data);
}

FormatDetection BinaryDetector::detect_pe(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 2> mz{0x4D, 0x5A};
    constexpr std::array<std::uint8_t, 4> signature{
        0x50, 0x45, 0x00, 0x00
    };

    if (!matches(data, 0, mz)) {
        return {};
    }

    if (data.size() < 0x40) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "MZ signature found, but DOS header is incomplete"
        );
    }

    const std::uint32_t pe_offset = read_u32_le(data, 0x3C);

    if (pe_offset > data.size() ||
        data.size() - pe_offset < signature.size()) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "MZ signature found, but PE header offset is invalid"
        );
    }

    if (!matches(data, pe_offset, signature)) {
        return {};
    }

    return result(
        BinaryFormat::PortableExecutable,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "PE signature and DOS header offset validated"
    );
}

FormatDetection BinaryDetector::detect_elf(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 4> signature{
        0x7F, 0x45, 0x4C, 0x46
    };

    if (!matches(data, 0, signature)) {
        return {};
    }

    if (data.size() < 16) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "ELF identification header is incomplete"
        );
    }

    const std::uint8_t elf_class = byte_at(data, 4);
    const std::uint8_t encoding = byte_at(data, 5);
    const std::uint8_t version = byte_at(data, 6);

    if ((elf_class != 1 && elf_class != 2) ||
        (encoding != 1 && encoding != 2) ||
        version != 1) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "ELF magic found, but identification fields are invalid"
        );
    }

    const std::size_t header_size =
        elf_class == 1 ? 52U : 64U;

    if (data.size() < header_size) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "ELF identification is valid, but the ELF header is truncated"
        );
    }

    return result(
        BinaryFormat::ELF,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "ELF identification and header size validated"
    );
}

FormatDetection BinaryDetector::detect_macho(
    std::span<const std::byte> data
) const noexcept {
    if (data.size() < 4) {
        return {};
    }

    constexpr std::array<std::array<std::uint8_t, 4>, 4> magics{{
        {{0xFE, 0xED, 0xFA, 0xCE}},
        {{0xCE, 0xFA, 0xED, 0xFE}},
        {{0xFE, 0xED, 0xFA, 0xCF}},
        {{0xCF, 0xFA, 0xED, 0xFE}}
    }};

    for (const auto& magic : magics) {
        if (matches(data, 0, magic)) {
            return result(
                BinaryFormat::MachO,
                DetectionConfidence::High,
                DetectionMethod::MagicBytes,
                "Mach-O executable magic recognized"
            );
        }
    }

    // Universal/fat Mach-O containers.
    constexpr std::array<std::uint8_t, 4> fat_be{
        0xCA, 0xFE, 0xBA, 0xBE
    };

    constexpr std::array<std::uint8_t, 4> fat_le{
        0xBE, 0xBA, 0xFE, 0xCA
    };

    if (matches(data, 0, fat_be) || matches(data, 0, fat_le)) {
        return result(
            BinaryFormat::MachO,
            DetectionConfidence::Medium,
            DetectionMethod::MagicBytes,
            "Universal Mach-O container signature recognized"
        );
    }

    return {};
}

FormatDetection BinaryDetector::detect_wasm(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 4> signature{
        0x00, 0x61, 0x73, 0x6D
    };

    if (!matches(data, 0, signature)) {
        return {};
    }

    if (data.size() < 8) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "WebAssembly magic found, but version is truncated"
        );
    }

    // WebAssembly version 1 is encoded as 01 00 00 00.
    constexpr std::array<std::uint8_t, 4> version{
        0x01, 0x00, 0x00, 0x00
    };

    if (!matches(data, 4, version)) {
        return result(
            BinaryFormat::Unknown,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "WebAssembly magic found with unsupported version"
        );
    }

    return result(
        BinaryFormat::WebAssembly,
        DetectionConfidence::Certain,
        DetectionMethod::HeaderValidation,
        "WebAssembly version 1 header validated"
    );
}

FormatDetection BinaryDetector::detect_apk(
    std::span<const std::byte> data
) const noexcept {
    // APK is a ZIP-based package. Look for a ZIP local-file
    // header or end-of-central-directory record.
    constexpr std::array<std::uint8_t, 4> local_header{
        0x50, 0x4B, 0x03, 0x04
    };

    constexpr std::array<std::uint8_t, 4> empty_archive{
        0x50, 0x4B, 0x05, 0x06
    };

    if (!matches(data, 0, local_header) &&
        !matches(data, 0, empty_archive)) {
        return {};
    }

    const std::size_t scan_size =
        std::min(data.size(), options_.maximum_scan_size);

    const auto scanned = data.first(scan_size);

    const bool has_manifest =
        contains_ascii(scanned, "AndroidManifest.xml");

    const bool has_dex =
        contains_ascii(scanned, "classes.dex");

    const bool has_resources =
        contains_ascii(scanned, "resources.arsc");

    if (has_manifest && (has_dex || has_resources)) {
        return result(
            BinaryFormat::APK,
            DetectionConfidence::Medium,
            DetectionMethod::StructuralValidation,
            "ZIP package contains Android-specific entry markers"
        );
    }

    return {};
}

} // namespace uncompile
