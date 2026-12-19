#include "uncompile/binary_detector.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>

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
        | (static_cast<std::uint32_t>(byte_at(data, offset + 1U)) << 8U)
        | (static_cast<std::uint32_t>(byte_at(data, offset + 2U)) << 16U)
        | (static_cast<std::uint32_t>(byte_at(data, offset + 3U)) << 24U);
}

FormatDetection result(
    BinaryFormat format,
    DetectionConfidence confidence,
    DetectionMethod method,
    std::string description
) {
    return FormatDetection{
        format,
        confidence,
        method,
        std::move(description)
    };
}

bool contains_marker(
    std::span<const std::byte> data,
    std::string_view marker
) noexcept {
    if (marker.empty() || marker.size() > data.size()) {
        return false;
    }

    for (std::size_t i = 0; i <= data.size() - marker.size(); ++i) {
        bool found = true;

        for (std::size_t j = 0; j < marker.size(); ++j) {
            if (byte_at(data, i + j) !=
                static_cast<std::uint8_t>(
                    static_cast<unsigned char>(marker[j])
                )) {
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
BinaryDetector::detect_format(
    std::span<const std::byte> data
) {
    return BinaryDetector{}.detect(data);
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

    // Detection order matters: APK is a ZIP-based package.
    if (options_.detect_apk) {
        auto detection = detect_apk(data);
        if (detection.detected()) {
            return detection;
        }
    }

    auto pe = detect_pe(data);
    if (pe.detected()) {
        return pe;
    }

    auto elf = detect_elf(data);
    if (elf.detected()) {
        return elf;
    }

    if (options_.detect_macho) {
        auto macho = detect_macho(data);
        if (macho.detected()) {
            return macho;
        }
    }

    if (options_.detect_wasm) {
        auto wasm = detect_wasm(data);
        if (wasm.detected()) {
            return wasm;
        }
    }

    return result(
        BinaryFormat::Unknown,
        DetectionConfidence::None,
        DetectionMethod::None,
        "No supported binary format signature detected"
    );
}

FormatDetection BinaryDetector::detect_pe(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 2> dos_magic{
        0x4D, 0x5A
    };

    if (!matches(data, 0, dos_magic) || data.size() < 0x40U) {
        return {};
    }

    const std::uint32_t pe_offset = read_u32_le(data, 0x3CU);

    constexpr std::array<std::uint8_t, 4> pe_magic{
        0x50, 0x45, 0x00, 0x00
    };

    if (pe_offset > data.size() ||
        data.size() - pe_offset < pe_magic.size() + 20U) {
        return {};
    }

    if (!matches(data, pe_offset, pe_magic)) {
        return {};
    }

    return result(
        BinaryFormat::PortableExecutable,
        DetectionConfidence::High,
        DetectionMethod::StructuralValidation,
        "PE signature and minimum COFF header structure detected"
    );
}

FormatDetection BinaryDetector::detect_elf(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 4> magic{
        0x7F, 0x45, 0x4C, 0x46
    };

    if (!matches(data, 0, magic) || data.size() < 16U) {
        return {};
    }

    const std::uint8_t class_value = byte_at(data, 4U);
    const std::uint8_t encoding = byte_at(data, 5U);
    const std::uint8_t version = byte_at(data, 6U);

    if ((class_value != 1U && class_value != 2U) ||
        (encoding != 1U && encoding != 2U) ||
        version != 1U) {
        return {};
    }

    return result(
        BinaryFormat::ELF,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "ELF identification header detected"
    );
}

FormatDetection BinaryDetector::detect_macho(
    std::span<const std::byte> data
) const noexcept {
    if (data.size() < 4U) {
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
                "Mach-O executable signature detected"
            );
        }
    }

    // Universal/fat Mach-O signatures.
    constexpr std::array<std::array<std::uint8_t, 4>, 2> fat_magics{{
        {{0xCA, 0xFE, 0xBA, 0xBE}},
        {{0xBE, 0xBA, 0xFE, 0xCA}}
    }};

    for (const auto& magic : fat_magics) {
        if (matches(data, 0, magic)) {
            return result(
                BinaryFormat::MachO,
                DetectionConfidence::Medium,
                DetectionMethod::MagicBytes,
                "Universal Mach-O container signature detected"
            );
        }
    }

    return {};
}

FormatDetection BinaryDetector::detect_wasm(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 4> magic{
        0x00, 0x61, 0x73, 0x6D
    };

    constexpr std::array<std::uint8_t, 4> version{
        0x01, 0x00, 0x00, 0x00
    };

    if (!matches(data, 0, magic) || data.size() < 8U) {
        return {};
    }

    if (!matches(data, 4U, version)) {
        return {};
    }

    return result(
        BinaryFormat::WebAssembly,
        DetectionConfidence::Certain,
        DetectionMethod::HeaderValidation,
        "WebAssembly version 1 module detected"
    );
}

FormatDetection BinaryDetector::detect_apk(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 4> zip_local{
        0x50, 0x4B, 0x03, 0x04
    };

    constexpr std::array<std::uint8_t, 4> zip_empty{
        0x50, 0x4B, 0x05, 0x06
    };

    const bool has_zip_signature =
        matches(data, 0, zip_local) ||
        matches(data, 0, zip_empty);

    if (!has_zip_signature) {
        return {};
    }

    const std::size_t scan_size =
        std::min(data.size(), options_.maximum_scan_size);

    const auto bounded_data = data.first(scan_size);

    const bool has_manifest =
        contains_marker(bounded_data, "AndroidManifest.xml");

    const bool has_dex =
        contains_marker(bounded_data, "classes.dex");

    const bool has_resources =
        contains_marker(bounded_data, "resources.arsc");

    if (has_manifest && (has_dex || has_resources)) {
        return result(
            BinaryFormat::APK,
            DetectionConfidence::Medium,
            DetectionMethod::StructuralValidation,
            "ZIP package contains Android application markers"
        );
    }

    return {};
}

} // namespace uncompile
