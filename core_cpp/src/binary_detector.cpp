#include "uncompile/binary_detector.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>

namespace uncompile {
namespace {

[[nodiscard]]
std::uint8_t byte_at(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return std::to_integer<std::uint8_t>(data[offset]);
}

[[nodiscard]]
bool matches(
    std::span<const std::byte> data,
    std::size_t offset,
    std::span<const std::uint8_t> signature
) noexcept {
    if (offset > data.size()
        || signature.size() > data.size() - offset) {
        return false;
    }

    for (std::size_t i = 0; i < signature.size(); ++i) {
        if (byte_at(data, offset + i) != signature[i]) {
            return false;
        }
    }

    return true;
}

[[nodiscard]]
std::uint16_t read_u16_le(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        byte_at(data, offset)
        | (static_cast<std::uint16_t>(
            byte_at(data, offset + 1U)
        ) << 8U)
    );
}

[[nodiscard]]
std::uint32_t read_u32_le(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint32_t>(
        byte_at(data, offset)
        | (static_cast<std::uint32_t>(
            byte_at(data, offset + 1U)
        ) << 8U)
        | (static_cast<std::uint32_t>(
            byte_at(data, offset + 2U)
        ) << 16U)
        | (static_cast<std::uint32_t>(
            byte_at(data, offset + 3U)
        ) << 24U)
    );
}

[[nodiscard]]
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
            "Cannot detect the format of empty input"
        });
    }

    if (const auto pe = detect_pe(data); pe.detected()) {
        return pe;
    }

    if (const auto elf = detect_elf(data); elf.detected()) {
        return elf;
    }

    if (options_.detect_macho) {
        if (const auto macho = detect_macho(data);
            macho.detected()) {
            return macho;
        }
    }

    if (options_.detect_wasm) {
        if (const auto wasm = detect_wasm(data);
            wasm.detected()) {
            return wasm;
        }
    }

    if (options_.detect_apk) {
        if (const auto apk = detect_apk(data); apk.detected()) {
            return apk;
        }
    }

    return result(
        BinaryFormat::Unknown,
        DetectionConfidence::None,
        DetectionMethod::None,
        "Unrecognized binary format"
    );
}

FormatDetection BinaryDetector::detect_pe(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 2> mz{
        0x4D, 0x5A
    };

    constexpr std::array<std::uint8_t, 4> pe_signature{
        0x50, 0x45, 0x00, 0x00
    };

    if (!matches(data, 0, mz)) {
        return {};
    }

    if (data.size() < 0x40U) {
        return {};
    }

    const std::uint32_t pe_offset = read_u32_le(data, 0x3CU);

    if (pe_offset > data.size()
        || data.size() - pe_offset < pe_signature.size()) {
        return {};
    }

    if (!matches(data, pe_offset, pe_signature)) {
        return {};
    }

    return result(
        BinaryFormat::PortableExecutable,
        DetectionConfidence::High,
        DetectionMethod::StructuralValidation,
        "Windows Portable Executable signature and header found"
    );
}

FormatDetection BinaryDetector::detect_elf(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 4> signature{
        0x7F, 0x45, 0x4C, 0x46
    };

    if (!matches(data, 0, signature) || data.size() < 16U) {
        return {};
    }

    const std::uint8_t elf_class = byte_at(data, 4);
    const std::uint8_t encoding = byte_at(data, 5);
    const std::uint8_t version = byte_at(data, 6);

    if ((elf_class != 1U && elf_class != 2U)
        || (encoding != 1U && encoding != 2U)
        || version != 1U) {
        return {};
    }

    return result(
        BinaryFormat::ELF,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "ELF identification header found"
    );
}

FormatDetection BinaryDetector::detect_macho(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::array<std::uint8_t, 4>, 4> magics{{
        {{0xFE, 0xED, 0xFA, 0xCE}},
        {{0xCE, 0xFA, 0xED, 0xFE}},
        {{0xFE, 0xED, 0xFA, 0xCF}},
        {{0xCF, 0xFA, 0xED, 0xFE}}
    }};

    constexpr std::array<std::uint8_t, 4> fat_magic{
        0xCA, 0xFE, 0xBA, 0xBE
    };

    constexpr std::array<std::uint8_t, 4> fat_magic_64{
        0xCA, 0xFE, 0xBA, 0xBF
    };

    if (data.size() < 4U) {
        return {};
    }

    for (const auto& magic : magics) {
        if (matches(data, 0, magic)) {
            return result(
                BinaryFormat::MachO,
                DetectionConfidence::High,
                DetectionMethod::MagicBytes,
                "Mach-O binary magic found"
            );
        }
    }

    if (matches(data, 0, fat_magic)
        || matches(data, 0, fat_magic_64)) {
        return result(
            BinaryFormat::MachO,
            DetectionConfidence::Medium,
            DetectionMethod::MagicBytes,
            "Mach-O universal binary signature found"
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

    if (!matches(data, 0, signature) || data.size() < 8U) {
        return {};
    }

    constexpr std::array<std::uint8_t, 4> version_one{
        0x01, 0x00, 0x00, 0x00
    };

    if (!matches(data, 4, version_one)) {
        return {};
    }

    return result(
        BinaryFormat::WebAssembly,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "WebAssembly version 1 module found"
    );
}

FormatDetection BinaryDetector::detect_apk(
    std::span<const std::byte> data
) const noexcept {
    // APK files use ZIP containers. Locate the End of Central
    // Directory record in the permitted trailing scan window.
    constexpr std::array<std::uint8_t, 4> eocd_signature{
        0x50, 0x4B, 0x05, 0x06
    };

    constexpr std::array<std::uint8_t, 4> local_header{
        0x50, 0x4B, 0x03, 0x04
    };

    constexpr std::string_view manifest_name{
        "AndroidManifest.xml"
    };

    if (data.size() < 22U || !matches(data, 0, local_header)) {
        return {};
    }

    const std::size_t scan_size = std::min(
        data.size(),
        options_.maximum_scan_size
    );

    const std::size_t scan_begin = data.size() - scan_size;

    if (scan_size < 22U) {
        return {};
    }

    // The ZIP EOCD record must be located within the last
    // 65,557 bytes, including the maximum ZIP comment.
    const std::size_t maximum_eocd_window = 65557U;
    const std::size_t search_begin = std::max(
        scan_begin,
        data.size() > maximum_eocd_window
            ? data.size() - maximum_eocd_window
            : 0U
    );

    bool found_eocd = false;

    for (std::size_t offset = data.size() - 22U;; --offset) {
        if (matches(data, offset, eocd_signature)) {
            const std::uint16_t comment_length =
                read_u16_le(data, offset + 20U);

            if (comment_length <= data.size() - offset - 22U) {
                found_eocd = true;
                break;
            }
        }

        if (offset == search_begin) {
            break;
        }
    }

    if (!found_eocd) {
        return {};
    }

    const std::string_view content{
        reinterpret_cast<const char*>(data.data() + scan_begin),
        scan_size
    };

    if (content.find(manifest_name) == std::string_view::npos) {
        return {};
    }

    return result(
        BinaryFormat::APK,
        DetectionConfidence::Medium,
        DetectionMethod::StructuralValidation,
        "ZIP package with Android manifest marker found"
    );
}

} // namespace uncompile
