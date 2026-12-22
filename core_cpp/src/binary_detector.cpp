#include "uncompile/binary_detector.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>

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
    if (offset > data.size() ||
        signature.size() > data.size() - offset) {
        return false;
    }

    for (std::size_t index = 0;
         index < signature.size();
         ++index) {
        if (byte_at(data, offset + index) != signature[index]) {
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
BinaryDetector::detect(
    std::span<const std::byte> data
) const {
    if (data.empty()) {
        return std::unexpected(BinaryDetectionError{
            BinaryDetectionErrorCode::EmptyInput,
            "Cannot detect the format of empty input"
        });
    }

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

    return result(
        BinaryFormat::Unknown,
        DetectionConfidence::None,
        DetectionMethod::None,
        "No supported binary format signature was recognized"
    );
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
        return result(
            BinaryFormat::PortableExecutable,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "MZ signature found, but DOS header is incomplete"
        );
    }

    const std::uint32_t pe_offset = read_u32_le(data, 0x3CU);

    constexpr std::size_t minimum_pe_header_size = 24U;

    if (pe_offset > data.size() ||
        minimum_pe_header_size > data.size() - pe_offset) {
        return result(
            BinaryFormat::PortableExecutable,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "MZ signature found, but PE header offset is invalid"
        );
    }

    if (!matches(data, pe_offset, pe_signature)) {
        return {};
    }

    return result(
        BinaryFormat::PortableExecutable,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "DOS and PE signatures found with a bounded header offset"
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

    if (data.size() < 16U) {
        return result(
            BinaryFormat::ELF,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "ELF magic found, but identification header is incomplete"
        );
    }

    const std::uint8_t class_value = byte_at(data, 4U);
    const std::uint8_t data_value = byte_at(data, 5U);
    const std::uint8_t version = byte_at(data, 6U);

    if ((class_value != 1U && class_value != 2U) ||
        (data_value != 1U && data_value != 2U) ||
        version != 1U) {
        return result(
            BinaryFormat::ELF,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "ELF magic found, but identification fields are invalid"
        );
    }

    const std::size_t header_size =
        class_value == 1U ? 52U : 64U;

    if (data.size() < header_size) {
        return result(
            BinaryFormat::ELF,
            DetectionConfidence::Medium,
            DetectionMethod::HeaderValidation,
            "ELF identification is valid, but the main header is truncated"
        );
    }

    return result(
        BinaryFormat::ELF,
        DetectionConfidence::High,
        DetectionMethod::HeaderValidation,
        "Valid ELF identification and complete main header found"
    );
}

FormatDetection BinaryDetector::detect_macho(
    std::span<const std::byte> data
) const noexcept {
    if (data.size() < 4U) {
        return {};
    }

    constexpr std::array<std::array<std::uint8_t, 4>, 6> signatures{{
        {{0xFE, 0xED, 0xFA, 0xCE}},
        {{0xCE, 0xFA, 0xED, 0xFE}},
        {{0xFE, 0xED, 0xFA, 0xCF}},
        {{0xCF, 0xFA, 0xED, 0xFE}},
        {{0xCA, 0xFE, 0xBA, 0xBE}},
        {{0xBE, 0xBA, 0xFE, 0xCA}}
    }};

    for (const auto& signature : signatures) {
        if (matches(data, 0, signature)) {
            return result(
                BinaryFormat::MachO,
                DetectionConfidence::Medium,
                DetectionMethod::MagicBytes,
                "Recognized Mach-O or universal binary magic"
            );
        }
    }

    return {};
}

FormatDetection BinaryDetector::detect_wasm(
    std::span<const std::byte> data
) const noexcept {
    constexpr std::array<std::uint8_t, 8> signature{
        0x00, 0x61, 0x73, 0x6D,
        0x01, 0x00, 0x00, 0x00
    };

    if (!matches(data, 0, signature)) {
        return {};
    }

    return result(
        BinaryFormat::WebAssembly,
        DetectionConfidence::Certain,
        DetectionMethod::HeaderValidation,
        "WebAssembly magic and version 1 header found"
    );
}

FormatDetection BinaryDetector::detect_apk(
    std::span<const std::byte> data
) const noexcept {
    // APK is a ZIP-based package. Look for a bounded ZIP
    // end-of-central-directory record and Android-specific
    // entries in its central directory.
    constexpr std::array<std::uint8_t, 4> eocd_signature{
        0x50, 0x4B, 0x05, 0x06
    };

    constexpr std::array<std::uint8_t, 4> central_signature{
        0x50, 0x4B, 0x01, 0x02
    };

    constexpr std::array<std::uint8_t, 4> local_signature{
        0x50, 0x4B, 0x03, 0x04
    };

    if (data.size() < 22U || !matches(data, 0, local_signature)) {
        return {};
    }

    const std::size_t scan_limit =
        std::min(data.size(), options_.maximum_scan_size);

    // The ZIP EOCD record can be followed by a comment of
    // at most 65535 bytes. Search backwards in that bounded
    // trailing region.
    const std::size_t search_start =
        data.size() > 65557U ? data.size() - 65557U : 0U;

    std::size_t eocd_offset = data.size();
    bool found_eocd = false;

    for (std::size_t offset = data.size() - 22U + 1U;
         offset-- > search_start;) {
        if (matches(data, offset, eocd_signature)) {
            if (offset + 22U <= data.size()) {
                const std::uint16_t comment_length =
                    read_u16_le(data, offset + 20U);

                if (comment_length <= data.size() - offset - 22U) {
                    eocd_offset = offset;
                    found_eocd = true;
                    break;
                }
            }
        }
    }

    if (!found_eocd) {
        return {};
    }

    const std::uint16_t entries =
        read_u16_le(data, eocd_offset + 10U);

    const std::uint32_t central_size =
        read_u32_le(data, eocd_offset + 12U);

    const std::uint32_t central_offset =
        read_u32_le(data, eocd_offset + 16U);

    if (entries == 0xFFFFU ||
        central_size == 0xFFFFFFFFU ||
        central_offset == 0xFFFFFFFFU) {
        return result(
            BinaryFormat::APK,
            DetectionConfidence::Low,
            DetectionMethod::MagicBytes,
            "ZIP64 package detected; APK classification requires ZIP64 parsing"
        );
    }

    if (central_offset > data.size() ||
        central_size > data.size() - central_offset ||
        central_offset + central_size > eocd_offset) {
        return {};
    }

    const std::size_t central_begin = central_offset;
    const std::size_t central_end =
        std::min(
            data.size(),
            central_begin + static_cast<std::size_t>(central_size)
        );

    const std::size_t bounded_end =
        std::min(central_end, scan_limit);

    bool manifest_found = false;
    bool dex_found = false;
    bool resource_table_found = false;

    std::size_t cursor = central_begin;

    for (std::uint16_t entry = 0;
         entry < entries && cursor < bounded_end;
         ++entry) {
        if (!matches(data, cursor, central_signature)) {
            break;
        }

        constexpr std::size_t fixed_record_size = 46U;

        if (fixed_record_size > bounded_end - cursor) {
            break;
        }

        const std::uint16_t name_length =
            read_u16_le(data, cursor + 28U);

        const std::uint16_t extra_length =
            read_u16_le(data, cursor + 30U);

        const std::uint16_t comment_length =
            read_u16_le(data, cursor + 32U);

        const std::size_t variable_size =
            static_cast<std::size_t>(name_length)
            + static_cast<std::size_t>(extra_length)
            + static_cast<std::size_t>(comment_length);

        if (variable_size > bounded_end - cursor - fixed_record_size) {
            break;
        }

        const std::size_t name_offset = cursor + fixed_record_size;

        std::string name;
        name.reserve(name_length);

        for (std::size_t index = 0;
             index < name_length;
             ++index) {
            name.push_back(
                static_cast<char>(byte_at(data, name_offset + index))
            );
        }

        if (name == "AndroidManifest.xml") {
            manifest_found = true;
        } else if (name == "classes.dex" ||
                   name.starts_with("classes") &&
                   name.ends_with(".dex")) {
            dex_found = true;
        } else if (name == "resources.arsc") {
            resource_table_found = true;
        }

        cursor += fixed_record_size + variable_size;
    }

    if (!manifest_found) {
        return {};
    }

    if (dex_found || resource_table_found) {
        return result(
            BinaryFormat::APK,
            DetectionConfidence::High,
            DetectionMethod::StructuralValidation,
            "ZIP package contains Android manifest and Android application entries"
        );
    }

    return result(
        BinaryFormat::APK,
        DetectionConfidence::Medium,
        DetectionMethod::StructuralValidation,
        "ZIP package contains AndroidManifest.xml"
    );
}

} // namespace uncompile
