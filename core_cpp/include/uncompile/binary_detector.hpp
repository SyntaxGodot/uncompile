#pragma once

#include "uncompile/binary_format.hpp"

#include <cstddef>
#include <expected>
#include <span>
#include <string>

namespace uncompile {

/// Describes errors encountered during binary format detection.
enum class BinaryDetectionErrorCode {
    EmptyInput,
    InvalidInput,
    UnsupportedInput
};

/// Provides details about a binary detection failure.
struct BinaryDetectionError {
    BinaryDetectionErrorCode code{
        BinaryDetectionErrorCode::InvalidInput
    };

    std::string message;
};

/// Configures resource limits for format detection.
struct BinaryDetectionOptions {
    /// Maximum number of bytes inspected for package markers.
    std::size_t maximum_scan_size{16U * 1024U * 1024U};

    /// Whether APK package markers should be inspected.
    bool detect_apk{true};

    /// Whether Mach-O binaries should be detected.
    bool detect_macho{true};

    /// Whether WebAssembly modules should be detected.
    bool detect_wasm{true};
};

/// Identifies binary formats without executing the input.
class BinaryDetector {
public:
    /// Constructs a detector with default options.
    BinaryDetector() = default;

    /// Constructs a detector with explicit options.
    explicit BinaryDetector(
        BinaryDetectionOptions options
    ) noexcept;

    /// Detects the format of an in-memory binary.
    [[nodiscard]]
    std::expected<FormatDetection, BinaryDetectionError>
    detect(std::span<const std::byte> data) const;

    /// Detects the format of an in-memory binary.
    [[nodiscard]]
    static std::expected<FormatDetection, BinaryDetectionError>
    detect_format(std::span<const std::byte> data);

    /// Returns the active detection options.
    [[nodiscard]]
    const BinaryDetectionOptions& options() const noexcept;

private:
    [[nodiscard]]
    FormatDetection detect_pe(
        std::span<const std::byte> data
    ) const noexcept;

    [[nodiscard]]
    FormatDetection detect_elf(
        std::span<const std::byte> data
    ) const noexcept;

    [[nodiscard]]
    FormatDetection detect_macho(
        std::span<const std::byte> data
    ) const noexcept;

    [[nodiscard]]
    FormatDetection detect_wasm(
        std::span<const std::byte> data
    ) const noexcept;

    [[nodiscard]]
    FormatDetection detect_apk(
        std::span<const std::byte> data
    ) const noexcept;

    BinaryDetectionOptions options_{};
};

} // namespace uncompile
