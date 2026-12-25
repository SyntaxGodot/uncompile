#pragma once

#include "uncompile/binary_detector.hpp"
#include "uncompile/binary_format.hpp"
#include "uncompile/binary_reader.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

/// Describes failures encountered while creating a binary image.
enum class BinaryImageErrorCode {
    EmptyInput,
    FileNotFound,
    FileReadFailure,
    FileTooLarge,
    DetectionFailure,
    UnsupportedFormat,
    InvalidRegion,
    InvalidAddress
};

/// Provides structured information about a binary image failure.
struct BinaryImageError {
    BinaryImageErrorCode code;
    std::string message;
    std::filesystem::path path;
};

/// Controls how binary images are loaded.
struct BinaryImageOptions {
    std::uint64_t maximum_file_size{
        512ULL * 1024ULL * 1024ULL
    };

    bool detect_format{true};

    bool reject_unknown_format{false};
};

/// Represents an owned, in-memory binary under analysis.
class BinaryImage {
public:
    /// Constructs an empty image.
    BinaryImage() = default;

    /// Creates an image from an owned byte buffer.
    [[nodiscard]]
    static std::expected<BinaryImage, BinaryImageError>
    from_bytes(
        std::vector<std::byte> bytes,
        std::string file_name = {},
        BinaryImageOptions options = {}
    );

    /// Loads a binary file from disk.
    [[nodiscard]]
    static std::expected<BinaryImage, BinaryImageError>
    from_file(
        const std::filesystem::path& path,
        BinaryImageOptions options = {}
    );

    /// Returns the binary metadata.
    [[nodiscard]]
    const BinaryMetadata& metadata() const noexcept;

    /// Returns mutable metadata for parser integration.
    [[nodiscard]]
    BinaryMetadata& metadata() noexcept;

    /// Returns the format detection result.
    [[nodiscard]]
    const FormatDetection& detection() const noexcept;

    /// Returns the owned binary bytes.
    [[nodiscard]]
    std::span<const std::byte> bytes() const noexcept;

    /// Returns the total binary size.
    [[nodiscard]]
    std::size_t size() const noexcept;

    /// Returns true when the image contains no bytes.
    [[nodiscard]]
    bool empty() const noexcept;

    /// Returns the original file name.
    [[nodiscard]]
    const std::string& file_name() const noexcept;

    /// Returns the original file path, if available.
    [[nodiscard]]
    const std::filesystem::path& file_path() const noexcept;

    /// Returns all registered binary regions.
    [[nodiscard]]
    const std::vector<BinaryRegion>& regions() const noexcept;

    /// Adds a validated binary region.
    [[nodiscard]]
    std::expected<void, BinaryImageError>
    add_region(BinaryRegion region);

    /// Finds a region containing a file offset.
    [[nodiscard]]
    const BinaryRegion* region_at_offset(
        std::uint64_t offset
    ) const noexcept;

    /// Finds a region containing a virtual address.
    [[nodiscard]]
    const BinaryRegion* region_at_address(
        std::uint64_t address
    ) const noexcept;

    /// Returns a bounded view of file bytes.
    [[nodiscard]]
    std::expected<std::span<const std::byte>, BinaryImageError>
    view(
        std::uint64_t offset,
        std::uint64_t length
    ) const noexcept;

    /// Creates a reader over the owned byte buffer.
    [[nodiscard]]
    BinaryReader reader(
        ByteOrder order = ByteOrder::LittleEndian
    ) const noexcept;

private:
    std::vector<std::byte> bytes_;

    BinaryMetadata metadata_{};

    FormatDetection detection_{};

    std::filesystem::path file_path_;

    std::vector<BinaryRegion> regions_;
};

} // namespace uncompile
