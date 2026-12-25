#include "uncompile/binary_image.hpp"

#include <algorithm>
#include <fstream>
#include <limits>
#include <utility>

namespace uncompile {

std::expected<BinaryImage, BinaryImageError>
BinaryImage::from_bytes(
    std::vector<std::byte> bytes,
    std::string file_name,
    BinaryImageOptions options
) {
    if (bytes.empty()) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::EmptyInput,
            "Cannot create a binary image from empty input",
            {}
        });
    }

    if (bytes.size() > options.maximum_file_size) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileTooLarge,
            "Input exceeds the configured maximum file size",
            {}
        });
    }

    BinaryImage image;
    image.bytes_ = std::move(bytes);

    image.metadata_.file_name = std::move(file_name);
    image.metadata_.file_size =
        static_cast<std::uint64_t>(image.bytes_.size());

    if (options.detect_format) {
        auto detection = BinaryDetector::detect_format(
            std::span<const std::byte>(image.bytes_)
        );

        if (!detection) {
            return std::unexpected(BinaryImageError{
                BinaryImageErrorCode::DetectionFailure,
                detection.error().message,
                {}
            });
        }

        image.detection_ = *detection;
        image.metadata_.format = detection->format;

        if (options.reject_unknown_format
            && !detection->detected()) {
            return std::unexpected(BinaryImageError{
                BinaryImageErrorCode::UnsupportedFormat,
                "Input format is not recognized",
                {}
            });
        }
    }

    return image;
}

std::expected<BinaryImage, BinaryImageError>
BinaryImage::from_file(
    const std::filesystem::path& path,
    BinaryImageOptions options
) {
    std::error_code filesystem_error;

    if (!std::filesystem::exists(path, filesystem_error)
        || filesystem_error) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileNotFound,
            "Input file does not exist or cannot be accessed",
            path
        });
    }

    const auto status = std::filesystem::status(
        path,
        filesystem_error
    );

    if (filesystem_error
        || !std::filesystem::is_regular_file(status)) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileReadFailure,
            "Input path is not a readable regular file",
            path
        });
    }

    const std::uintmax_t file_size =
        std::filesystem::file_size(path, filesystem_error);

    if (filesystem_error) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileReadFailure,
            "Unable to determine input file size",
            path
        });
    }

    if (file_size == 0U) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::EmptyInput,
            "Input file is empty",
            path
        });
    }

    if (file_size > options.maximum_file_size
        || file_size > std::numeric_limits<std::size_t>::max()
        || file_size > static_cast<std::uintmax_t>(
            std::numeric_limits<std::streamsize>::max()
        )) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileTooLarge,
            "Input exceeds the supported file-size limit",
            path
        });
    }

    std::ifstream input(
        path,
        std::ios::binary | std::ios::ate
    );

    if (!input) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileReadFailure,
            "Unable to open input file",
            path
        });
    }

    const std::streampos end_position = input.tellg();

    if (end_position < 0
        || static_cast<std::uintmax_t>(end_position)
            != file_size) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileReadFailure,
            "Input file size changed or could not be verified",
            path
        });
    }

    std::vector<std::byte> bytes(
        static_cast<std::size_t>(file_size)
    );

    input.seekg(0, std::ios::beg);

    input.read(
        reinterpret_cast<char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size())
    );

    if (!input
        || input.gcount()
            != static_cast<std::streamsize>(bytes.size())) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::FileReadFailure,
            "Failed to read the complete input file",
            path
        });
    }

    auto result = from_bytes(
        std::move(bytes),
        path.filename().string(),
        options
    );

    if (!result) {
        auto error = result.error();
        error.path = path;
        return std::unexpected(std::move(error));
    }

    result->file_path_ = path;
    result->metadata_.file_path = path.string();

    return result;
}

const BinaryMetadata& BinaryImage::metadata() const noexcept {
    return metadata_;
}

BinaryMetadata& BinaryImage::metadata() noexcept {
    return metadata_;
}

const FormatDetection& BinaryImage::detection() const noexcept {
    return detection_;
}

std::span<const std::byte> BinaryImage::bytes() const noexcept {
    return std::span<const std::byte>(bytes_);
}

std::size_t BinaryImage::size() const noexcept {
    return bytes_.size();
}

bool BinaryImage::empty() const noexcept {
    return bytes_.empty();
}

const std::string& BinaryImage::file_name() const noexcept {
    return metadata_.file_name;
}

const std::filesystem::path&
BinaryImage::file_path() const noexcept {
    return file_path_;
}

const std::vector<BinaryRegion>&
BinaryImage::regions() const noexcept {
    return regions_;
}

std::expected<void, BinaryImageError>
BinaryImage::add_region(BinaryRegion region) {
    const std::uint64_t total_size =
        static_cast<std::uint64_t>(bytes_.size());

    if (region.file_offset > total_size
        || region.file_size > total_size - region.file_offset) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::InvalidRegion,
            "Binary region exceeds the available file data",
            file_path_
        });
    }

    if (region.virtual_size > 0U
        && region.virtual_address
            > std::numeric_limits<std::uint64_t>::max()
                - region.virtual_size) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::InvalidRegion,
            "Virtual region address range overflows",
            file_path_
        });
    }

    regions_.push_back(std::move(region));

    return {};
}

const BinaryRegion*
BinaryImage::region_at_offset(
    std::uint64_t offset
) const noexcept {
    const auto iterator = std::find_if(
        regions_.begin(),
        regions_.end(),
        [offset](const BinaryRegion& region) {
            return region.contains_file_offset(offset);
        }
    );

    return iterator != regions_.end()
        ? &(*iterator)
        : nullptr;
}

const BinaryRegion*
BinaryImage::region_at_address(
    std::uint64_t address
) const noexcept {
    const auto iterator = std::find_if(
        regions_.begin(),
        regions_.end(),
        [address](const BinaryRegion& region) {
            return region.contains_virtual_address(address);
        }
    );

    return iterator != regions_.end()
        ? &(*iterator)
        : nullptr;
}

std::expected<std::span<const std::byte>, BinaryImageError>
BinaryImage::view(
    std::uint64_t offset,
    std::uint64_t length
) const noexcept {
    const std::uint64_t total_size =
        static_cast<std::uint64_t>(bytes_.size());

    if (offset > total_size
        || length > total_size - offset) {
        return std::unexpected(BinaryImageError{
            BinaryImageErrorCode::InvalidAddress,
            "Requested memory view exceeds the binary image",
            file_path_
        });
    }

    const auto start = static_cast<std::size_t>(offset);
    const auto count = static_cast<std::size_t>(length);

    return std::span<const std::byte>(
        bytes_.data() + start,
        count
    );
}

BinaryReader BinaryImage::reader(ByteOrder order) const noexcept {
    return BinaryReader(
        std::span<const std::byte>(bytes_),
        order
    );
}

} // namespace uncompile
