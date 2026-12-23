#pragma once

#include "uncompile/pe_resource_data.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

class PEImage;

enum class PEResourceReadStatus {
    Success,
    InvalidEntry,
    MissingMapping,
    OffsetOverflow,
    OutOfBounds,
    SizeLimitExceeded,
    ImageReadFailure
};

struct PEResourceReadOptions {
    std::uint64_t maximum_read_size{
        64ULL * 1024ULL * 1024ULL
    };

    bool allow_empty_reads{true};
};

struct PEResourceReadResult {
    PEResourceReadStatus status{
        PEResourceReadStatus::InvalidEntry
    };

    std::vector<std::uint8_t> bytes;
    std::string message;

    [[nodiscard]] bool success() const noexcept {
        return status == PEResourceReadStatus::Success;
    }

    [[nodiscard]] std::size_t size() const noexcept {
        return bytes.size();
    }
};

class PEResourceReader {
public:
    explicit PEResourceReader(
        PEResourceReadOptions options = {});

    [[nodiscard]] PEResourceReadResult read(
        const PEImage& image,
        const PEResourceDataEntry& entry) const;

    [[nodiscard]] PEResourceReadResult read_range(
        const PEImage& image,
        const PEResourceDataEntry& entry,
        std::uint64_t relative_offset,
        std::uint64_t length) const;

private:
    PEResourceReadOptions options_;
};

} // namespace uncompile
