#include "uncompile/pe_resource_reader.hpp"

#include <algorithm>
#include <limits>
#include <utility>

// PEImage byte-access integration is intentionally isolated here.
// The concrete PEImage API must be connected before reads can succeed.

namespace uncompile {

PEResourceReader::PEResourceReader(
    PEResourceReadOptions options)
    : options_(std::move(options)) {}

PEResourceReadResult PEResourceReader::read(
    const PEImage& image,
    const PEResourceDataEntry& entry) const {

    return read_range(
        image,
        entry,
        0,
        entry.declared_size);
}

PEResourceReadResult PEResourceReader::read_range(
    const PEImage& image,
    const PEResourceDataEntry& entry,
    std::uint64_t relative_offset,
    std::uint64_t length) const {

    (void)image;

    PEResourceReadResult result;

    if (!entry.is_valid()) {
        result.status = PEResourceReadStatus::InvalidEntry;
        result.message = "Resource entry has not been validated.";
        return result;
    }

    if (relative_offset > entry.declared_size ||
        length > static_cast<std::uint64_t>(entry.declared_size) -
                     relative_offset) {
        result.status = PEResourceReadStatus::OutOfBounds;
        result.message = "Requested range exceeds the resource payload.";
        return result;
    }

    if (length > options_.maximum_read_size) {
        result.status = PEResourceReadStatus::SizeLimitExceeded;
        result.message = "Requested range exceeds the configured read limit.";
        return result;
    }

    if (length == 0) {
        if (!options_.allow_empty_reads) {
            result.status = PEResourceReadStatus::SizeLimitExceeded;
            result.message = "Empty reads are disabled.";
            return result;
        }

        result.status = PEResourceReadStatus::Success;
        result.message = "Empty resource range.";
        return result;
    }

    if (!entry.file_offset) {
        result.status = PEResourceReadStatus::MissingMapping;
        result.message = "Resource entry has no validated file offset.";
        return result;
    }

    if (relative_offset >
        std::numeric_limits<std::uint64_t>::max() - *entry.file_offset) {
        result.status = PEResourceReadStatus::OffsetOverflow;
        result.message = "Resource file offset overflows.";
        return result;
    }

    const std::uint64_t absolute_offset =
        *entry.file_offset + relative_offset;

    if (length >
        std::numeric_limits<std::uint64_t>::max() - absolute_offset) {
        result.status = PEResourceReadStatus::OffsetOverflow;
        result.message = "Resource read range overflows.";
        return result;
    }

    if (length > static_cast<std::uint64_t>(
                     std::numeric_limits<std::size_t>::max())) {
        result.status = PEResourceReadStatus::SizeLimitExceeded;
        result.message = "Requested range cannot fit in memory.";
        return result;
    }

    // The PEImage byte-reading method is not yet defined in the current
    // project interface. Do not fabricate payload bytes or report success.
    result.status = PEResourceReadStatus::ImageReadFailure;
    result.message =
        "PEImage byte-access integration is pending; payload was not read.";

    return result;
}

} // namespace uncompile
