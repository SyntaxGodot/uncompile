#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace uncompile {

enum class PEResourceDataStatus {
    Unvalidated,
    Valid,
    InvalidRva,
    InvalidSize,
    OutOfFile,
    MappingUnavailable
};

struct PEResourceDataEntry {
    std::uint32_t data_rva{0};
    std::uint32_t declared_size{0};
    std::uint32_t code_page{0};
    std::uint32_t reserved{0};

    std::optional<std::uint64_t> file_offset;
    std::optional<std::uint64_t> available_bytes;

    PEResourceDataStatus status{
        PEResourceDataStatus::Unvalidated
    };

    std::string validation_message;

    [[nodiscard]] bool is_valid() const noexcept {
        return status == PEResourceDataStatus::Valid;
    }

    [[nodiscard]] bool is_empty() const noexcept {
        return declared_size == 0;
    }

    [[nodiscard]] bool has_file_mapping() const noexcept {
        return file_offset.has_value();
    }
};

struct PEResourceDataValidationOptions {
    std::uint64_t maximum_payload_size{
        64ULL * 1024ULL * 1024ULL
    };

    bool allow_empty_payloads{true};
};


[[nodiscard]] bool validate_resource_data(
    const PEResourceData& data) noexcept;

} // namespace uncompile
