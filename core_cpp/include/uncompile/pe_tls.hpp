#pragma once

#include "uncompile/pe_parser.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

enum class PETLSErrorCode {
    InvalidImage,
    MissingTLDirectory,
    InvalidDirectory,
    InvalidDirectorySize,
    InvalidAddress,
    AddressTranslationFailed,
    InvalidCallbackArray,
    InvalidCallbackAddress,
    CallbackLimitExceeded,
    InvalidTLSDataRange,
    ResourceLimitExceeded
};

struct PETLSError {
    PETLSErrorCode code{
        PETLSErrorCode::InvalidImage
    };

    std::uint64_t address{0};

    std::string message;
};

struct PETLSCallback {
    /// Absolute virtual address stored in the callback array.
    std::uint64_t virtual_address{0};

    /// Corresponding RVA when the address belongs to the image.
    std::uint64_t rva{0};

    /// Whether the callback address belongs to the parsed image.
    bool belongs_to_image{false};
};

struct PETLSDirectory {
    /// TLS template start VA.
    std::uint64_t start_address_of_raw_data{0};

    /// TLS template end VA.
    std::uint64_t end_address_of_raw_data{0};

    /// Address of the TLS index variable.
    std::uint64_t address_of_index{0};

    /// Address of the TLS callback array.
    std::uint64_t address_of_callbacks{0};

    /// TLS template size in bytes.
    std::uint64_t template_size{0};

    /// Additional zero-filled TLS bytes.
    std::uint32_t size_of_zero_fill{0};

    /// Raw alignment flags from IMAGE_TLS_DIRECTORY.
    std::uint32_t characteristics{0};

    /// Decoded alignment in bytes. Zero means unspecified.
    std::uint32_t alignment{0};

    /// TLS template file offset, if file-backed.
    std::uint64_t template_file_offset{0};

    /// Whether the TLS template is file-backed.
    bool template_is_file_backed{false};

    std::vector<PETLSCallback> callbacks;

    [[nodiscard]]
    std::size_t callback_count() const noexcept {
        return callbacks.size();
    }

    [[nodiscard]]
    bool has_callbacks() const noexcept {
        return !callbacks.empty();
    }

    [[nodiscard]]
    bool has_template() const noexcept {
        return template_size != 0;
    }
};

struct PETLSParserOptions {
    std::size_t max_callbacks{4096};

    std::size_t max_template_size{64 * 1024 * 1024};

    bool parse_callbacks{true};

    bool validate_callback_addresses{true};

    bool require_null_terminated_callback_array{true};

    bool validate_template_range{true};
};

class PETLSParser {
public:
    explicit PETLSParser(
        PETLSParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PETLSDirectory, PETLSError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<std::uint64_t, PETLSError>
    va_to_rva(
        const PEImage& image,
        std::uint64_t virtual_address
    ) const;

    [[nodiscard]]
    std::expected<std::uint64_t, PETLSError>
    va_to_file_offset(
        const PEImage& image,
        std::uint64_t virtual_address,
        std::uint64_t size
    ) const;

    [[nodiscard]]
    std::expected<std::vector<PETLSCallback>, PETLSError>
    parse_callbacks(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint64_t callback_array_va
    ) const;

    [[nodiscard]]
    std::uint32_t decode_alignment(
        std::uint32_t characteristics
    ) const noexcept;

    PETLSParserOptions options_;
};

} // namespace uncompile
