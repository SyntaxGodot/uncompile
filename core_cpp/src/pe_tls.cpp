#include "uncompile/pe_tls.hpp"

#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t TLS_DIRECTORY_INDEX = 9;

constexpr std::size_t TLS32_DIRECTORY_SIZE = 24;
constexpr std::size_t TLS64_DIRECTORY_SIZE = 40;

constexpr std::uint32_t TLS_ALIGNMENT_MASK = 0x00F00000U;
constexpr std::uint32_t TLS_ALIGNMENT_SHIFT = 20;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

[[nodiscard]]
std::uint16_t read_u16(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    return static_cast<std::uint16_t>(
        std::to_integer<std::uint8_t>(data[offset]) |
        (static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8)
    );
}

[[nodiscard]]
std::uint32_t read_u32(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint32_t value = 0;

    for (std::size_t i = 0; i < 4; ++i) {
        value |=
            static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(data[offset + i])
            ) << (i * 8);
    }

    return value;
}

[[nodiscard]]
std::uint64_t read_u64(
    std::span<const std::byte> data,
    std::size_t offset
) noexcept {
    std::uint64_t value = 0;

    for (std::size_t i = 0; i < 8; ++i) {
        value |=
            static_cast<std::uint64_t>(
                std::to_integer<std::uint8_t>(data[offset + i])
            ) << (i * 8);
    }

    return value;
}

[[nodiscard]]
PETLSError make_error(
    PETLSErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PETLSError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

} // namespace

PETLSParser::PETLSParser(
    PETLSParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<std::uint64_t, PETLSError>
PETLSParser::va_to_rva(
    const PEImage& image,
    std::uint64_t virtual_address
) const {
    if (virtual_address == 0) {
        return std::uint64_t{0};
    }

    PEUtils utils(image);

    auto result = utils.virtual_address_to_rva(virtual_address);

    if (!result) {
        return std::unexpected(make_error(
            PETLSErrorCode::AddressTranslationFailed,
            virtual_address,
            "Unable to translate TLS virtual address into an RVA."
        ));
    }

    return *result;
}

std::expected<std::uint64_t, PETLSError>
PETLSParser::va_to_file_offset(
    const PEImage& image,
    std::uint64_t virtual_address,
    std::uint64_t size
) const {
    if (virtual_address == 0) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidAddress,
            virtual_address,
            "Cannot resolve a null virtual address."
        ));
    }

    auto rva_result = va_to_rva(image, virtual_address);

    if (!rva_result) {
        return std::unexpected(rva_result.error());
    }

    PEUtils utils(image);

    auto offset_result = utils.rva_to_file_offset(
        *rva_result,
        size
    );

    if (!offset_result) {
        return std::unexpected(make_error(
            PETLSErrorCode::AddressTranslationFailed,
            virtual_address,
            "TLS virtual address does not map to a valid file range."
        ));
    }

    return *offset_result;
}

std::uint32_t PETLSParser::decode_alignment(
    std::uint32_t characteristics
) const noexcept {
    const std::uint32_t encoded =
        (characteristics & TLS_ALIGNMENT_MASK) >>
        TLS_ALIGNMENT_SHIFT;

    // IMAGE_SCN_ALIGN_* encoding:
    // 0 = no alignment requirement;
    // 1 = 1 byte; 2 = 2 bytes; ... 14 = 8192 bytes.
    if (encoded == 0) {
        return 0;
    }

    if (encoded > 14) {
        return 0;
    }

    return 1U << (encoded - 1);
}

std::expected<std::vector<PETLSCallback>, PETLSError>
PETLSParser::parse_callbacks(
    const PEImage& image,
    std::span<const std::byte> file_data,
    std::uint64_t callback_array_va
) const {
    if (callback_array_va == 0) {
        return std::vector<PETLSCallback>{};
    }

    const bool is_pe32_plus =
        image.optional_header.magic == 0x20B;

    const std::size_t pointer_width =
        is_pe32_plus ? 8 : 4;

    auto array_offset_result = va_to_file_offset(
        image,
        callback_array_va,
        pointer_width
    );

    if (!array_offset_result) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidCallbackArray,
            callback_array_va,
            "TLS callback array cannot be mapped to the input file."
        ));
    }

    const std::uint64_t array_offset = *array_offset_result;

    std::vector<PETLSCallback> callbacks;

    callbacks.reserve(std::min<std::size_t>(
        options_.max_callbacks,
        64
    ));

    for (std::size_t index = 0;
         index <= options_.max_callbacks;
         ++index) {

        if (index >
            std::numeric_limits<std::uint64_t>::max() /
                pointer_width) {
            return std::unexpected(make_error(
                PETLSErrorCode::InvalidCallbackArray,
                callback_array_va,
                "TLS callback-array offset overflow."
            ));
        }

        const std::uint64_t delta =
            static_cast<std::uint64_t>(index) * pointer_width;

        if (!range_fits(
                array_offset + delta,
                pointer_width,
                file_data.size())) {
            return std::unexpected(make_error(
                PETLSErrorCode::InvalidCallbackArray,
                array_offset + delta,
                "TLS callback array extends beyond the input file."
            ));
        }

        const std::size_t entry_offset =
            static_cast<std::size_t>(array_offset + delta);

        const std::uint64_t callback_va = is_pe32_plus
            ? read_u64(file_data, entry_offset)
            : read_u32(file_data, entry_offset);

        if (callback_va == 0) {
            return callbacks;
        }

        if (callbacks.size() >= options_.max_callbacks) {
            return std::unexpected(make_error(
                PETLSErrorCode::CallbackLimitExceeded,
                callback_array_va,
                "TLS callback count exceeds the configured limit."
            ));
        }

        PETLSCallback callback;
        callback.virtual_address = callback_va;

        auto callback_rva_result = va_to_rva(
            image,
            callback_va
        );

        if (callback_rva_result) {
            callback.rva = *callback_rva_result;
            callback.belongs_to_image = true;
        } else if (options_.validate_callback_addresses) {
            return std::unexpected(make_error(
                PETLSErrorCode::InvalidCallbackAddress,
                callback_va,
                "TLS callback address does not belong to the image."
            ));
        }

        callbacks.push_back(std::move(callback));
    }

    if (options_.require_null_terminated_callback_array) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidCallbackArray,
            callback_array_va,
            "TLS callback array has no null terminator within the configured limit."
        ));
    }

    return callbacks;
}

std::expected<PETLSDirectory, PETLSError>
PETLSParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidImage,
            0,
            "Cannot parse TLS information from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        TLS_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PETLSErrorCode::MissingTLDirectory,
            TLS_DIRECTORY_INDEX,
            "PE image does not contain a TLS directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            TLS_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 || directory.size == 0) {
        return std::unexpected(make_error(
            PETLSErrorCode::MissingTLDirectory,
            directory.virtual_address,
            "PE TLS directory is empty."
        ));
    }

    const bool is_pe32_plus =
        image.optional_header.magic == 0x20B;

    const std::size_t expected_size = is_pe32_plus
        ? TLS64_DIRECTORY_SIZE
        : TLS32_DIRECTORY_SIZE;

    if (directory.size < expected_size) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidDirectorySize,
            directory.virtual_address,
            "TLS directory is smaller than its architecture-specific structure."
        ));
    }

    PEUtils utils(image);

    auto directory_offset_result = utils.rva_to_file_offset(
        directory.virtual_address,
        expected_size
    );

    if (!directory_offset_result) {
        return std::unexpected(make_error(
            PETLSErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to translate TLS directory RVA."
        ));
    }

    const std::uint64_t directory_offset =
        *directory_offset_result;

    if (!range_fits(
            directory_offset,
            expected_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidDirectory,
            directory_offset,
            "TLS directory exceeds the input file."
        ));
    }

    const std::size_t offset =
        static_cast<std::size_t>(directory_offset);

    PETLSDirectory result;

    if (is_pe32_plus) {
        result.start_address_of_raw_data =
            read_u64(file_data, offset);

        result.end_address_of_raw_data =
            read_u64(file_data, offset + 8);

        result.address_of_index =
            read_u64(file_data, offset + 16);

        result.address_of_callbacks =
            read_u64(file_data, offset + 24);

        result.size_of_zero_fill =
            read_u32(file_data, offset + 32);

        result.characteristics =
            read_u32(file_data, offset + 36);
    } else {
        result.start_address_of_raw_data =
            read_u32(file_data, offset);

        result.end_address_of_raw_data =
            read_u32(file_data, offset + 4);

        result.address_of_index =
            read_u32(file_data, offset + 8);

        result.address_of_callbacks =
            read_u32(file_data, offset + 12);

        result.size_of_zero_fill =
            read_u32(file_data, offset + 16);

        result.characteristics =
            read_u32(file_data, offset + 20);
    }

    result.alignment = decode_alignment(
        result.characteristics
    );

    const std::uint64_t start_va =
        result.start_address_of_raw_data;

    const std::uint64_t end_va =
        result.end_address_of_raw_data;

    if ((start_va == 0) != (end_va == 0)) {
        return std::unexpected(make_error(
            PETLSErrorCode::InvalidTLSDataRange,
            start_va,
            "Only one TLS template boundary is null."
        ));
    }

    if (start_va != 0) {
        if (end_va < start_va) {
            return std::unexpected(make_error(
                PETLSErrorCode::InvalidTLSDataRange,
                start_va,
                "TLS template end address precedes its start address."
            ));
        }

        result.template_size = end_va - start_va;

        if (result.template_size > options_.max_template_size) {
            return std::unexpected(make_error(
                PETLSErrorCode::ResourceLimitExceeded,
                start_va,
                "TLS template exceeds the configured size limit."
            ));
        }

        if (options_.validate_template_range &&
            result.template_size != 0) {
            auto template_offset_result = va_to_file_offset(
                image,
                start_va,
                result.template_size
            );

            if (!template_offset_result) {
                return std::unexpected(make_error(
                    PETLSErrorCode::InvalidTLSDataRange,
                    start_va,
                    "TLS template does not map to a complete file-backed range."
                ));
            }

            result.template_file_offset =
                *template_offset_result;

            result.template_is_file_backed = true;
        }
    }

    if (options_.parse_callbacks &&
        result.address_of_callbacks != 0) {
        auto callbacks_result = parse_callbacks(
            image,
            file_data,
            result.address_of_callbacks
        );

        if (!callbacks_result) {
            return std::unexpected(callbacks_result.error());
        }

        result.callbacks = std::move(*callbacks_result);
    }

    return result;
}

} // namespace uncompile
