#include "uncompile/pe_exceptions.hpp"

#include "uncompile/pe_utils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t EXCEPTION_DIRECTORY_INDEX = 3;
constexpr std::size_t X64_RUNTIME_FUNCTION_SIZE = 12;

constexpr std::uint8_t UNW_FLAG_EHANDLER = 0x01;
constexpr std::uint8_t UNW_FLAG_UHANDLER = 0x02;
constexpr std::uint8_t UNW_FLAG_CHAININFO = 0x04;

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
PEExceptionError make_error(
    PEExceptionErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PEExceptionError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

} // namespace

PEExceptionParser::PEExceptionParser(
    PEExceptionParserOptions options
) noexcept
    : options_(std::move(options)) {
}

PEExceptionArchitecture
PEExceptionParser::detect_architecture(
    const PEImage& image
) const noexcept {
    constexpr std::uint16_t IMAGE_FILE_MACHINE_AMD64 = 0x8664;
    constexpr std::uint16_t IMAGE_FILE_MACHINE_ARM64 = 0xAA64;
    constexpr std::uint16_t IMAGE_FILE_MACHINE_ARM64EC = 0xA641;

    switch (image.coff_header.machine) {
        case IMAGE_FILE_MACHINE_AMD64:
            return PEExceptionArchitecture::X64;

        case IMAGE_FILE_MACHINE_ARM64:
            return PEExceptionArchitecture::ARM64;

        case IMAGE_FILE_MACHINE_ARM64EC:
            return PEExceptionArchitecture::ARM64EC;

        default:
            return PEExceptionArchitecture::Unknown;
    }
}

std::expected<std::uint64_t, PEExceptionError>
PEExceptionParser::rva_to_file_offset(
    const PEImage& image,
    std::uint64_t rva,
    std::uint64_t size
) const {
    PEUtils utils(image);

    auto result = utils.rva_to_file_offset(rva, size);

    if (!result) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::AddressTranslationFailed,
            rva,
            "Unable to translate exception-directory RVA into a complete file range."
        ));
    }

    return *result;
}

std::expected<PEUnwindInfo, PEExceptionError>
PEExceptionParser::parse_x64_unwind_info(
    const PEImage& image,
    std::span<const std::byte> file_data,
    std::uint32_t unwind_rva
) const {
    auto offset_result = rva_to_file_offset(
        image,
        unwind_rva,
        4
    );

    if (!offset_result) {
        return std::unexpected(offset_result.error());
    }

    const std::uint64_t file_offset = *offset_result;

    if (!range_fits(file_offset, 4, file_data.size())) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidUnwindInformation,
            unwind_rva,
            "Unwind-information header exceeds file bounds."
        ));
    }

    const std::size_t offset =
        static_cast<std::size_t>(file_offset);

    const std::uint8_t version_and_flags =
        std::to_integer<std::uint8_t>(file_data[offset]);

    const std::uint8_t prolog_size =
        std::to_integer<std::uint8_t>(file_data[offset + 1]);

    const std::uint8_t code_count =
        std::to_integer<std::uint8_t>(file_data[offset + 2]);

    const std::uint8_t frame_register_and_offset =
        std::to_integer<std::uint8_t>(file_data[offset + 3]);

    const std::uint8_t version =
        version_and_flags & 0x07;

    const std::uint8_t flags =
        version_and_flags >> 3;

    if (version == 0 || version > 2) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidUnwindInformation,
            unwind_rva,
            "Unsupported x64 unwind-information version."
        ));
    }

    if ((flags & UNW_FLAG_CHAININFO) &&
        (flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidUnwindInformation,
            unwind_rva,
            "CHAININFO cannot be combined with exception or termination handler flags."
        ));
    }

    // UNWIND_CODE entries occupy two bytes each. The following
    // optional data is aligned to a four-byte boundary.
    const std::uint64_t codes_size =
        static_cast<std::uint64_t>(code_count) * 2;

    const std::uint64_t aligned_codes_size =
        (codes_size + 3) & ~std::uint64_t{3};

    std::uint64_t required_size = 4 + aligned_codes_size;

    const bool has_handler =
        (flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) != 0;

    const bool has_chain =
        (flags & UNW_FLAG_CHAININFO) != 0;

    if (has_handler || has_chain) {
        required_size += 4;
    }

    if (required_size > options_.max_unwind_data_size) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::ResourceLimitExceeded,
            unwind_rva,
            "Unwind-information structure exceeds configured size limit."
        ));
    }

    auto full_offset_result = rva_to_file_offset(
        image,
        unwind_rva,
        required_size
    );

    if (!full_offset_result) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidUnwindInformation,
            unwind_rva,
            "Unwind-information codes or optional data are not file-backed."
        ));
    }

    const std::uint64_t full_offset = *full_offset_result;

    if (!range_fits(
            full_offset,
            required_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidUnwindInformation,
            unwind_rva,
            "Unwind-information data exceeds file bounds."
        ));
    }

    PEUnwindInfo result;

    result.rva = unwind_rva;
    result.version = version;
    result.flags = flags;
    result.prolog_size = prolog_size;
    result.code_count = code_count;
    result.frame_register =
        frame_register_and_offset & 0x0F;
    result.frame_offset =
        frame_register_and_offset >> 4;

    result.has_exception_handler =
        (flags & UNW_FLAG_EHANDLER) != 0;

    result.has_termination_handler =
        (flags & UNW_FLAG_UHANDLER) != 0;

    result.has_chained_info = has_chain;
    result.format = PEUnwindFormat::X64UnwindInfo;

    if (has_handler) {
        const std::uint64_t handler_offset =
            full_offset + 4 + aligned_codes_size;

        result.handler_rva = read_u32(
            file_data,
            static_cast<std::size_t>(handler_offset)
        );
    }

    if (has_chain) {
        const std::uint64_t chain_offset =
            full_offset + 4 + aligned_codes_size;

        const std::size_t chain =
            static_cast<std::size_t>(chain_offset);

        result.chained_begin_address =
            read_u32(file_data, chain);

        result.chained_end_address =
            read_u32(file_data, chain + 4);

        result.chained_unwind_info =
            read_u32(file_data, chain + 8);

        if (result.chained_begin_address >=
            result.chained_end_address) {
            return std::unexpected(make_error(
                PEExceptionErrorCode::InvalidChainedEntry,
                result.chained_begin_address,
                "Chained runtime-function range is invalid."
            ));
        }

        if (result.chained_unwind_info == 0) {
            return std::unexpected(make_error(
                PEExceptionErrorCode::InvalidChainedEntry,
                chain_offset,
                "Chained unwind-information RVA is null."
            ));
        }

        auto chained_header = rva_to_file_offset(
            image,
            result.chained_unwind_info,
            4
        );

        if (!chained_header) {
            return std::unexpected(make_error(
                PEExceptionErrorCode::InvalidChainedEntry,
                result.chained_unwind_info,
                "Chained unwind-information RVA is invalid."
            ));
        }
    }

    if (options_.extract_raw_unwind_data) {
        result.raw_data.reserve(
            static_cast<std::size_t>(required_size)
        );

        for (std::uint64_t i = 0; i < required_size; ++i) {
            result.raw_data.push_back(
                file_data[static_cast<std::size_t>(
                    full_offset + i
                )]
            );
        }
    }

    result.parsed = true;
    return result;
}

std::expected<PEExceptionDirectory, PEExceptionError>
PEExceptionParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidImage,
            0,
            "Cannot parse exception metadata from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        EXCEPTION_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::MissingDirectory,
            EXCEPTION_DIRECTORY_INDEX,
            "PE image does not contain an exception-directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            EXCEPTION_DIRECTORY_INDEX
        ];

    PEExceptionDirectory result;

    result.architecture = detect_architecture(image);
    result.directory_rva = directory.virtual_address;
    result.directory_size = directory.size;

    if (directory.virtual_address == 0 || directory.size == 0) {
        return result;
    }

    result.present = true;

    if (result.architecture == PEExceptionArchitecture::Unknown) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::UnsupportedArchitecture,
            directory.virtual_address,
            "Exception-directory decoding is not implemented for this PE architecture."
        ));
    }

    if (result.architecture == PEExceptionArchitecture::ARM64 ||
        result.architecture == PEExceptionArchitecture::ARM64EC) {
        result.warnings.emplace_back(
            "ARM64 exception-directory decoding is not implemented yet; no x64 interpretation was attempted."
        );

        return result;
    }

    if (directory.size % X64_RUNTIME_FUNCTION_SIZE != 0) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidDirectorySize,
            directory.virtual_address,
            "x64 exception directory size is not a multiple of 12 bytes."
        ));
    }

    const std::uint64_t count =
        directory.size / X64_RUNTIME_FUNCTION_SIZE;

    if (count > options_.max_runtime_functions) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::ResourceLimitExceeded,
            directory.virtual_address,
            "Runtime-function count exceeds configured limit."
        ));
    }

    auto directory_offset_result = rva_to_file_offset(
        image,
        directory.virtual_address,
        directory.size
    );

    if (!directory_offset_result) {
        return std::unexpected(directory_offset_result.error());
    }

    result.file_offset = *directory_offset_result;
    result.entry_count = static_cast<std::size_t>(count);

    if (!range_fits(
            result.file_offset,
            directory.size,
            file_data.size())) {
        return std::unexpected(make_error(
            PEExceptionErrorCode::InvalidDirectory,
            result.file_offset,
            "Exception directory exceeds input-file boundaries."
        ));
    }

    result.runtime_functions.reserve(
        result.entry_count
    );

    for (std::size_t index = 0;
         index < result.entry_count;
         ++index) {

        const std::uint64_t entry_offset =
            result.file_offset +
            index * X64_RUNTIME_FUNCTION_SIZE;

        const std::size_t offset =
            static_cast<std::size_t>(entry_offset);

        PERuntimeFunction function;

        function.begin_address =
            read_u32(file_data, offset);

        function.end_address =
            read_u32(file_data, offset + 4);

        function.unwind_info_address =
            read_u32(file_data, offset + 8);

        if (function.begin_address >= function.end_address) {
            if (options_.validate_function_ranges) {
                return std::unexpected(make_error(
                    PEExceptionErrorCode::InvalidRuntimeFunction,
                    entry_offset,
                    "Runtime-function begin address must precede its end address."
                ));
            }

            result.warnings.emplace_back(
                "Runtime-function entry contains an invalid address range."
            );

            result.runtime_functions.push_back(
                std::move(function)
            );

            continue;
        }

        function.function_size =
            function.end_address - function.begin_address;

        if (options_.validate_function_ranges) {
            PEUtils utils(image);

            if (!utils.is_valid_rva_range(
                    function.begin_address,
                    function.function_size)) {
                return std::unexpected(make_error(
                    PEExceptionErrorCode::InvalidRuntimeFunction,
                    function.begin_address,
                    "Runtime-function range is outside valid image sections."
                ));
            }
        }

        if (function.unwind_info_address == 0) {
            return std::unexpected(make_error(
                PEExceptionErrorCode::InvalidUnwindInformation,
                entry_offset + 8,
                "Runtime-function entry has a null unwind-information RVA."
            ));
        }

        if (options_.parse_unwind_info) {
            auto unwind_result = parse_x64_unwind_info(
                image,
                file_data,
                function.unwind_info_address
            );

            if (!unwind_result) {
                if (options_.validate_unwind_addresses) {
                    return std::unexpected(unwind_result.error());
                }

                result.warnings.emplace_back(
                    "An unwind-information record could not be parsed."
                );
            } else {
                function.unwind_info =
                    std::move(*unwind_result);
            }
        }

        function.valid = true;

        if (!result.runtime_functions.empty() &&
            !options_.allow_overlapping_functions) {

            const auto& previous =
                result.runtime_functions.back();

            if (previous.valid &&
                function.begin_address < previous.end_address) {
                return std::unexpected(make_error(
                    PEExceptionErrorCode::InvalidRuntimeFunction,
                    function.begin_address,
                    "Runtime-function entries overlap or are not ordered."
                ));
            }
        }

        result.runtime_functions.push_back(
            std::move(function)
        );
    }

    result.fully_parsed = options_.parse_unwind_info;
    return result;
}

} // namespace uncompile
