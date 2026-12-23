#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEExceptionErrorCode {
    InvalidImage,
    MissingDirectory,
    InvalidDirectory,
    InvalidDirectorySize,
    AddressTranslationFailed,
    InvalidRuntimeFunction,
    InvalidUnwindInformation,
    InvalidChainedEntry,
    UnsupportedArchitecture,
    ResourceLimitExceeded
};

struct PEExceptionError {
    PEExceptionErrorCode code{
        PEExceptionErrorCode::InvalidImage
    };

    std::uint64_t address{0};
    std::string message;
};

enum class PEExceptionArchitecture {
    Unknown,
    X64,
    ARM64,
    ARM64EC
};

enum class PEUnwindFormat {
    Unknown,
    X64UnwindInfo,
    ARM64Packed,
    ARM64Full
};

enum class PEUnwindFlag : std::uint8_t {
    None = 0,
    ExceptionHandler = 1,
    TerminationHandler = 2,
    ChainedInfo = 4
};

struct PEUnwindInfo {
    std::uint32_t rva{0};
    std::uint32_t version{0};

    std::uint8_t flags{0};
    std::uint8_t prolog_size{0};
    std::uint8_t code_count{0};
    std::uint8_t frame_register{0};
    std::uint8_t frame_offset{0};

    std::uint64_t handler_rva{0};

    std::uint32_t chained_begin_address{0};
    std::uint32_t chained_end_address{0};
    std::uint32_t chained_unwind_info{0};

    PEUnwindFormat format{PEUnwindFormat::Unknown};

    bool has_exception_handler{false};
    bool has_termination_handler{false};
    bool has_chained_info{false};

    bool parsed{false};
    std::vector<std::byte> raw_data;
};

struct PERuntimeFunction {
    std::uint32_t begin_address{0};
    std::uint32_t end_address{0};
    std::uint32_t unwind_info_address{0};

    std::uint32_t function_size{0};

    PEUnwindInfo unwind_info;

    bool valid{false};
};

struct PEExceptionDirectory {
    PEExceptionArchitecture architecture{
        PEExceptionArchitecture::Unknown
    };

    std::uint32_t directory_rva{0};
    std::uint32_t directory_size{0};

    std::uint64_t file_offset{0};

    std::size_t entry_count{0};

    bool present{false};
    bool fully_parsed{false};

    std::vector<PERuntimeFunction> runtime_functions;
    std::vector<std::string> warnings;
};

struct PEExceptionParserOptions {
    std::size_t max_runtime_functions{1'000'000};

    std::size_t max_unwind_data_size{64 * 1024};

    bool parse_unwind_info{true};
    bool validate_function_ranges{true};
    bool validate_unwind_addresses{true};
    bool extract_raw_unwind_data{false};

    bool allow_overlapping_functions{false};
};

class PEExceptionParser {
public:
    explicit PEExceptionParser(
        PEExceptionParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEExceptionDirectory, PEExceptionError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<PEUnwindInfo, PEExceptionError>
    parse_x64_unwind_info(
        const PEImage& image,
        std::span<const std::byte> file_data,
        std::uint32_t unwind_rva
    ) const;

    [[nodiscard]]
    std::expected<std::uint64_t, PEExceptionError>
    rva_to_file_offset(
        const PEImage& image,
        std::uint64_t rva,
        std::uint64_t size
    ) const;

    [[nodiscard]]
    PEExceptionArchitecture detect_architecture(
        const PEImage& image
    ) const noexcept;

    PEExceptionParserOptions options_;
};

} // namespace uncompile
