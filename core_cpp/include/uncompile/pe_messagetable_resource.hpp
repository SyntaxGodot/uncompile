#pragma once

#include "uncompile/pe_message_table.hpp"
#include "uncompile/pe_image.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEMessageTableResourceError {
    PEMessageTableErrorCode code{
        PEMessageTableErrorCode::InvalidData
    };

    std::size_t offset{0};
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    std::string message;
};

struct PEMessageTableResourceEntry {
    std::uint32_t resource_id{0};
    std::uint16_t language_id{0};

    std::size_t resource_size{0};

    PEMessageTable table;

    bool valid{false};
    std::vector<std::string> warnings;
};

struct PEMessageTableResourceSummary {
    std::vector<PEMessageTableResourceEntry> resources;

    std::size_t resource_count{0};
    std::size_t valid_resource_count{0};
    std::size_t invalid_resource_count{0};

    bool resource_directory_present{false};
    bool fully_parsed{false};

    std::vector<std::string> warnings;
};

struct PEMessageTableResourceOptions {
    std::size_t max_resources{4096};
    std::size_t max_total_resource_bytes{128 * 1024 * 1024};

    bool include_invalid_resources{true};
    bool reject_duplicate_resource_ids{false};

    PEMessageTableParserOptions message_parser_options{};
};

class PEMessageTableResourceParser {
public:
    explicit PEMessageTableResourceParser(
        PEMessageTableResourceOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEMessageTableResourceSummary,
                  PEMessageTableResourceError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEMessageTableResourceEntry,
                  PEMessageTableResourceError>
    parse_resource(
        std::span<const std::byte> resource_data,
        std::uint32_t resource_id,
        std::uint16_t language_id
    ) const;

    [[nodiscard]]
    const PEMessageTableResourceOptions& options() const noexcept {
        return options_;
    }

private:
    PEMessageTableResourceOptions options_;
};

} // namespace uncompile
