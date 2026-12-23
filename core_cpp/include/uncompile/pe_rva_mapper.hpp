#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace uncompile {

struct PERvaSection {
    std::uint32_t virtual_address{0};
    std::uint32_t virtual_size{0};
    std::uint32_t raw_offset{0};
    std::uint32_t raw_size{0};
    std::string name;
};

struct PERvaMapping {
    std::uint32_t rva{0};
    std::uint64_t file_offset{0};
    std::uint64_t available_bytes{0};
    std::size_t section_index{0};
};

struct PERvaMapperOptions {
    std::uint64_t file_size{0};
    std::uint32_t size_of_headers{0};
    bool allow_header_mapping{true};
    bool allow_virtual_padding{false};
};

class PERvaMapper {
public:
    explicit PERvaMapper(
        PERvaMapperOptions options = {},
        std::vector<PERvaSection> sections = {})
        : options_(options), sections_(std::move(sections)) {}

    [[nodiscard]] std::optional<PERvaMapping>
    map(std::uint32_t rva, std::uint64_t requested_size = 1) const {
        if (requested_size == 0) {
            return std::nullopt;
        }

        const std::uint64_t rva_start = rva;
        if (requested_size >
            std::numeric_limits<std::uint64_t>::max() - rva_start) {
            return std::nullopt;
        }

        const std::uint64_t rva_end = rva_start + requested_size;

        if (options_.allow_header_mapping &&
            rva_start < options_.size_of_headers) {
            if (rva_end > options_.size_of_headers ||
                rva_end > options_.file_size) {
                return std::nullopt;
            }

            return PERvaMapping{
                rva,
                rva_start,
                options_.size_of_headers - rva_start,
                static_cast<std::size_t>(-1)
            };
        }

        for (std::size_t i = 0; i < sections_.size(); ++i) {
            const auto& section = sections_[i];

            const std::uint64_t virtual_start = section.virtual_address;
            const std::uint64_t virtual_extent =
                section.virtual_size > section.raw_size
                    ? section.virtual_size
                    : section.raw_size;

            if (virtual_extent == 0 ||
                virtual_extent >
                    std::numeric_limits<std::uint64_t>::max() - virtual_start) {
                continue;
            }

            const std::uint64_t virtual_end =
                virtual_start + virtual_extent;

            if (rva_start < virtual_start || rva_start >= virtual_end) {
                continue;
            }

            const std::uint64_t delta = rva_start - virtual_start;

            if (delta >= section.raw_size) {
                if (!options_.allow_virtual_padding) {
                    return std::nullopt;
                }
                return std::nullopt;
            }

            const std::uint64_t raw_available =
                static_cast<std::uint64_t>(section.raw_size) - delta;

            if (requested_size > raw_available) {
                return std::nullopt;
            }

            const std::uint64_t raw_start =
                static_cast<std::uint64_t>(section.raw_offset) + delta;

            if (raw_start > options_.file_size ||
                requested_size > options_.file_size - raw_start) {
                return std::nullopt;
            }

            return PERvaMapping{
                rva,
                raw_start,
                raw_available,
                i
            };
        }

        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t>
    to_file_offset(std::uint32_t rva,
                   std::uint64_t requested_size = 1) const {
        const auto result = map(rva, requested_size);
        if (!result) {
            return std::nullopt;
        }
        return result->file_offset;
    }

    [[nodiscard]] const std::vector<PERvaSection>&
    sections() const noexcept {
        return sections_;
    }

    [[nodiscard]] const PERvaMapperOptions&
    options() const noexcept {
        return options_;
    }

private:
    PERvaMapperOptions options_;
    std::vector<PERvaSection> sections_;
};

} // namespace uncompile
