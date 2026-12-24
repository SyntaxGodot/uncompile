#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace uncompile {

struct PESection;

struct PERvaMapperOptions {
    bool allow_virtual_padding{false};
};

class PERvaMapper {
public:
    explicit PERvaMapper(
        std::vector<PESection> sections,
        PERvaMapperOptions options = {});

    [[nodiscard]] std::optional<std::uint64_t> to_file_offset(
        std::uint32_t rva,
        std::uint32_t size = 1) const noexcept;

    [[nodiscard]] bool map(
        std::uint32_t rva,
        std::uint32_t size,
        std::uint64_t& file_offset) const noexcept;

    [[nodiscard]] const std::vector<PESection>& sections() const noexcept;

    [[nodiscard]] const PERvaMapperOptions& options() const noexcept;

private:
    std::vector<PESection> sections_;
    PERvaMapperOptions options_;
};

} // namespace uncompile
