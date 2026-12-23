#include "uncompile/pe_menu.hpp"

#include <algorithm>
#include <cstdint>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint16_t MF_GRAYED = 0x0001;
constexpr std::uint16_t MF_DISABLED = 0x0002;
constexpr std::uint16_t MF_CHECKED = 0x0008;
constexpr std::uint16_t MF_POPUP = 0x0010;
constexpr std::uint16_t MF_SEPARATOR = 0x0800;
constexpr std::uint16_t MF_END = 0x0080;

constexpr std::uint32_t MFT_SEPARATOR = 0x00000800;
constexpr std::uint32_t MFS_CHECKED = 0x00000008;
constexpr std::uint32_t MFS_DEFAULT = 0x00001000;
constexpr std::uint32_t MFS_DISABLED = 0x00000003;
constexpr std::uint32_t MFS_HILITE = 0x00000080;

class Reader {
public:
    explicit Reader(std::span<const std::byte> data)
        : data_(data) {}

    bool seek(std::size_t position) noexcept {
        if (position > data_.size()) {
            return false;
        }
        position_ = position;
        return true;
    }

    bool align(std::size_t boundary) noexcept {
        if (boundary == 0) {
            return false;
        }

        const std::size_t remainder = position_ % boundary;
        if (remainder == 0) {
            return true;
        }

        const std::size_t padding = boundary - remainder;
        if (padding > data_.size() - position_) {
            return false;
        }

        position_ += padding;
        return true;
    }

    bool read_u8(std::uint8_t& value) noexcept {
        if (remaining() < 1) {
            return false;
        }

        value = std::to_integer<std::uint8_t>(data_[position_++]);
        return true;
    }

    bool read_u16(std::uint16_t& value) noexcept {
        if (remaining() < 2) {
            return false;
        }

        const auto a = std::to_integer<std::uint8_t>(data_[position_]);
        const auto b = std::to_integer<std::uint8_t>(data_[position_ + 1]);
        position_ += 2;

        value = static_cast<std::uint16_t>(
            a | (static_cast<std::uint16_t>(b) << 8U)
        );
        return true;
    }

    bool read_u32(std::uint32_t& value) noexcept {
        if (remaining() < 4) {
            return false;
        }

        value = 0;
        for (unsigned int i = 0; i < 4; ++i) {
            value |= static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(data_[position_ + i])
            ) << (i * 8U);
        }

        position_ += 4;
        return true;
    }

    bool read_utf16(std::string& output, std::size_t max_length) {
        output.clear();

        std::size_t units = 0;
        while (true) {
            std::uint16_t unit = 0;
            if (!read_u16(unit)) {
                return false;
            }

            if (unit == 0) {
                return true;
            }

            if (++units > max_length) {
                return false;
            }

            if (unit >= 0xD800 && unit <= 0xDBFF) {
                std::uint16_t low = 0;
                if (!read_u16(low) || low < 0xDC00 || low > 0xDFFF) {
                    return false;
                }

                const std::uint32_t codepoint =
                    0x10000U +
                    ((static_cast<std::uint32_t>(unit) - 0xD800U) << 10U) +
                    (static_cast<std::uint32_t>(low) - 0xDC00U);

                append_utf8(output, codepoint);
                continue;
            }

            if (unit >= 0xDC00 && unit <= 0xDFFF) {
                return false;
            }

            append_utf8(output, unit);
        }
    }

    std::size_t position() const noexcept {
        return position_;
    }

    std::size_t remaining() const noexcept {
        return data_.size() - position_;
    }

private:
    static void append_utf8(std::string& output, std::uint32_t cp) {
        if (cp <= 0x7F) {
            output.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FF) {
            output.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            output.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            output.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            output.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            output.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            output.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            output.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            output.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            output.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    std::span<const std::byte> data_;
    std::size_t position_{0};
};

struct ParseState {
    Reader& reader;
    const PEMenuParserOptions& options;
    std::size_t total_items{0};
    std::size_t total_popups{0};
    std::size_t total_separators{0};
};

bool parse_standard_items(
    ParseState& state,
    std::vector<PEMenuItem>& output,
    std::size_t depth,
    bool& terminated
) {
    terminated = false;

    if (depth > state.options.max_nesting_depth) {
        return false;
    }

    std::size_t local_count = 0;

    while (state.reader.remaining() > 0) {
        if (++local_count > state.options.max_items_per_menu ||
            ++state.total_items > state.options.max_total_items) {
            return false;
        }

        std::uint16_t flags = 0;
        std::uint16_t id = 0;

        if (!state.reader.read_u16(flags)) {
            return false;
        }

        const bool popup = (flags & MF_POPUP) != 0;
        const bool separator = (flags & MF_SEPARATOR) != 0;

        if (!popup && !state.reader.read_u16(id)) {
            return false;
        }

        PEMenuItem item;
        item.standard_flags = flags;
        item.command_id = id;
        item.is_popup = popup;
        item.is_separator = separator;
        item.is_checked = (flags & MF_CHECKED) != 0;
        item.is_disabled = (flags & (MF_GRAYED | MF_DISABLED)) != 0;

        if (separator) {
            ++state.total_separators;
        } else if (!state.reader.read_utf16(
            item.text, state.options.max_text_length
        )) {
            return false;
        }

        item.valid = true;

        if (popup) {
            ++state.total_popups;

            bool child_terminated = false;
            if (!parse_standard_items(
                state, item.children, depth + 1, child_terminated
            ) || !child_terminated) {
                return false;
            }
        }

        if (flags & MF_END) {
            terminated = true;
        }

        if (state.options.include_invalid_items || item.valid) {
            output.push_back(std::move(item));
        }

        if (terminated) {
            return true;
        }
    }

    return false;
}

bool parse_extended_items(
    ParseState& state,
    std::vector<PEMenuItem>& output,
    std::size_t depth,
    bool& terminated
) {
    terminated = false;

    if (depth > state.options.max_nesting_depth) {
        return false;
    }

    std::size_t local_count = 0;

    while (state.reader.remaining() > 0) {
        if (++local_count > state.options.max_items_per_menu ||
            ++state.total_items > state.options.max_total_items) {
            return false;
        }

        std::uint32_t type = 0;
        std::uint32_t state_flags = 0;
        std::uint32_t id = 0;
        std::uint16_t resource_info = 0;

        if (!state.reader.read_u32(type) ||
            !state.reader.read_u32(state_flags) ||
            !state.reader.read_u32(id) ||
            !state.reader.read_u16(resource_info)) {
            return false;
        }

        PEMenuItem item;
        item.item_type = type;
        item.item_state = state_flags;
        item.command_id = id;
        item.is_popup = (resource_info & 0x0001U) != 0;
        item.end_of_popup = (resource_info & 0x0080U) != 0;
        item.is_separator = (type & MFT_SEPARATOR) != 0;
        item.is_checked = (state_flags & MFS_CHECKED) != 0;
        item.is_default = (state_flags & MFS_DEFAULT) != 0;
        item.is_disabled = (state_flags & MFS_DISABLED) != 0;
        item.is_highlighted = (state_flags & MFS_HILITE) != 0;

        if (!item.is_separator &&
            !state.reader.read_utf16(
                item.text, state.options.max_text_length
            )) {
            return false;
        }

        item.valid = true;

        if (item.is_popup) {
            ++state.total_popups;

            if (!state.reader.align(4)) {
                return false;
            }

            if (!parse_extended_items(
                state, item.children, depth + 1, terminated
            ) || !terminated) {
                return false;
            }

            terminated = item.end_of_popup;
        } else {
            terminated = item.end_of_popup;
        }

        if (item.is_separator) {
            ++state.total_separators;
        }

        if (state.options.include_invalid_items || item.valid) {
            output.push_back(std::move(item));
        }

        if (terminated) {
            return true;
        }
    }

    return false;
}

} // namespace

PEMenuParser::PEMenuParser(PEMenuParserOptions options) noexcept
    : options_(options) {}

std::expected<PEMenuResource, PEMenuError>
PEMenuParser::parse_menu_data(
    std::span<const std::byte> menu_data,
    PEMenuFormat format,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (menu_data.empty() || menu_data.size() > options_.max_resource_size) {
        return std::unexpected(PEMenuError{
            PEMenuErrorCode::ResourceLimitExceeded,
            0,
            "Menu resource is empty or exceeds the configured size limit"
        });
    }

    Reader reader(menu_data);
    PEMenuResource menu;
    menu.resource_id = resource_id;
    menu.language_id = language_id;
    menu.format = format;

    if (format == PEMenuFormat::Standard) {
        if (!reader.read_u16(menu.version) ||
            !reader.read_u16(menu.offset)) {
            return std::unexpected(PEMenuError{
                PEMenuErrorCode::InvalidHeader,
                reader.position(),
                "Standard MENU header is truncated"
            });
        }

        if (menu.version != 0 || !reader.seek(4 + menu.offset)) {
            return std::unexpected(PEMenuError{
                PEMenuErrorCode::InvalidHeader,
                reader.position(),
                "Unsupported standard MENU header or invalid offset"
            });
        }
    } else {
        if (!reader.read_u16(menu.version) ||
            !reader.read_u16(menu.offset) ||
            !reader.read_u32(menu.help_id)) {
            return std::unexpected(PEMenuError{
                PEMenuErrorCode::InvalidHeader,
                reader.position(),
                "Extended MENUEX header is truncated"
            });
        }

        if (menu.version != 1 || !reader.align(4)) {
            return std::unexpected(PEMenuError{
                PEMenuErrorCode::InvalidHeader,
                reader.position(),
                "Unsupported extended MENUEX header"
            });
        }
    }

    ParseState state{reader, options_};
    bool terminated = false;

    const bool success = format == PEMenuFormat::Standard
        ? parse_standard_items(state, menu.items, 0, terminated)
        : parse_extended_items(state, menu.items, 0, terminated);

    if (!success || !terminated) {
        return std::unexpected(PEMenuError{
            PEMenuErrorCode::MissingEndMarker,
            reader.position(),
            "Menu structure is malformed, truncated, or missing an end marker"
        });
    }

    menu.valid = true;
    return menu;
}

std::expected<PEMenuSummary, PEMenuError>
PEMenuParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    (void)image;
    (void)file_data;

    return std::unexpected(PEMenuError{
        PEMenuErrorCode::ResourceDirectoryMissing,
        0,
        "PE menu resource enumeration is not yet connected"
    });
}

} // namespace uncompile
