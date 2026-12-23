#include "uncompile/pe_dialog.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

class Reader {
public:
    explicit Reader(std::span<const std::byte> data)
        : data_(data) {}

    [[nodiscard]] std::size_t position() const noexcept {
        return position_;
    }

    [[nodiscard]] std::size_t remaining() const noexcept {
        return data_.size() - position_;
    }

    bool align(std::size_t alignment) noexcept {
        if (alignment == 0 ||
            (alignment & (alignment - 1)) != 0) {
            return false;
        }

        const std::size_t remainder = position_ % alignment;
        const std::size_t padding =
            remainder == 0 ? 0 : alignment - remainder;

        if (padding > remaining()) {
            return false;
        }

        position_ += padding;
        return true;
    }

    bool read_u8(std::uint8_t& value) noexcept {
        if (remaining() < 1) {
            return false;
        }

        value = std::to_integer<std::uint8_t>(
            data_[position_++]
        );
        return true;
    }

    bool read_u16(std::uint16_t& value) noexcept {
        if (remaining() < 2) {
            return false;
        }

        value = static_cast<std::uint16_t>(
            std::to_integer<std::uint8_t>(data_[position_]) |
            (static_cast<std::uint16_t>(
                std::to_integer<std::uint8_t>(
                    data_[position_ + 1]
                )
            ) << 8U)
        );

        position_ += 2;
        return true;
    }

    bool read_i16(std::int16_t& value) noexcept {
        std::uint16_t raw = 0;

        if (!read_u16(raw)) {
            return false;
        }

        value = static_cast<std::int16_t>(raw);
        return true;
    }

    bool read_u32(std::uint32_t& value) noexcept {
        if (remaining() < 4) {
            return false;
        }

        value =
            static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(data_[position_])
            ) |
            (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(
                    data_[position_ + 1]
                )
            ) << 8U) |
            (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(
                    data_[position_ + 2]
                )
            ) << 16U) |
            (static_cast<std::uint32_t>(
                std::to_integer<std::uint8_t>(
                    data_[position_ + 3]
                )
            ) << 24U);

        position_ += 4;
        return true;
    }

    bool read_utf16(
        std::u16string& output,
        std::size_t maximum
    ) {
        output.clear();

        while (true) {
            if (remaining() < 2) {
                return false;
            }

            std::uint16_t value = 0;

            if (!read_u16(value)) {
                return false;
            }

            if (value == 0) {
                return true;
            }

            if (output.size() >= maximum) {
                return false;
            }

            output.push_back(static_cast<char16_t>(value));
        }
    }

    bool read_value(
        PEDialogValue& value,
        std::size_t maximum
    ) {
        std::uint16_t first = 0;

        if (!read_u16(first)) {
            return false;
        }

        if (first == 0) {
            value.kind = PEDialogValueKind::None;
            return true;
        }

        if (first == 0xFFFF) {
            std::uint16_t ordinal = 0;

            if (!read_u16(ordinal)) {
                return false;
            }

            value.kind = PEDialogValueKind::Ordinal;
            value.ordinal = ordinal;
            return true;
        }

        value.kind = PEDialogValueKind::String;
        value.text.push_back(static_cast<char16_t>(first));

        while (true) {
            std::uint16_t next = 0;

            if (!read_u16(next)) {
                return false;
            }

            if (next == 0) {
                return true;
            }

            if (value.text.size() >= maximum) {
                return false;
            }

            value.text.push_back(static_cast<char16_t>(next));
        }
    }

    bool read_bytes(
        std::vector<std::byte>& output,
        std::size_t count
    ) {
        if (count > remaining()) {
            return false;
        }

        output.assign(
            data_.begin() + static_cast<std::ptrdiff_t>(position_),
            data_.begin() + static_cast<std::ptrdiff_t>(
                position_ + count
            )
        );

        position_ += count;
        return true;
    }

private:
    std::span<const std::byte> data_;
    std::size_t position_{0};
};

PEDialogError make_error(
    PEDialogErrorCode code,
    std::size_t offset,
    std::string message
) {
    return PEDialogError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

PEDialogItemKind classify_control(
    const PEDialogValue& value
) {
    if (value.kind == PEDialogValueKind::Ordinal) {
        switch (value.ordinal) {
            case 0x0080:
                return PEDialogItemKind::Button;
            case 0x0081:
                return PEDialogItemKind::Edit;
            case 0x0082:
                return PEDialogItemKind::Static;
            case 0x0083:
                return PEDialogItemKind::ListBox;
            case 0x0084:
                return PEDialogItemKind::ScrollBar;
            case 0x0085:
                return PEDialogItemKind::ComboBox;
            default:
                return PEDialogItemKind::Custom;
        }
    }

    return value.kind == PEDialogValueKind::String
        ? PEDialogItemKind::Custom
        : PEDialogItemKind::Unknown;
}

bool read_control(
    Reader& reader,
    PEDialogControl& control,
    bool extended,
    const PEDialogParserOptions& options
) {
    if (!reader.align(4)) {
        return false;
    }

    if (extended && !reader.read_u32(control.help_id)) {
        return false;
    }

    if (!reader.read_u32(control.extended_style) ||
        !reader.read_u32(control.style) ||
        !reader.read_i16(control.x) ||
        !reader.read_i16(control.y) ||
        !reader.read_i16(control.width) ||
        !reader.read_i16(control.height)) {
        return false;
    }

    if (extended) {
        if (!reader.read_u32(control.control_id)) {
            return false;
        }
    } else {
        std::uint16_t id = 0;

        if (!reader.read_u16(id)) {
            return false;
        }

        control.control_id = id;
    }

    if (!reader.read_value(
            control.window_class,
            options.max_string_length
        ) ||
        !reader.read_value(
            control.title,
            options.max_string_length
        )) {
        return false;
    }

    std::uint16_t creation_size = 0;

    if (!reader.read_u16(creation_size)) {
        return false;
    }

    if (creation_size > options.max_creation_data_size) {
        return false;
    }

    if (options.preserve_creation_data) {
        if (!reader.read_bytes(
                control.creation_data,
                creation_size
            )) {
            return false;
        }
    } else {
        std::vector<std::byte> ignored;

        if (!reader.read_bytes(ignored, creation_size)) {
            return false;
        }
    }

    control.kind = classify_control(control.window_class);
    control.valid = true;
    return true;
}

} // namespace

PEDialogParser::PEDialogParser(
    PEDialogParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<PEDialogTemplate, PEDialogError>
PEDialogParser::parse_template_data(
    std::span<const std::byte> template_data,
    std::uint16_t resource_id,
    std::uint16_t language_id
) const {
    if (template_data.empty()) {
        return std::unexpected(make_error(
            PEDialogErrorCode::InvalidTemplate,
            0,
            "Dialog template is empty."
        ));
    }

    if (template_data.size() > options_.max_template_size ||
        options_.max_controls_per_dialog == 0 ||
        options_.max_string_length == 0) {
        return std::unexpected(make_error(
            PEDialogErrorCode::ResourceLimitExceeded,
            0,
            "Dialog template exceeds configured parser limits."
        ));
    }

    Reader reader(template_data);
    PEDialogTemplate result;

    result.resource_id = resource_id;
    result.language_id = language_id;

    // Extended templates begin with dlgVer=1 and signature=0xFFFF.
    // The standard template starts with DWORD style and exStyle.
    std::uint16_t first = 0;
    std::uint16_t second = 0;

    if (!reader.read_u16(first) ||
        !reader.read_u16(second)) {
        return std::unexpected(make_error(
            PEDialogErrorCode::TruncatedData,
            0,
            "Dialog template is too short to identify its format."
        ));
    }

    const bool extended = first == 1 && second == 0xFFFF;
    result.extended_template = extended;

    std::uint32_t style = 0;
    std::uint32_t extended_style = 0;
    std::uint16_t count = 0;

    if (extended) {
        if (!reader.read_u32(result.help_id) ||
            !reader.read_u32(extended_style) ||
            !reader.read_u32(style) ||
            !reader.read_u16(count)) {
            return std::unexpected(make_error(
                PEDialogErrorCode::TruncatedData,
                reader.position(),
                "Extended dialog header is truncated."
            ));
        }
    } else {
        // The first two DWORDs were already partially consumed as WORDs.
        // Reconstruct them without seeking or reading outside the input.
        style =
            static_cast<std::uint32_t>(first) |
            (static_cast<std::uint32_t>(second) << 16U);

        if (!reader.read_u32(extended_style) ||
            !reader.read_u16(count)) {
            return std::unexpected(make_error(
                PEDialogErrorCode::TruncatedData,
                reader.position(),
                "Standard dialog header is truncated."
            ));
        }
    }

    result.style = style;
    result.extended_style = extended_style;
    result.control_count = count;

    if (count > options_.max_controls_per_dialog) {
        return std::unexpected(make_error(
            PEDialogErrorCode::ResourceLimitExceeded,
            reader.position(),
            "Dialog control count exceeds the configured limit."
        ));
    }

    if (!reader.read_i16(result.x) ||
        !reader.read_i16(result.y) ||
        !reader.read_i16(result.width) ||
        !reader.read_i16(result.height)) {
        return std::unexpected(make_error(
            PEDialogErrorCode::TruncatedData,
            reader.position(),
            "Dialog coordinates are truncated."
        ));
    }

    if (!reader.read_value(result.menu, options_.max_string_length) ||
        !reader.read_value(
            result.window_class,
            options_.max_string_length
        ) ||
        !reader.read_value(result.title, options_.max_string_length)) {
        return std::unexpected(make_error(
            PEDialogErrorCode::InvalidString,
            reader.position(),
            "Dialog menu, class, or title field is malformed."
        ));
    }

    // DS_SETFONT is 0x40. Extended templates have additional font fields.
    if ((result.style & 0x40U) != 0) {
        if (!reader.read_u16(result.font.point_size)) {
            return std::unexpected(make_error(
                PEDialogErrorCode::TruncatedData,
                reader.position(),
                "Dialog font point size is truncated."
            ));
        }

        if (extended) {
            std::uint16_t weight = 0;
            std::uint8_t italic = 0;
            std::uint8_t charset = 0;

            if (!reader.read_u16(weight) ||
                !reader.read_u8(italic) ||
                !reader.read_u8(charset)) {
                return std::unexpected(make_error(
                    PEDialogErrorCode::TruncatedData,
                    reader.position(),
                    "Extended dialog font metadata is truncated."
                ));
            }

            result.font.weight = weight;
            result.font.italic = italic;
            result.font.charset = charset;
        }

        if (!reader.read_utf16(
                result.font.face_name,
                options_.max_string_length
            )) {
            return std::unexpected(make_error(
                PEDialogErrorCode::InvalidString,
                reader.position(),
                "Dialog font face name is malformed."
            ));
        }

        result.font.present = true;
    }

    result.controls.reserve(count);

    for (std::size_t i = 0; i < count; ++i) {
        PEDialogControl control;

        if (!read_control(
                reader,
                control,
                extended,
                options_
            )) {
            return std::unexpected(make_error(
                PEDialogErrorCode::InvalidControl,
                reader.position(),
                "Dialog control record is malformed or truncated."
            ));
        }

        result.controls.push_back(std::move(control));
    }

    result.valid = true;
    return result;
}

std::expected<PEDialogSummary, PEDialogError>
PEDialogParser::parse(
    const PEImage&,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEDialogErrorCode::InvalidImage,
            0,
            "Cannot inspect dialog resources in an empty PE image."
        ));
    }

    if (options_.max_dialogs == 0 ||
        options_.max_total_controls == 0) {
        return std::unexpected(make_error(
            PEDialogErrorCode::ResourceLimitExceeded,
            0,
            "Dialog parser limits must be greater than zero."
        ));
    }

    return std::unexpected(make_error(
        PEDialogErrorCode::ResourceDirectoryMissing,
        0,
        "PE resource enumeration is required to locate RT_DIALOG entries."
    ));
}

} // namespace uncompile
