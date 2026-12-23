#include "uncompile/pe_version_info.hpp"

#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::uint32_t VS_FIXEDFILEINFO_SIGNATURE = 0xFEEF04BDU;
constexpr std::size_t FIXED_FILE_INFO_SIZE = 52;

struct Block {
    std::size_t start{0};
    std::size_t end{0};
    std::size_t value_start{0};
    std::size_t value_end{0};
    std::size_t children_start{0};

    std::uint16_t value_length{0};
    std::uint16_t type{0};
    std::string key;
};

[[nodiscard]]
bool fits(
    std::size_t offset,
    std::size_t size,
    std::size_t total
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
    return
        static_cast<std::uint32_t>(read_u16(data, offset)) |
        (static_cast<std::uint32_t>(read_u16(data, offset + 2)) << 16);
}

[[nodiscard]]
std::size_t align4(std::size_t value) noexcept {
    if (value > std::numeric_limits<std::size_t>::max() - 3) {
        return std::numeric_limits<std::size_t>::max();
    }

    return (value + 3U) & ~std::size_t{3U};
}

[[nodiscard]]
PEVersionInfoError error(
    PEVersionInfoErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEVersionInfoError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
}

[[nodiscard]]
std::expected<std::string, PEVersionInfoError> read_utf16(
    std::span<const std::byte> data,
    std::size_t& cursor,
    std::size_t limit,
    std::size_t max_chars,
    std::uint64_t base_offset,
    bool reject_invalid
) {
    std::string output;
    std::size_t chars = 0;

    while (cursor + 2 <= limit) {
        const std::uint16_t first = read_u16(data, cursor);
        cursor += 2;

        if (first == 0) {
            return output;
        }

        if (++chars > max_chars) {
            return std::unexpected(error(
                PEVersionInfoErrorCode::ResourceLimitExceeded,
                base_offset + cursor,
                "UTF-16 string exceeds configured character limit."
            ));
        }

        std::uint32_t codepoint = first;

        if (first >= 0xD800 && first <= 0xDBFF) {
            if (cursor + 2 > limit) {
                return std::unexpected(error(
                    PEVersionInfoErrorCode::InvalidString,
                    base_offset + cursor,
                    "Incomplete UTF-16 surrogate pair."
                ));
            }

            const std::uint16_t second = read_u16(data, cursor);

            if (second < 0xDC00 || second > 0xDFFF) {
                if (reject_invalid) {
                    return std::unexpected(error(
                        PEVersionInfoErrorCode::InvalidString,
                        base_offset + cursor,
                        "Invalid UTF-16 surrogate pair."
                    ));
                }

                output += "\xEF\xBF\xBD";
                continue;
            }

            cursor += 2;

            codepoint =
                0x10000U +
                ((static_cast<std::uint32_t>(first) - 0xD800U) << 10) +
                (static_cast<std::uint32_t>(second) - 0xDC00U);
        } else if (first >= 0xDC00 && first <= 0xDFFF) {
            if (reject_invalid) {
                return std::unexpected(error(
                    PEVersionInfoErrorCode::InvalidString,
                    base_offset + cursor - 2,
                    "Unexpected UTF-16 low surrogate."
                ));
            }

            output += "\xEF\xBF\xBD";
            continue;
        }

        if (codepoint <= 0x7F) {
            output.push_back(static_cast<char>(codepoint));
        } else if (codepoint <= 0x7FF) {
            output.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        } else if (codepoint <= 0xFFFF) {
            output.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
            output.push_back(static_cast<char>(
                0x80 | ((codepoint >> 6) & 0x3F)
            ));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        } else {
            output.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
            output.push_back(static_cast<char>(
                0x80 | ((codepoint >> 12) & 0x3F)
            ));
            output.push_back(static_cast<char>(
                0x80 | ((codepoint >> 6) & 0x3F)
            ));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        }
    }

    return std::unexpected(error(
        PEVersionInfoErrorCode::InvalidString,
        base_offset + cursor,
        "UTF-16 string is not null-terminated within its parent block."
    ));
}

[[nodiscard]]
std::expected<Block, PEVersionInfoError> parse_block(
    std::span<const std::byte> data,
    std::size_t start,
    std::size_t parent_end,
    const PEVersionInfoParserOptions& options,
    std::uint64_t base_offset
) {
    if (!fits(start, 6, parent_end)) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidHeader,
            base_offset + start,
            "Version-resource block header is truncated."
        ));
    }

    Block block;
    block.start = start;

    const std::uint16_t length = read_u16(data, start);
    block.value_length = read_u16(data, start + 2);
    block.type = read_u16(data, start + 4);

    if (length < 6 || !fits(start, length, parent_end)) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidLength,
            base_offset + start,
            "Version-resource block exceeds its parent boundary."
        ));
    }

    block.end = start + length;

    std::size_t cursor = start + 6;

    auto key = read_utf16(
        data,
        cursor,
        block.end,
        options.max_key_length,
        base_offset,
        options.reject_invalid_utf16
    );

    if (!key) {
        return std::unexpected(key.error());
    }

    block.key = std::move(*key);

    const std::size_t aligned_value = align4(cursor);

    if (aligned_value == std::numeric_limits<std::size_t>::max() ||
        aligned_value > block.end) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidLength,
            base_offset + cursor,
            "Invalid alignment before version-resource value."
        ));
    }

    block.value_start = aligned_value;

    const std::size_t value_bytes =
        block.type == 1
            ? static_cast<std::size_t>(block.value_length) * 2U
            : static_cast<std::size_t>(block.value_length);

    if (!fits(block.value_start, value_bytes, block.end)) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidLength,
            base_offset + block.value_start,
            "Version-resource value exceeds its block."
        ));
    }

    block.value_end = block.value_start + value_bytes;

    block.children_start = align4(block.value_end);

    if (block.children_start == std::numeric_limits<std::size_t>::max() ||
        block.children_start > block.end) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidLength,
            base_offset + block.value_end,
            "Invalid alignment before version-resource children."
        ));
    }

    return block;
}

[[nodiscard]]
PEVersionNumber decode_version(std::uint32_t ms, std::uint32_t ls) {
    return PEVersionNumber{
        .major = static_cast<std::uint16_t>(ms >> 16),
        .minor = static_cast<std::uint16_t>(ms & 0xFFFFU),
        .build = static_cast<std::uint16_t>(ls >> 16),
        .revision = static_cast<std::uint16_t>(ls & 0xFFFFU)
    };
}

[[nodiscard]]
std::expected<void, PEVersionInfoError> parse_fixed_info(
    std::span<const std::byte> data,
    const Block& block,
    PEVersionInfo& result,
    std::uint64_t base_offset
) {
    if (block.value_length < FIXED_FILE_INFO_SIZE ||
        !fits(block.value_start, FIXED_FILE_INFO_SIZE, block.end)) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidLength,
            base_offset + block.value_start,
            "VS_FIXEDFILEINFO is truncated."
        ));
    }

    const std::size_t p = block.value_start;

    PEFixedFileInfo info;

    info.signature = read_u32(data, p);
    info.structure_version = read_u32(data, p + 4);

    info.file_version = decode_version(
        read_u32(data, p + 8),
        read_u32(data, p + 12)
    );

    info.product_version = decode_version(
        read_u32(data, p + 16),
        read_u32(data, p + 20)
    );

    info.file_flags_mask = read_u32(data, p + 24);
    info.file_flags = read_u32(data, p + 28);
    info.file_os = read_u32(data, p + 32);
    info.file_type = read_u32(data, p + 36);
    info.file_subtype = read_u32(data, p + 40);
    info.file_date_ms = read_u32(data, p + 44);
    info.file_date_ls = read_u32(data, p + 48);

    info.present = true;
    info.signature_valid =
        info.signature == VS_FIXEDFILEINFO_SIGNATURE;

    if (!info.signature_valid) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidHeader,
            base_offset + p,
            "VS_FIXEDFILEINFO signature is invalid."
        ));
    }

    result.fixed_file_info = info;
    return {};
}

[[nodiscard]]
std::expected<void, PEVersionInfoError> parse_string_table(
    std::span<const std::byte> data,
    const Block& table_block,
    PEVersionInfo& result,
    const PEVersionInfoParserOptions& options,
    std::uint64_t base_offset
) {
    if (result.string_tables.size() >= options.max_string_tables) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::ResourceLimitExceeded,
            base_offset + table_block.start,
            "Too many version string tables."
        ));
    }

    PEVersionStringTable table;
    table.table_key = table_block.key;

    if (table_block.key.size() == 8) {
        try {
            table.language_id = static_cast<std::uint16_t>(
                std::stoul(table_block.key.substr(0, 4), nullptr, 16)
            );

            table.code_page = static_cast<std::uint16_t>(
                std::stoul(table_block.key.substr(4, 4), nullptr, 16)
            );
        } catch (...) {
            result.warnings.emplace_back(
                "A version string table has an invalid language/code-page key."
            );
        }
    }

    std::size_t cursor = table_block.children_start;

    while (cursor < table_block.end) {
        if (table_block.end - cursor < 6) {
            break;
        }

        auto child = parse_block(
            data,
            cursor,
            table_block.end,
            options,
            base_offset
        );

        if (!child) {
            return std::unexpected(child.error());
        }

        if (table.strings.size() >= options.max_strings_per_table) {
            return std::unexpected(error(
                PEVersionInfoErrorCode::ResourceLimitExceeded,
                base_offset + cursor,
                "Too many strings in a version string table."
            ));
        }

        if (child->type != 1) {
            result.warnings.emplace_back(
                "A version string has a non-text value type."
            );
        } else if (child->value_length > options.max_string_length) {
            return std::unexpected(error(
                PEVersionInfoErrorCode::ResourceLimitExceeded,
                base_offset + child->value_start,
                "Version string exceeds configured size limit."
            ));
        } else {
            std::size_t value_cursor = child->value_start;

            auto value = read_utf16(
                data,
                value_cursor,
                child->value_end,
                options.max_string_length,
                base_offset,
                options.reject_invalid_utf16
            );

            if (!value) {
                return std::unexpected(value.error());
            }

            table.strings.push_back(PEVersionString{
                .key = child->key,
                .value = std::move(*value)
            });
        }

        const std::size_t next = align4(child->end);

        if (next <= cursor || next > table_block.end) {
            cursor = child->end;
        } else {
            cursor = next;
        }
    }

    result.string_tables.push_back(std::move(table));
    return {};
}

[[nodiscard]]
std::expected<void, PEVersionInfoError> parse_children(
    std::span<const std::byte> data,
    const Block& parent,
    PEVersionInfo& result,
    const PEVersionInfoParserOptions& options,
    std::uint64_t base_offset,
    unsigned depth
) {
    if (depth > 8) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::ResourceLimitExceeded,
            base_offset + parent.start,
            "Version-resource nesting depth exceeded."
        ));
    }

    std::size_t cursor = parent.children_start;

    while (cursor < parent.end) {
        if (parent.end - cursor < 6) {
            break;
        }

        auto child = parse_block(
            data,
            cursor,
            parent.end,
            options,
            base_offset
        );

        if (!child) {
            return std::unexpected(child.error());
        }

        if (child->key == "StringFileInfo" &&
            options.parse_string_tables) {

            std::size_t table_cursor = child->children_start;

            while (table_cursor < child->end) {
                if (child->end - table_cursor < 6) {
                    break;
                }

                auto table = parse_block(
                    data,
                    table_cursor,
                    child->end,
                    options,
                    base_offset
                );

                if (!table) {
                    return std::unexpected(table.error());
                }

                auto parsed = parse_string_table(
                    data,
                    *table,
                    result,
                    options,
                    base_offset
                );

                if (!parsed) {
                    return std::unexpected(parsed.error());
                }

                const std::size_t next = align4(table->end);
                table_cursor =
                    next > table_cursor && next <= child->end
                        ? next
                        : table->end;
            }
        } else if (child->key == "VarFileInfo" &&
                   options.parse_translations) {

            std::size_t var_cursor = child->children_start;

            while (var_cursor < child->end) {
                if (child->end - var_cursor < 6) {
                    break;
                }

                auto var = parse_block(
                    data,
                    var_cursor,
                    child->end,
                    options,
                    base_offset
                );

                if (!var) {
                    return std::unexpected(var.error());
                }

                if (var->key == "Translation") {
                    const std::size_t bytes =
                        var->value_length;

                    if (bytes % 4 != 0 ||
                        !fits(var->value_start, bytes, var->end)) {
                        return std::unexpected(error(
                            PEVersionInfoErrorCode::InvalidTranslation,
                            base_offset + var->value_start,
                            "Translation value has an invalid size."
                        ));
                    }

                    for (std::size_t p = var->value_start;
                         p < var->value_start + bytes;
                         p += 4) {

                        if (result.translations.size() >=
                            options.max_translations) {
                            return std::unexpected(error(
                                PEVersionInfoErrorCode::ResourceLimitExceeded,
                                base_offset + p,
                                "Too many version translation records."
                            ));
                        }

                        result.translations.push_back(
                            PEVersionTranslation{
                                .language_id = read_u16(data, p),
                                .code_page = read_u16(data, p + 2)
                            }
                        );
                    }
                }

                const std::size_t next = align4(var->end);
                var_cursor =
                    next > var_cursor && next <= child->end
                        ? next
                        : var->end;
            }
        }

        const std::size_t next = align4(child->end);

        cursor =
            next > cursor && next <= parent.end
                ? next
                : child->end;
    }

    return {};
}

} // namespace

std::string PEVersionNumber::to_string() const {
    return std::to_string(major) + "." +
           std::to_string(minor) + "." +
           std::to_string(build) + "." +
           std::to_string(revision);
}

const std::string* PEVersionInfo::find_string(
    const std::string& key,
    std::uint16_t language_id,
    std::uint16_t code_page
) const noexcept {
    for (const auto& table : string_tables) {
        if (language_id != 0 &&
            table.language_id != language_id) {
            continue;
        }

        if (code_page != 0 &&
            table.code_page != code_page) {
            continue;
        }

        for (const auto& item : table.strings) {
            if (item.key == key) {
                return &item.value;
            }
        }
    }

    return nullptr;
}

PEVersionInfoParser::PEVersionInfoParser(
    PEVersionInfoParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::expected<PEVersionInfo, PEVersionInfoError>
PEVersionInfoParser::parse(
    const PEImage&,
    std::span<const std::byte>
) const {
    return std::unexpected(error(
        PEVersionInfoErrorCode::ResourceNotFound,
        0,
        "PE resource-directory integration is pending. Use parse_resource() with the extracted RT_VERSION resource bytes."
    ));
}

std::expected<PEVersionInfo, PEVersionInfoError>
PEVersionInfoParser::parse_resource(
    std::span<const std::byte> resource_data,
    std::uint64_t file_offset
) const {
    if (resource_data.empty()) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidResource,
            file_offset,
            "Version resource is empty."
        ));
    }

    if (resource_data.size() > options_.max_resource_size) {
        return std::unexpected(error(
            PEVersionInfoErrorCode::ResourceLimitExceeded,
            file_offset,
            "Version resource exceeds configured size limit."
        ));
    }

    auto root = parse_block(
        resource_data,
        0,
        resource_data.size(),
        options_,
        file_offset
    );

    if (!root) {
        return std::unexpected(root.error());
    }

    if (root->key != "VS_VERSION_INFO") {
        return std::unexpected(error(
            PEVersionInfoErrorCode::InvalidResource,
            file_offset,
            "Root key is not VS_VERSION_INFO."
        ));
    }

    PEVersionInfo result;

    result.found = true;
    result.structure_length =
        read_u16(resource_data, 0);

    result.value_length =
        read_u16(resource_data, 2);

    result.type =
        read_u16(resource_data, 4);

    result.root_key = root->key;
    result.resource_file_offset = file_offset;
    result.resource_size = resource_data.size();

    if (options_.parse_fixed_file_info &&
        root->value_length != 0) {

        auto parsed = parse_fixed_info(
            resource_data,
            *root,
            result,
            file_offset
        );

        if (!parsed) {
            result.warnings.push_back(parsed.error().message);
        }
    }

    auto children = parse_children(
        resource_data,
        *root,
        result,
        options_,
        file_offset,
        0
    );

    if (!children) {
        return std::unexpected(children.error());
    }

    result.valid =
        result.found &&
        (!result.fixed_file_info.present ||
         result.fixed_file_info.signature_valid);

    if (!result.fixed_file_info.present) {
        result.warnings.emplace_back(
            "No valid VS_FIXEDFILEINFO value was extracted."
        );
    }

    return result;
}

} // namespace uncompile
