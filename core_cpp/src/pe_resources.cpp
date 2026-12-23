#include "uncompile/pe_resources.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <string>
#include <unordered_set>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t RESOURCE_DIRECTORY_HEADER_SIZE = 16;
constexpr std::size_t RESOURCE_DIRECTORY_ENTRY_SIZE = 8;
constexpr std::size_t RESOURCE_DATA_ENTRY_SIZE = 16;

constexpr std::uint32_t NAME_IS_STRING = 0x80000000U;
constexpr std::uint32_t DATA_IS_DIRECTORY = 0x80000000U;
constexpr std::uint32_t RESOURCE_OFFSET_MASK = 0x7FFFFFFFU;
constexpr std::uint32_t RESOURCE_ID_MASK = 0x7FFFFFFFU;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t length,
    std::uint64_t total
) noexcept {
    return offset <= total && length <= total - offset;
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
PEResourceError make_error(
    PEResourceErrorCode code,
    std::uint64_t address,
    std::string message
) {
    return PEResourceError{
        .code = code,
        .address = address,
        .message = std::move(message)
    };
}

} // namespace

PEResourceParser::PEResourceParser(
    PEResourceParserOptions options
) noexcept
    : options_(std::move(options)) {
}

std::string PEResourceParser::type_name(
    const PEResourceIdentifier& identifier
) {
    if (identifier.is_named()) {
        std::string result;

        for (char16_t character : identifier.name) {
            if (character <= 0x7F) {
                result.push_back(static_cast<char>(character));
            } else {
                result.push_back('?');
            }
        }

        return result;
    }

    switch (static_cast<PEResourceType>(identifier.numeric_id)) {
        case PEResourceType::Cursor: return "CURSOR";
        case PEResourceType::Bitmap: return "BITMAP";
        case PEResourceType::Icon: return "ICON";
        case PEResourceType::Menu: return "MENU";
        case PEResourceType::Dialog: return "DIALOG";
        case PEResourceType::String: return "STRING";
        case PEResourceType::FontDirectory: return "FONT_DIRECTORY";
        case PEResourceType::Font: return "FONT";
        case PEResourceType::Accelerator: return "ACCELERATOR";
        case PEResourceType::RawData: return "RCDATA";
        case PEResourceType::MessageTable: return "MESSAGE_TABLE";
        case PEResourceType::GroupCursor: return "GROUP_CURSOR";
        case PEResourceType::GroupIcon: return "GROUP_ICON";
        case PEResourceType::Version: return "VERSION";
        case PEResourceType::DialogInclude: return "DIALOG_INCLUDE";
        case PEResourceType::PlugAndPlay: return "PLUG_AND_PLAY";
        case PEResourceType::VXD: return "VXD";
        case PEResourceType::AnimatedCursor: return "ANIMATED_CURSOR";
        case PEResourceType::AnimatedIcon: return "ANIMATED_ICON";
        case PEResourceType::HTML: return "HTML";
        case PEResourceType::Manifest: return "MANIFEST";
        default: return "RESOURCE_" +
            std::to_string(identifier.numeric_id);
    }
}

std::expected<PEResourceIdentifier, PEResourceError>
PEResourceParser::parse_identifier(
    std::span<const std::byte> file_data,
    std::uint64_t resource_directory_offset,
    std::uint32_t encoded_identifier
) const {
    PEResourceIdentifier identifier;

    if ((encoded_identifier & NAME_IS_STRING) == 0) {
        identifier.kind = PEResourceIdentifierKind::Numeric;
        identifier.numeric_id =
            encoded_identifier & RESOURCE_ID_MASK;

        return identifier;
    }

    const std::uint32_t name_offset =
        encoded_identifier & RESOURCE_OFFSET_MASK;

    if (resource_directory_offset >
        std::numeric_limits<std::uint64_t>::max() - name_offset) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidName,
            name_offset,
            "Resource name offset overflow."
        ));
    }

    const std::uint64_t absolute_offset =
        resource_directory_offset + name_offset;

    if (!range_fits(absolute_offset, 2, file_data.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidName,
            absolute_offset,
            "Resource name length is outside the input file."
        ));
    }

    const std::uint16_t length = read_u16(
        file_data,
        static_cast<std::size_t>(absolute_offset)
    );

    if (length > options_.max_name_characters) {
        return std::unexpected(make_error(
            PEResourceErrorCode::ResourceLimitExceeded,
            absolute_offset,
            "Resource name exceeds the configured character limit."
        ));
    }

    const std::uint64_t name_bytes =
        static_cast<std::uint64_t>(length) * 2;

    const std::uint64_t text_offset = absolute_offset + 2;

    if (!range_fits(text_offset, name_bytes, file_data.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidName,
            text_offset,
            "Resource UTF-16 name exceeds the input file."
        ));
    }

    identifier.kind = PEResourceIdentifierKind::Named;
    identifier.name.reserve(length);

    for (std::size_t i = 0; i < length; ++i) {
        identifier.name.push_back(read_u16(
            file_data,
            static_cast<std::size_t>(text_offset + i * 2)
        ));
    }

    return identifier;
}

std::expected<PEResourceTable, PEResourceError>
PEResourceParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    constexpr std::size_t RESOURCE_DIRECTORY_INDEX = 2;

    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidImage,
            0,
            "Cannot parse resources from an empty file."
        ));
    }

    if (image.optional_header.data_directories.size() <=
        RESOURCE_DIRECTORY_INDEX) {
        return std::unexpected(make_error(
            PEResourceErrorCode::MissingResourceDirectory,
            RESOURCE_DIRECTORY_INDEX,
            "PE image does not contain a resource directory entry."
        ));
    }

    const auto& directory =
        image.optional_header.data_directories[
            RESOURCE_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 || directory.size == 0) {
        return std::unexpected(make_error(
            PEResourceErrorCode::MissingResourceDirectory,
            directory.virtual_address,
            "PE resource directory is empty."
        ));
    }

    PEUtils utils(image);

    auto root_offset_result =
        utils.rva_to_file_offset(directory.virtual_address);

    if (!root_offset_result) {
        return std::unexpected(make_error(
            PEResourceErrorCode::AddressTranslationFailed,
            directory.virtual_address,
            "Unable to translate resource directory RVA."
        ));
    }

    const std::uint64_t root_offset = *root_offset_result;

    if (!range_fits(
            root_offset,
            RESOURCE_DIRECTORY_HEADER_SIZE,
            file_data.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidDirectory,
            root_offset,
            "Resource directory header exceeds the input file."
        ));
    }

    PEResourceTable table;
    table.directory_rva = directory.virtual_address;
    table.directory_size = directory.size;

    std::unordered_set<std::uint32_t> active_directories;
    std::unordered_set<std::uint32_t> visited_directories;

    std::size_t total_nodes = 0;
    std::size_t total_name_bytes = 0;

    auto read_directory_header =
        [&](std::uint32_t relative_offset,
            std::uint32_t& characteristics,
            std::uint32_t& timestamp,
            std::uint16_t& major,
            std::uint16_t& minor,
            std::uint32_t& entry_count)
            -> std::expected<std::uint64_t, PEResourceError> {

        if (relative_offset > directory.size ||
            directory.size - relative_offset <
                RESOURCE_DIRECTORY_HEADER_SIZE) {
            return std::unexpected(make_error(
                PEResourceErrorCode::InvalidDirectory,
                relative_offset,
                "Resource subdirectory header exceeds directory bounds."
            ));
        }

        const std::uint64_t absolute =
            root_offset + relative_offset;

        if (!range_fits(
                absolute,
                RESOURCE_DIRECTORY_HEADER_SIZE,
                file_data.size())) {
            return std::unexpected(make_error(
                PEResourceErrorCode::InvalidDirectory,
                absolute,
                "Resource subdirectory header exceeds file bounds."
            ));
        }

        const auto position = static_cast<std::size_t>(absolute);

        characteristics = read_u32(file_data, position);
        timestamp = read_u32(file_data, position + 4);
        major = read_u16(file_data, position + 8);
        minor = read_u16(file_data, position + 10);

        const std::uint16_t named = read_u16(
            file_data,
            position + 12
        );

        const std::uint16_t ids = read_u16(
            file_data,
            position + 14
        );

        entry_count =
            static_cast<std::uint32_t>(named) + ids;

        if (entry_count > options_.max_directory_entries) {
            return std::unexpected(make_error(
                PEResourceErrorCode::ResourceLimitExceeded,
                absolute,
                "Resource directory entry count exceeds configured limit."
            ));
        }

        const std::uint64_t entries_size =
            static_cast<std::uint64_t>(entry_count) *
            RESOURCE_DIRECTORY_ENTRY_SIZE;

        if (relative_offset >
                std::numeric_limits<std::uint64_t>::max() -
                    RESOURCE_DIRECTORY_HEADER_SIZE ||
            !range_fits(
                static_cast<std::uint64_t>(relative_offset) +
                    RESOURCE_DIRECTORY_HEADER_SIZE,
                entries_size,
                directory.size)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::InvalidDirectory,
                relative_offset,
                "Resource directory entries exceed directory bounds."
            ));
        }

        return absolute;
    };

    std::function<std::expected<void, PEResourceError>(
        PEResourceNode&,
        std::uint32_t,
        std::size_t
    )> parse_directory;

    parse_directory =
        [&](PEResourceNode& parent,
            std::uint32_t relative_offset,
            std::size_t depth)
            -> std::expected<void, PEResourceError> {

        if (depth > options_.max_tree_depth) {
            return std::unexpected(make_error(
                PEResourceErrorCode::ResourceLimitExceeded,
                relative_offset,
                "Resource tree exceeds maximum nesting depth."
            ));
        }

        if (active_directories.contains(relative_offset)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::CircularReference,
                relative_offset,
                "Circular resource-directory reference detected."
            ));
        }

        if (visited_directories.contains(relative_offset)) {
            return std::unexpected(make_error(
                PEResourceErrorCode::CircularReference,
                relative_offset,
                "Resource directory is referenced more than once."
            ));
        }

        active_directories.insert(relative_offset);
        visited_directories.insert(relative_offset);

        std::uint32_t characteristics = 0;
        std::uint32_t timestamp = 0;
        std::uint32_t entry_count = 0;
        std::uint16_t major = 0;
        std::uint16_t minor = 0;

        auto header_result = read_directory_header(
            relative_offset,
            characteristics,
            timestamp,
            major,
            minor,
            entry_count
        );

        if (!header_result) {
            active_directories.erase(relative_offset);
            return std::unexpected(header_result.error());
        }

        parent.is_directory = true;
        parent.characteristics = characteristics;
        parent.timestamp = timestamp;
        parent.major_version = major;
        parent.minor_version = minor;

        const std::uint64_t entries_offset =
            *header_result + RESOURCE_DIRECTORY_HEADER_SIZE;

        parent.children.reserve(entry_count);

        for (std::uint32_t i = 0; i < entry_count; ++i) {
            if (++total_nodes > options_.max_total_nodes) {
                active_directories.erase(relative_offset);

                return std::unexpected(make_error(
                    PEResourceErrorCode::ResourceLimitExceeded,
                    entries_offset,
                    "Total resource node count exceeded configured limit."
                ));
            }

            const std::uint64_t entry_offset =
                entries_offset +
                static_cast<std::uint64_t>(i) *
                    RESOURCE_DIRECTORY_ENTRY_SIZE;

            const std::size_t position =
                static_cast<std::size_t>(entry_offset);

            const std::uint32_t encoded_name =
                read_u32(file_data, position);

            const std::uint32_t encoded_target =
                read_u32(file_data, position + 4);

            auto identifier_result = parse_identifier(
                file_data,
                root_offset,
                encoded_name
            );

            if (!identifier_result) {
                active_directories.erase(relative_offset);
                return std::unexpected(identifier_result.error());
            }

            if (identifier_result->is_named()) {
                const std::size_t name_bytes =
                    identifier_result->name.size() * 2;

                if (name_bytes >
                    options_.max_total_name_bytes -
                        std::min(
                            total_name_bytes,
                            options_.max_total_name_bytes
                        )) {
                    active_directories.erase(relative_offset);

                    return std::unexpected(make_error(
                        PEResourceErrorCode::ResourceLimitExceeded,
                        entry_offset,
                        "Total resource name storage limit exceeded."
                    ));
                }

                total_name_bytes += name_bytes;
            }

            if (options_.reject_duplicate_identifiers) {
                const auto duplicate = std::any_of(
                    parent.children.begin(),
                    parent.children.end(),
                    [&](const PEResourceNode& existing) {
                        if (existing.identifier.kind !=
                            identifier_result->kind) {
                            return false;
                        }

                        if (identifier_result->is_numeric()) {
                            return existing.identifier.numeric_id ==
                                identifier_result->numeric_id;
                        }

                        return existing.identifier.name ==
                            identifier_result->name;
                    }
                );

                if (duplicate) {
                    active_directories.erase(relative_offset);

                    return std::unexpected(make_error(
                        PEResourceErrorCode::InvalidDirectoryEntry,
                        entry_offset,
                        "Duplicate resource identifier encountered."
                    ));
                }
            }

            PEResourceNode child;
            child.identifier = std::move(*identifier_result);
            child.path = parent.path;
            child.path.push_back(child.identifier);

            const std::uint32_t target_offset =
                encoded_target & RESOURCE_OFFSET_MASK;

            if ((encoded_target & DATA_IS_DIRECTORY) != 0) {
                auto child_result = parse_directory(
                    child,
                    target_offset,
                    depth + 1
                );

                if (!child_result) {
                    active_directories.erase(relative_offset);
                    return std::unexpected(child_result.error());
                }
            } else {
                if (target_offset > directory.size ||
                    directory.size - target_offset <
                        RESOURCE_DATA_ENTRY_SIZE) {
                    active_directories.erase(relative_offset);

                    return std::unexpected(make_error(
                        PEResourceErrorCode::InvalidDataEntry,
                        target_offset,
                        "Resource data-entry header exceeds directory bounds."
                    ));
                }

                const std::uint64_t data_entry_offset =
                    root_offset + target_offset;

                if (!range_fits(
                        data_entry_offset,
                        RESOURCE_DATA_ENTRY_SIZE,
                        file_data.size())) {
                    active_directories.erase(relative_offset);

                    return std::unexpected(make_error(
                        PEResourceErrorCode::InvalidDataEntry,
                        data_entry_offset,
                        "Resource data-entry header exceeds file bounds."
                    ));
                }

                const std::size_t data_position =
                    static_cast<std::size_t>(data_entry_offset);

                child.is_directory = false;
                child.data.data_rva =
                    read_u32(file_data, data_position);

                child.data.size =
                    read_u32(file_data, data_position + 4);

                child.data.code_page =
                    read_u32(file_data, data_position + 8);

                child.data.reserved =
                    read_u32(file_data, data_position + 12);

                if (child.data.size > options_.max_resource_size) {
                    active_directories.erase(relative_offset);

                    return std::unexpected(make_error(
                        PEResourceErrorCode::ResourceLimitExceeded,
                        child.data.data_rva,
                        "Resource data exceeds maximum resource size."
                    ));
                }

                // Validate that the resource bytes are actually
                // backed by the original file.
                if (child.data.size != 0) {
                    auto data_offset_result =
                        utils.rva_to_file_offset(child.data.data_rva);

                    if (!data_offset_result) {
                        active_directories.erase(relative_offset);

                        return std::unexpected(make_error(
                            PEResourceErrorCode::AddressTranslationFailed,
                            child.data.data_rva,
                            "Unable to translate resource data RVA."
                        ));
                    }

                    if (!range_fits(
                            *data_offset_result,
                            child.data.size,
                            file_data.size())) {
                        active_directories.erase(relative_offset);

                        return std::unexpected(make_error(
                            PEResourceErrorCode::InvalidDataRange,
                            child.data.data_rva,
                            "Resource bytes extend beyond the input file."
                        ));
                    }
                }

                PEResource resource;

                if (!child.path.empty()) {
                    resource.type = child.path[0];
                }

                if (child.path.size() > 1) {
                    resource.name = child.path[1];
                }

                if (child.path.size() > 2) {
                    resource.language = child.path[2];
                }

                resource.data = child.data;
                table.resources.push_back(std::move(resource));
            }

            parent.children.push_back(std::move(child));
        }

        active_directories.erase(relative_offset);
        return {};
    };

    table.root.identifier.kind =
        PEResourceIdentifierKind::Numeric;

    table.root.identifier.numeric_id = 0;

    auto root_result = parse_directory(
        table.root,
        0,
        0
    );

    if (!root_result) {
        return std::unexpected(root_result.error());
    }

    if (!options_.preserve_empty_directories) {
        std::function<void(PEResourceNode&)> prune =
            [&](PEResourceNode& node) {
                for (auto& child : node.children) {
                    if (child.is_directory) {
                        prune(child);
                    }
                }

                std::erase_if(
                    node.children,
                    [](const PEResourceNode& child) {
                        return child.is_directory &&
                               child.children.empty();
                    }
                );
            };

        prune(table.root);
    }

    return table;
}

std::expected<std::vector<std::byte>, PEResourceError>
PEResourceExtractor::extract(
    const PEResource& resource,
    const PEUtils& utils,
    std::span<const std::byte> file_data,
    std::size_t maximum_size
) {
    if (resource.data.size > maximum_size) {
        return std::unexpected(make_error(
            PEResourceErrorCode::ResourceLimitExceeded,
            resource.data.data_rva,
            "Resource exceeds extraction size limit."
        ));
    }

    if (resource.data.size == 0) {
        return std::vector<std::byte>{};
    }

    auto offset_result =
        utils.rva_to_file_offset(resource.data.data_rva);

    if (!offset_result) {
        return std::unexpected(make_error(
            PEResourceErrorCode::AddressTranslationFailed,
            resource.data.data_rva,
            "Unable to translate resource data RVA."
        ));
    }

    const std::uint64_t offset = *offset_result;

    if (!range_fits(offset, resource.data.size, file_data.size())) {
        return std::unexpected(make_error(
            PEResourceErrorCode::InvalidDataRange,
            resource.data.data_rva,
            "Resource extraction range exceeds the input file."
        ));
    }

    const auto begin = file_data.begin() +
        static_cast<std::ptrdiff_t>(offset);

    const auto end = begin +
        static_cast<std::ptrdiff_t>(resource.data.size);

    return std::vector<std::byte>(begin, end);
}

} // namespace uncompile
