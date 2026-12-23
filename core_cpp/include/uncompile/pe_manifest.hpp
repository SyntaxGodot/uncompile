#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEManifestErrorCode {
    InvalidImage,
    ResourceNotFound,
    InvalidResource,
    ResourceLimitExceeded,
    InvalidXml,
    InvalidAttribute,
    InvalidExecutionLevel,
    InvalidCompatibilityDeclaration,
    AddressOverflow
};

struct PEManifestError {
    PEManifestErrorCode code{
        PEManifestErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

enum class PEExecutionLevel {
    Unknown,
    AsInvoker,
    HighestAvailable,
    RequireAdministrator
};

enum class PEDPIAwareness {
    Unknown,
    Unaware,
    SystemAware,
    PerMonitor,
    PerMonitorV2
};

struct PEManifestIdentity {
    std::string name;
    std::string processor_architecture;
    std::string version;
    std::string type;
    std::string public_key_token;

    bool present{false};
};

struct PEManifestExecution {
    PEExecutionLevel level{PEExecutionLevel::Unknown};

    bool ui_access{false};
    bool present{false};
};

struct PEManifestCompatibility {
    std::vector<std::string> supported_os_ids;

    bool present{false};
};

struct PEManifestDPI {
    PEDPIAwareness awareness{PEDPIAwareness::Unknown};

    bool legacy_dpi_aware{false};
    bool present{false};
};

struct PEManifestDependency {
    std::string name;
    std::string version;
    std::string processor_architecture;
    std::string public_key_token;

    bool present{false};
};

struct PEManifest {
    PEManifestIdentity identity;
    PEManifestExecution execution;
    PEManifestCompatibility compatibility;
    PEManifestDPI dpi;

    std::vector<PEManifestDependency> dependencies;

    std::string raw_xml;

    std::uint64_t resource_file_offset{0};
    std::uint64_t resource_size{0};

    bool embedded{false};
    bool found{false};
    bool valid{false};

    std::vector<std::string> warnings;
};

struct PEManifestParserOptions {
    std::size_t max_manifest_size{
        4U * 1024U * 1024U
    };

    std::size_t max_xml_depth{64};
    std::size_t max_xml_nodes{100000};
    std::size_t max_attribute_length{4096};
    std::size_t max_text_length{65536};

    bool preserve_raw_xml{true};
    bool parse_identity{true};
    bool parse_execution{true};
    bool parse_compatibility{true};
    bool parse_dpi{true};
    bool parse_dependencies{true};

    bool reject_doctype{true};
    bool reject_external_entities{true};
};

class PEManifestParser {
public:
    explicit PEManifestParser(
        PEManifestParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEManifest, PEManifestError> parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEManifest, PEManifestError> parse_xml(
        std::span<const std::byte> xml_data,
        std::uint64_t file_offset = 0
    ) const;

private:
    PEManifestParserOptions options_;
};

} // namespace uncompile
