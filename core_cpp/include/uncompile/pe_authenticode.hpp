#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace uncompile {

struct PEImage;

enum class PEAuthenticodeErrorCode {
    InvalidImage,
    MissingCertificateTable,
    InvalidCertificateTable,
    InvalidCertificateRecord,
    TruncatedCertificateRecord,
    UnsupportedCertificateRevision,
    UnsupportedCertificateType,
    InvalidPKCS7Structure,
    UnsupportedDigestAlgorithm,
    ResourceLimitExceeded,
    CryptographicVerificationFailed,
    AddressOverflow
};

struct PEAuthenticodeError {
    PEAuthenticodeErrorCode code{
        PEAuthenticodeErrorCode::InvalidImage
    };

    std::uint64_t file_offset{0};
    std::string message;
};

enum class PECertificateRevision : std::uint16_t {
    Unknown = 0,
    Revision1_0 = 0x0100,
    Revision2_0 = 0x0200
};

enum class PECertificateType : std::uint16_t {
    Unknown = 0,
    X509 = 0x0001,
    PKCS7SignedData = 0x0002,
    Reserved = 0x0003,
    TerminalServerProtocolStack = 0x0004
};

enum class PEAuthenticodeDigestAlgorithm {
    Unknown,
    MD5,
    SHA1,
    SHA256,
    SHA384,
    SHA512
};

enum class PEAuthenticodeSignatureStatus {
    NotPresent,
    StructurallyParsed,
    DigestMatched,
    SignatureVerified,
    CertificateChainTrusted,
    Invalid,
    Unsupported,
    VerificationUnavailable
};

struct PECertificateRecord {
    std::uint32_t length{0};

    PECertificateRevision revision{
        PECertificateRevision::Unknown
    };

    PECertificateType type{
        PECertificateType::Unknown
    };

    std::uint64_t file_offset{0};
    std::uint64_t payload_offset{0};
    std::uint64_t payload_size{0};

    bool valid{false};
    bool pkcs7{false};
};

struct PECertificateTable {
    std::uint64_t file_offset{0};
    std::uint64_t size{0};

    std::vector<PECertificateRecord> records;

    bool present{false};
    bool valid{false};
    bool contains_pkcs7{false};
};

struct PEAuthenticodeCertificateInfo {
    std::string subject;
    std::string issuer;
    std::string serial_number;

    std::string not_before;
    std::string not_after;

    std::string signature_algorithm;
    std::string public_key_algorithm;

    bool self_signed{false};
    bool parsed{false};
};

struct PEAuthenticodeSignerInfo {
    std::string issuer;
    std::string serial_number;
    std::string digest_algorithm;
    std::string signature_algorithm;

    bool authenticated_attributes_present{false};
    bool message_digest_attribute_present{false};
    bool signing_time_present{false};

    std::string signing_time;

    bool parsed{false};
};

struct PEAuthenticodeSignature {
    std::uint64_t certificate_file_offset{0};
    std::uint64_t certificate_size{0};

    std::string content_type_oid;
    std::string digest_algorithm_oid;

    PEAuthenticodeDigestAlgorithm digest_algorithm{
        PEAuthenticodeDigestAlgorithm::Unknown
    };

    std::vector<PEAuthenticodeSignerInfo> signers;
    std::vector<PEAuthenticodeCertificateInfo> certificates;

    PEAuthenticodeSignatureStatus status{
        PEAuthenticodeSignatureStatus::NotPresent
    };

    bool pkcs7_detected{false};
    bool structure_valid{false};
    bool digest_verified{false};
    bool signature_verified{false};
    bool certificate_chain_trusted{false};

    std::vector<std::string> warnings;
};

struct PEAuthenticodeResult {
    PECertificateTable certificate_table;

    std::vector<PEAuthenticodeSignature> signatures;
    std::vector<std::string> warnings;

    PEAuthenticodeSignatureStatus status{
        PEAuthenticodeSignatureStatus::NotPresent
    };

    bool certificate_table_valid{false};
    bool signature_present{false};
    bool structurally_valid{false};
    bool cryptographically_verified{false};
    bool trusted{false};
};

struct PEAuthenticodeParserOptions {
    std::uint64_t max_certificate_table_size{
        256ULL * 1024ULL * 1024ULL
    };

    std::size_t max_certificate_records{1024};
    std::size_t max_signatures{64};
    std::size_t max_certificates{4096};

    bool parse_pkcs7{true};
    bool parse_certificate_metadata{true};

    // Cryptographic verification requires a dedicated backend.
    // Structural parsing alone never implies trust.
    bool verify_digests{false};
    bool verify_signatures{false};
    bool verify_certificate_chain{false};

    bool allow_unknown_certificate_types{true};
};

class PEAuthenticodeParser {
public:
    explicit PEAuthenticodeParser(
        PEAuthenticodeParserOptions options = {}
    ) noexcept;

    [[nodiscard]]
    std::expected<PEAuthenticodeResult, PEAuthenticodeError>
    parse(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

private:
    [[nodiscard]]
    std::expected<PECertificateTable, PEAuthenticodeError>
    parse_certificate_table(
        const PEImage& image,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    std::expected<PEAuthenticodeSignature, PEAuthenticodeError>
    parse_pkcs7_record(
        const PECertificateRecord& record,
        std::span<const std::byte> file_data
    ) const;

    [[nodiscard]]
    static PEAuthenticodeDigestAlgorithm classify_digest_algorithm(
        const std::string& oid
    ) noexcept;

    PEAuthenticodeParserOptions options_;
};

} // namespace uncompile
