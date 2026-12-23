#include "uncompile/pe_authenticode.hpp"

#include "uncompile/pe_parser.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>

namespace uncompile {
namespace {

constexpr std::size_t SECURITY_DIRECTORY_INDEX = 4;
constexpr std::uint64_t WIN_CERTIFICATE_HEADER_SIZE = 8;
constexpr std::uint64_t WIN_CERTIFICATE_ALIGNMENT = 8;

[[nodiscard]]
bool range_fits(
    std::uint64_t offset,
    std::uint64_t size,
    std::uint64_t total
) noexcept {
    return offset <= total && size <= total - offset;
}

[[nodiscard]]
PEAuthenticodeError make_error(
    PEAuthenticodeErrorCode code,
    std::uint64_t offset,
    std::string message
) {
    return PEAuthenticodeError{
        .code = code,
        .file_offset = offset,
        .message = std::move(message)
    };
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
        static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset])
        ) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 1])
        ) << 8) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 2])
        ) << 16) |
        (static_cast<std::uint32_t>(
            std::to_integer<std::uint8_t>(data[offset + 3])
        ) << 24);
}

[[nodiscard]]
std::uint64_t align_up(
    std::uint64_t value,
    std::uint64_t alignment
) noexcept {
    const std::uint64_t remainder = value % alignment;

    if (remainder == 0) {
        return value;
    }

    return value + (alignment - remainder);
}

[[nodiscard]]
bool starts_with_pkcs7_signed_data(
    std::span<const std::byte> payload
) noexcept {
    // PKCS#7 ContentInfo is an ASN.1 SEQUENCE. SignedData uses
    // OID 1.2.840.113549.1.7.2:
    // 2A 86 48 86 F7 0D 01 07 02
    //
    // This is a bounded structural signature check, not a complete
    // ASN.1 parser or cryptographic verification.

    constexpr std::uint8_t signed_data_oid[] = {
        0x2A, 0x86, 0x48, 0x86,
        0xF7, 0x0D, 0x01, 0x07, 0x02
    };

    if (payload.size() < 2 ||
        std::to_integer<std::uint8_t>(payload[0]) != 0x30) {
        return false;
    }

    const std::size_t scan_limit =
        std::min<std::size_t>(payload.size(), 128);

    for (std::size_t i = 0;
         i + sizeof(signed_data_oid) + 2 <= scan_limit;
         ++i) {

        if (std::to_integer<std::uint8_t>(payload[i]) != 0x06) {
            continue;
        }

        if (std::to_integer<std::uint8_t>(payload[i + 1]) !=
            sizeof(signed_data_oid)) {
            continue;
        }

        bool matches = true;

        for (std::size_t j = 0;
             j < sizeof(signed_data_oid);
             ++j) {

            if (std::to_integer<std::uint8_t>(
                    payload[i + 2 + j]) != signed_data_oid[j]) {
                matches = false;
                break;
            }
        }

        if (matches) {
            return true;
        }
    }

    return false;
}

} // namespace

PEAuthenticodeParser::PEAuthenticodeParser(
    PEAuthenticodeParserOptions options
) noexcept
    : options_(std::move(options)) {
}

PEAuthenticodeDigestAlgorithm
PEAuthenticodeParser::classify_digest_algorithm(
    const std::string& oid
) noexcept {
    if (oid == "1.2.840.113549.2.5") {
        return PEAuthenticodeDigestAlgorithm::MD5;
    }

    if (oid == "1.3.14.3.2.26") {
        return PEAuthenticodeDigestAlgorithm::SHA1;
    }

    if (oid == "2.16.840.1.101.3.4.2.1") {
        return PEAuthenticodeDigestAlgorithm::SHA256;
    }

    if (oid == "2.16.840.1.101.3.4.2.2") {
        return PEAuthenticodeDigestAlgorithm::SHA384;
    }

    if (oid == "2.16.840.1.101.3.4.2.3") {
        return PEAuthenticodeDigestAlgorithm::SHA512;
    }

    return PEAuthenticodeDigestAlgorithm::Unknown;
}

std::expected<PECertificateTable, PEAuthenticodeError>
PEAuthenticodeParser::parse_certificate_table(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    PECertificateTable result;

    if (image.optional_header.data_directories.size() <=
        SECURITY_DIRECTORY_INDEX) {
        return result;
    }

    const auto& directory =
        image.optional_header.data_directories[
            SECURITY_DIRECTORY_INDEX
        ];

    if (directory.virtual_address == 0 &&
        directory.size == 0) {
        return result;
    }

    result.present = true;
    result.file_offset = directory.virtual_address;
    result.size = directory.size;

    if (directory.virtual_address == 0 ||
        directory.size == 0) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::InvalidCertificateTable,
            directory.virtual_address,
            "Certificate directory must contain both offset and size."
        ));
    }

    if (directory.size > options_.max_certificate_table_size) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::ResourceLimitExceeded,
            directory.virtual_address,
            "Certificate table exceeds configured size limit."
        ));
    }

    if ((directory.virtual_address & 7U) != 0) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::InvalidCertificateTable,
            directory.virtual_address,
            "Certificate table file offset is not eight-byte aligned."
        ));
    }

    if (!range_fits(
            directory.virtual_address,
            directory.size,
            file_data.size())) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::InvalidCertificateTable,
            directory.virtual_address,
            "Certificate table extends beyond file boundaries."
        ));
    }

    std::uint64_t cursor = directory.virtual_address;
    const std::uint64_t table_end =
        cursor + directory.size;

    while (cursor < table_end) {
        if (result.records.size() >=
            options_.max_certificate_records) {
            return std::unexpected(make_error(
                PEAuthenticodeErrorCode::ResourceLimitExceeded,
                cursor,
                "Certificate record count exceeds configured limit."
            ));
        }

        const std::uint64_t remaining = table_end - cursor;

        if (remaining < WIN_CERTIFICATE_HEADER_SIZE) {
            // Some files contain trailing alignment padding. Only
            // zero-filled trailing bytes are accepted.
            bool all_zero = true;

            for (std::uint64_t i = cursor; i < table_end; ++i) {
                if (file_data[static_cast<std::size_t>(i)] !=
                    std::byte{0}) {
                    all_zero = false;
                    break;
                }
            }

            if (!all_zero) {
                return std::unexpected(make_error(
                    PEAuthenticodeErrorCode::TruncatedCertificateRecord,
                    cursor,
                    "Nonzero trailing bytes cannot form a certificate record."
                ));
            }

            break;
        }

        const std::size_t record_offset =
            static_cast<std::size_t>(cursor);

        PECertificateRecord record;

        record.length = read_u32(file_data, record_offset);
        record.revision = static_cast<PECertificateRevision>(
            read_u16(file_data, record_offset + 4)
        );

        record.type = static_cast<PECertificateType>(
            read_u16(file_data, record_offset + 6)
        );

        record.file_offset = cursor;

        if (record.length < WIN_CERTIFICATE_HEADER_SIZE ||
            record.length > remaining) {
            return std::unexpected(make_error(
                PEAuthenticodeErrorCode::InvalidCertificateRecord,
                cursor,
                "WIN_CERTIFICATE length is invalid."
            ));
        }

        record.payload_offset =
            cursor + WIN_CERTIFICATE_HEADER_SIZE;

        record.payload_size =
            record.length - WIN_CERTIFICATE_HEADER_SIZE;

        const bool known_revision =
            record.revision == PECertificateRevision::Revision1_0 ||
            record.revision == PECertificateRevision::Revision2_0;

        if (!known_revision) {
            return std::unexpected(make_error(
                PEAuthenticodeErrorCode::UnsupportedCertificateRevision,
                cursor + 4,
                "Unsupported WIN_CERTIFICATE revision."
            ));
        }

        const bool known_type =
            record.type == PECertificateType::X509 ||
            record.type == PECertificateType::PKCS7SignedData ||
            record.type == PECertificateType::Reserved ||
            record.type ==
                PECertificateType::TerminalServerProtocolStack;

        if (!known_type && !options_.allow_unknown_certificate_types) {
            return std::unexpected(make_error(
                PEAuthenticodeErrorCode::UnsupportedCertificateType,
                cursor + 6,
                "Unknown WIN_CERTIFICATE type."
            ));
        }

        record.pkcs7 =
            record.type == PECertificateType::PKCS7SignedData;

        record.valid = true;

        if (record.pkcs7) {
            result.contains_pkcs7 = true;
        }

        result.records.push_back(record);

        const std::uint64_t aligned_length =
            align_up(record.length, WIN_CERTIFICATE_ALIGNMENT);

        if (aligned_length < record.length ||
            aligned_length > remaining) {
            // A final record may end exactly at the declared table end
            // without its alignment padding being included.
            if (record.length == remaining) {
                cursor = table_end;
                break;
            }

            return std::unexpected(make_error(
                PEAuthenticodeErrorCode::InvalidCertificateRecord,
                cursor,
                "Aligned certificate record exceeds certificate table."
            ));
        }

        cursor += aligned_length;
    }

    result.valid = true;
    return result;
}

std::expected<PEAuthenticodeSignature, PEAuthenticodeError>
PEAuthenticodeParser::parse_pkcs7_record(
    const PECertificateRecord& record,
    std::span<const std::byte> file_data
) const {
    PEAuthenticodeSignature result;

    result.certificate_file_offset = record.file_offset;
    result.certificate_size = record.length;
    result.pkcs7_detected = record.pkcs7;

    if (!record.pkcs7) {
        result.status =
            PEAuthenticodeSignatureStatus::Unsupported;
        result.warnings.emplace_back(
            "Certificate record is not PKCS#7 SignedData."
        );
        return result;
    }

    if (!range_fits(
            record.payload_offset,
            record.payload_size,
            file_data.size())) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::InvalidPKCS7Structure,
            record.payload_offset,
            "PKCS#7 payload exceeds file boundaries."
        ));
    }

    const auto payload = file_data.subspan(
        static_cast<std::size_t>(record.payload_offset),
        static_cast<std::size_t>(record.payload_size)
    );

    if (!starts_with_pkcs7_signed_data(payload)) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::InvalidPKCS7Structure,
            record.payload_offset,
            "PKCS#7 SignedData OID was not found in the bounded payload."
        ));
    }

    result.structure_valid = true;
    result.status =
        PEAuthenticodeSignatureStatus::StructurallyParsed;

    result.warnings.emplace_back(
        "PKCS#7 structure was identified; signer, digest, and trust "
        "verification require a complete ASN.1 and cryptographic backend."
    );

    return result;
}

std::expected<PEAuthenticodeResult, PEAuthenticodeError>
PEAuthenticodeParser::parse(
    const PEImage& image,
    std::span<const std::byte> file_data
) const {
    if (file_data.empty()) {
        return std::unexpected(make_error(
            PEAuthenticodeErrorCode::InvalidImage,
            0,
            "Cannot parse Authenticode data from an empty file."
        ));
    }

    auto table_result =
        parse_certificate_table(image, file_data);

    if (!table_result) {
        return std::unexpected(table_result.error());
    }

    PEAuthenticodeResult result;

    result.certificate_table =
        std::move(*table_result);

    result.certificate_table_valid =
        result.certificate_table.valid;

    result.signature_present =
        result.certificate_table.contains_pkcs7;

    if (!result.certificate_table.present) {
        result.status =
            PEAuthenticodeSignatureStatus::NotPresent;

        return result;
    }

    for (const auto& record : result.certificate_table.records) {
        if (!record.pkcs7 || !options_.parse_pkcs7) {
            continue;
        }

        if (result.signatures.size() >= options_.max_signatures) {
            return std::unexpected(make_error(
                PEAuthenticodeErrorCode::ResourceLimitExceeded,
                record.file_offset,
                "PKCS#7 signature count exceeds configured limit."
            ));
        }

        auto signature_result =
            parse_pkcs7_record(record, file_data);

        if (!signature_result) {
            result.warnings.push_back(
                signature_result.error().message
            );

            continue;
        }

        result.signatures.push_back(
            std::move(*signature_result)
        );
    }

    result.structurally_valid =
        result.certificate_table.valid &&
        (!result.signature_present || !result.signatures.empty());

    if (!result.signature_present) {
        result.status =
            PEAuthenticodeSignatureStatus::Unsupported;

        result.warnings.emplace_back(
            "Certificate table exists but contains no PKCS#7 SignedData record."
        );
    } else if (result.structurally_valid) {
        result.status =
            PEAuthenticodeSignatureStatus::StructurallyParsed;
    } else {
        result.status =
            PEAuthenticodeSignatureStatus::Invalid;
    }

    if (options_.verify_digests ||
        options_.verify_signatures ||
        options_.verify_certificate_chain) {

        result.warnings.emplace_back(
            "Cryptographic verification was requested but is not implemented "
            "by this structural parser. No verification or trust is claimed."
        );

        if (result.status ==
            PEAuthenticodeSignatureStatus::StructurallyParsed) {
            result.status =
                PEAuthenticodeSignatureStatus::VerificationUnavailable;
        }
    }

    result.cryptographically_verified = false;
    result.trusted = false;

    return result;
}

} // namespace uncompile
