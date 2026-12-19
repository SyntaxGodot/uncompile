#include <cstddef>
#include <cstdint>

#include "uncompile/binary_reader.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <utility>

namespace uncompile {

BinaryReader::BinaryReader(
    std::span<const std::byte> data,
    ByteOrder order
) noexcept
    : data_(data),
      position_(0),
      order_(order) {}

BinaryReader::BinaryReader(
    const std::vector<std::byte>& data,
    ByteOrder order
) noexcept
    : BinaryReader(std::span<const std::byte>(data), order) {}

std::size_t BinaryReader::size() const noexcept {
    return data_.size();
}

std::size_t BinaryReader::position() const noexcept {
    return position_;
}

std::size_t BinaryReader::remaining() const noexcept {
    return position_ <= data_.size()
        ? data_.size() - position_
        : 0;
}

bool BinaryReader::empty() const noexcept {
    return remaining() == 0;
}

ByteOrder BinaryReader::byte_order() const noexcept {
    return order_;
}

void BinaryReader::set_byte_order(ByteOrder order) noexcept {
    order_ = order;
}

std::expected<void, BinaryReaderError>
BinaryReader::seek(std::size_t offset) noexcept {
    if (offset > data_.size()) {
        return std::unexpected(make_error(
            BinaryReaderErrorCode::InvalidOffset,
            offset,
            data_.size(),
            "Seek offset exceeds binary data size"
        ));
    }

    position_ = offset;
    return {};
}

std::expected<void, BinaryReaderError>
BinaryReader::skip(std::size_t count) noexcept {
    if (count > remaining()) {
        return std::unexpected(make_error(
            BinaryReaderErrorCode::OutOfBounds,
            count,
            remaining(),
            "Cannot skip beyond the end of binary data"
        ));
    }

    position_ += count;
    return {};
}

void BinaryReader::reset() noexcept {
    position_ = 0;
}

std::expected<std::uint8_t, BinaryReaderError>
BinaryReader::read_u8() noexcept {
    return read_integer<std::uint8_t>();
}

std::expected<std::uint16_t, BinaryReaderError>
BinaryReader::read_u16() noexcept {
    return read_integer<std::uint16_t>();
}

std::expected<std::uint32_t, BinaryReaderError>
BinaryReader::read_u32() noexcept {
    return read_integer<std::uint32_t>();
}

std::expected<std::uint64_t, BinaryReaderError>
BinaryReader::read_u64() noexcept {
    return read_integer<std::uint64_t>();
}

std::expected<std::int8_t, BinaryReaderError>
BinaryReader::read_i8() noexcept {
    auto value = read_u8();

    if (!value) {
        return std::unexpected(value.error());
    }

    return std::bit_cast<std::int8_t>(*value);
}

std::expected<std::int16_t, BinaryReaderError>
BinaryReader::read_i16() noexcept {
    auto value = read_u16();

    if (!value) {
        return std::unexpected(value.error());
    }

    return std::bit_cast<std::int16_t>(*value);
}

std::expected<std::int32_t, BinaryReaderError>
BinaryReader::read_i32() noexcept {
    auto value = read_u32();

    if (!value) {
        return std::unexpected(value.error());
    }

    return std::bit_cast<std::int32_t>(*value);
}

std::expected<std::int64_t, BinaryReaderError>
BinaryReader::read_i64() noexcept {
    auto value = read_u64();

    if (!value) {
        return std::unexpected(value.error());
    }

    return std::bit_cast<std::int64_t>(*value);
}

std::expected<std::vector<std::byte>, BinaryReaderError>
BinaryReader::read_bytes(std::size_t count) {
    if (count > remaining()) {
        return std::unexpected(make_error(
            BinaryReaderErrorCode::OutOfBounds,
            count,
            remaining(),
            "Requested byte sequence exceeds available data"
        ));
    }

    const auto first = data_.begin()
        + static_cast<std::ptrdiff_t>(position_);

    const auto last = first
        + static_cast<std::ptrdiff_t>(count);

    std::vector<std::byte> result(first, last);

    position_ += count;

    return result;
}

std::expected<std::string, BinaryReaderError>
BinaryReader::read_string(std::size_t count) {
    if (count > remaining()) {
        return std::unexpected(make_error(
            BinaryReaderErrorCode::OutOfBounds,
            count,
            remaining(),
            "Requested string exceeds available data"
        ));
    }

    std::string result;
    result.reserve(count);

    for (std::size_t index = 0; index < count; ++index) {
        result.push_back(
            static_cast<char>(
                std::to_integer<unsigned char>(
                    data_[position_ + index]
                )
            )
        );
    }

    position_ += count;

    return result;
}

std::expected<std::string, BinaryReaderError>
BinaryReader::read_c_string(std::size_t max_length) {
    const std::size_t available =
        std::min(max_length, remaining());

    std::size_t terminator = 0;

    while (terminator < available) {
        if (data_[position_ + terminator] == std::byte{0}) {
            break;
        }

        ++terminator;
    }

    if (terminator == available) {
        return std::unexpected(make_error(
            BinaryReaderErrorCode::InvalidArgument,
            max_length,
            available,
            "Null terminator not found within the permitted length"
        ));
    }

    auto result = read_string(terminator);

    if (!result) {
        return std::unexpected(result.error());
    }

    // Consume the null terminator.
    ++position_;

    return result;
}

std::span<const std::byte> BinaryReader::data() const noexcept {
    return data_;
}

BinaryReaderError BinaryReader::make_error(
    BinaryReaderErrorCode code,
    std::size_t requested,
    std::size_t available,
    std::string message
) const {
    return BinaryReaderError{
        code,
        position_,
        requested,
        available,
        std::move(message)
    };
}

} // namespace uncompile
