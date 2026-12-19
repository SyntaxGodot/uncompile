#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace uncompile {

/// Defines the byte order used when decoding binary values.
enum class ByteOrder {
    LittleEndian,
    BigEndian
};

/// Identifies binary reader failures.
enum class BinaryReaderErrorCode {
    OutOfBounds,
    InvalidOffset,
    InvalidArgument,
    UnsupportedOperation
};

/// Describes an error encountered while reading binary data.
struct BinaryReaderError {
    BinaryReaderErrorCode code;
    std::size_t offset;
    std::size_t requested;
    std::size_t available;
    std::string message;
};

/// Provides safe, bounds-checked access to binary data.
class BinaryReader {
public:
    /// Constructs a reader over an existing byte span.
    explicit BinaryReader(
        std::span<const std::byte> data,
        ByteOrder order = ByteOrder::LittleEndian
    ) noexcept;

    /// Constructs a reader over a byte vector.
    explicit BinaryReader(
        const std::vector<std::byte>& data,
        ByteOrder order = ByteOrder::LittleEndian
    ) noexcept;

    /// Returns the total number of bytes.
    [[nodiscard]]
    std::size_t size() const noexcept;

    /// Returns the current cursor position.
    [[nodiscard]]
    std::size_t position() const noexcept;

    /// Returns the number of remaining bytes.
    [[nodiscard]]
    std::size_t remaining() const noexcept;

    /// Returns true if no more bytes remain.
    [[nodiscard]]
    bool empty() const noexcept;

    /// Returns the configured byte order.
    [[nodiscard]]
    ByteOrder byte_order() const noexcept;

    /// Changes the configured byte order.
    void set_byte_order(ByteOrder order) noexcept;

    /// Moves the cursor to an absolute offset.
    [[nodiscard]]
    std::expected<void, BinaryReaderError>
    seek(std::size_t offset) noexcept;

    /// Advances the cursor by a number of bytes.
    [[nodiscard]]
    std::expected<void, BinaryReaderError>
    skip(std::size_t count) noexcept;

    /// Resets the cursor to the beginning.
    void reset() noexcept;

    /// Reads one unsigned 8-bit integer.
    [[nodiscard]]
    std::expected<std::uint8_t, BinaryReaderError>
    read_u8() noexcept;

    /// Reads one unsigned 16-bit integer.
    [[nodiscard]]
    std::expected<std::uint16_t, BinaryReaderError>
    read_u16() noexcept;

    /// Reads one unsigned 32-bit integer.
    [[nodiscard]]
    std::expected<std::uint32_t, BinaryReaderError>
    read_u32() noexcept;

    /// Reads one unsigned 64-bit integer.
    [[nodiscard]]
    std::expected<std::uint64_t, BinaryReaderError>
    read_u64() noexcept;

    /// Reads one signed 8-bit integer.
    [[nodiscard]]
    std::expected<std::int8_t, BinaryReaderError>
    read_i8() noexcept;

    /// Reads one signed 16-bit integer.
    [[nodiscard]]
    std::expected<std::int16_t, BinaryReaderError>
    read_i16() noexcept;

    /// Reads one signed 32-bit integer.
    [[nodiscard]]
    std::expected<std::int32_t, BinaryReaderError>
    read_i32() noexcept;

    /// Reads one signed 64-bit integer.
    [[nodiscard]]
    std::expected<std::int64_t, BinaryReaderError>
    read_i64() noexcept;

    /// Reads a sequence of bytes.
    [[nodiscard]]
    std::expected<std::vector<std::byte>, BinaryReaderError>
    read_bytes(std::size_t count);

    /// Reads a fixed-length string.
    [[nodiscard]]
    std::expected<std::string, BinaryReaderError>
    read_string(std::size_t count);

    /// Reads a null-terminated string within a maximum length.
    [[nodiscard]]
    std::expected<std::string, BinaryReaderError>
    read_c_string(std::size_t max_length);

    /// Returns a non-owning view of the underlying data.
    [[nodiscard]]
    std::span<const std::byte> data() const noexcept;

private:
    template <typename T>
    [[nodiscard]]
    std::expected<T, BinaryReaderError>
    read_integer() noexcept {
        static_assert(std::is_integral_v<T>);
        static_assert(std::is_unsigned_v<T>);

        constexpr std::size_t width = sizeof(T);

        if (remaining() < width) {
            return std::unexpected(make_error(
                BinaryReaderErrorCode::OutOfBounds,
                width,
                remaining(),
                "Not enough bytes available for integer read"
            ));
        }

        T value = 0;

        for (std::size_t index = 0; index < width; ++index) {
            const std::size_t source_index =
                order_ == ByteOrder::LittleEndian
                    ? index
                    : width - 1U - index;

            const auto byte = std::to_integer<std::uint8_t>(
                data_[position_ + source_index]
            );

            value |= static_cast<T>(byte)
                << static_cast<unsigned int>(index * 8U);
        }

        position_ += width;

        return value;
    }

    [[nodiscard]]
    BinaryReaderError make_error(
        BinaryReaderErrorCode code,
        std::size_t requested,
        std::size_t available,
        std::string message
    ) const;

    std::span<const std::byte> data_;
    std::size_t position_{0};
    ByteOrder order_{ByteOrder::LittleEndian};
};

} // namespace uncompile
