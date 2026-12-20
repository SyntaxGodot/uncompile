#include "uncompile/bindings.hpp"

#include "uncompile/binary_reader.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <stdexcept>
#include <string>
#include <vector>

#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

namespace py = pybind11;

namespace uncompile::python {
namespace {

std::vector<std::byte> to_byte_vector(const py::bytes& input) {
    const std::string raw = input;
    std::vector<std::byte> result;
    result.reserve(raw.size());

    for (const unsigned char value : raw) {
        result.push_back(static_cast<std::byte>(value));
    }

    return result;
}

template <typename T>
T unwrap_result(std::expected<T, BinaryReaderError> result) {
    if (!result) {
        throw py::value_error(result.error().message);
    }

    return std::move(*result);
}

} // namespace

void register_binary_reader(py::module_& module) {
    py::enum_<ByteOrder>(module, "ByteOrder")
        .value("LITTLE_ENDIAN", ByteOrder::LittleEndian)
        .value("BIG_ENDIAN", ByteOrder::BigEndian);

    module.def(
        "read_u8",
        [](const py::bytes& input, std::size_t offset) {
            auto bytes = to_byte_vector(input);
            BinaryReader reader(bytes);

            if (offset > bytes.size()) {
                throw py::value_error("Offset exceeds input size.");
            }

            auto seek_result = reader.seek(offset);
            if (!seek_result) {
                throw py::value_error(seek_result.error().message);
            }

            return unwrap_result(reader.read_u8());
        },
        py::arg("data"),
        py::arg("offset") = 0,
        "Read an unsigned 8-bit integer."
    );

    module.def(
        "read_u16",
        [](const py::bytes& input,
           std::size_t offset,
           ByteOrder order) {
            auto bytes = to_byte_vector(input);
            BinaryReader reader(bytes, order);

            auto seek_result = reader.seek(offset);
            if (!seek_result) {
                throw py::value_error(seek_result.error().message);
            }

            return unwrap_result(reader.read_u16());
        },
        py::arg("data"),
        py::arg("offset") = 0,
        py::arg("byte_order") = ByteOrder::LittleEndian,
        "Read an unsigned 16-bit integer."
    );

    module.def(
        "read_u32",
        [](const py::bytes& input,
           std::size_t offset,
           ByteOrder order) {
            auto bytes = to_byte_vector(input);
            BinaryReader reader(bytes, order);

            auto seek_result = reader.seek(offset);
            if (!seek_result) {
                throw py::value_error(seek_result.error().message);
            }

            return unwrap_result(reader.read_u32());
        },
        py::arg("data"),
        py::arg("offset") = 0,
        py::arg("byte_order") = ByteOrder::LittleEndian,
        "Read an unsigned 32-bit integer."
    );

    module.def(
        "read_u64",
        [](const py::bytes& input,
           std::size_t offset,
           ByteOrder order) {
            auto bytes = to_byte_vector(input);
            BinaryReader reader(bytes, order);

            auto seek_result = reader.seek(offset);
            if (!seek_result) {
                throw py::value_error(seek_result.error().message);
            }

            return unwrap_result(reader.read_u64());
        },
        py::arg("data"),
        py::arg("offset") = 0,
        py::arg("byte_order") = ByteOrder::LittleEndian,
        "Read an unsigned 64-bit integer."
    );
}

} // namespace uncompile::python
