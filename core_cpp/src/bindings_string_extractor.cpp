#include "uncompile/bindings.hpp"

#include "uncompile/string_extractor.hpp"

#include <pybind11/pybind11.h>

#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>

namespace py = pybind11;

namespace uncompile::python {

void register_string_extractor(py::module_& module) {
    module.def(
        "extract_strings",
        [](const py::bytes& input) {
            const std::string raw = input;

            std::vector<std::byte> buffer;
            buffer.reserve(raw.size());

            for (const unsigned char byte : raw) {
                buffer.push_back(static_cast<std::byte>(byte));
            }

            StringExtractor extractor;
            auto result = extractor.extract(
                std::span<const std::byte>(buffer.data(), buffer.size())
            );

            if (!result.has_value()) {
                throw std::runtime_error("Native string extraction failed.");
            }

            py::list extracted;

            for (const auto& item : result.value()) {
                py::dict entry;

                entry["value"] = item.value;
                entry["offset"] = item.file_offset;
                entry["byte_length"] = item.byte_length;
                entry["encoding"] = to_string(item.encoding);
                entry["printable"] = item.printable;
                entry["null_terminated"] = item.null_terminated;

                extracted.append(std::move(entry));
            }

            return extracted;
        },
        py::arg("data"),
        R"doc(
Extract strings from binary data.

Args:
    data: Raw binary content as Python bytes.

Returns:
    A list of dictionaries containing:
        value, offset, byte_length, encoding,
        printable, and null_terminated.
)doc"
    );
}

} // namespace uncompile::python
