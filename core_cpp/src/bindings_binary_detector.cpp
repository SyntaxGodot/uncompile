#include "uncompile/bindings.hpp"

#include "uncompile/binary_detector.hpp"
#include "uncompile/binary_format.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include <pybind11/pybind11.h>

namespace py = pybind11;

namespace uncompile::python {
namespace {

std::vector<std::byte> bytes_from_python(const py::bytes& input) {
    const std::string raw = input;
    std::vector<std::byte> result;
    result.reserve(raw.size());

    for (const unsigned char value : raw) {
        result.push_back(static_cast<std::byte>(value));
    }

    return result;
}

const char* detection_method_name(DetectionMethod method) {
    switch (method) {
        case DetectionMethod::MagicBytes:
            return "magic_bytes";
        case DetectionMethod::HeaderValidation:
            return "header_validation";
        case DetectionMethod::Extension:
            return "extension";
        case DetectionMethod::Heuristic:
            return "heuristic";
        default:
            return "unknown";
    }
}

} // namespace

void register_binary_detector(py::module_& module) {
    module.def(
        "detect_binary",
        [](const py::bytes& input) {
            auto bytes = bytes_from_python(input);

            BinaryDetector detector;
            auto detection = detector.detect(bytes);

            if (!detection) {
                throw py::value_error(
                    detection.error().message
                );
            }

            py::dict result;

            result["format"] = to_string(detection->format);
            result["confidence"] = detection->confidence;
            result["method"] =
                detection_method_name(detection->method);

            return result;
        },
        py::arg("data"),
        "Detect the binary format from an in-memory byte sequence."
    );
}

} // namespace uncompile::python
