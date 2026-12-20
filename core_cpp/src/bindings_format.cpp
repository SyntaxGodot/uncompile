#include "uncompile/bindings.hpp"

#include <pybind11/pybind11.h>

namespace py = pybind11;

namespace uncompile::python {

void register_format_types(py::module_& module) {
    py::list formats;

    formats.append("PE");
    formats.append("ELF");
    formats.append("Mach-O");
    formats.append("WebAssembly");
    formats.append("APK");
    formats.append("Unknown");

    module.attr("SUPPORTED_FORMATS") = formats;

    py::list architectures;

    architectures.append("x86");
    architectures.append("x86_64");
    architectures.append("ARM");
    architectures.append("ARM64");
    architectures.append("MIPS");
    architectures.append("PowerPC");
    architectures.append("RISC-V");
    architectures.append("Unknown");

    module.attr("SUPPORTED_ARCHITECTURES") = architectures;

    py::dict metadata;

    metadata["engine"] = "uncompile-native";
    metadata["language_standard"] = "C++23";
    metadata["format_detection"] = true;
    metadata["symbol_extraction"] = true;
    metadata["string_extraction"] = true;

    module.attr("NATIVE_CAPABILITIES") = metadata;
}

} // namespace uncompile::python
