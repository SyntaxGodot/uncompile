#include "uncompile/bindings.hpp"

#include <pybind11/pybind11.h>

namespace py = pybind11;

PYBIND11_MODULE(uncompile_native, module) {
    module.doc() =
        "Native C++23 engine for the uncompile reverse engineering framework.";

    module.attr("__version__") = "0.1.0";
    module.attr("__engine__") = "C++23";

    // Register the native analysis APIs.
    uncompile::python::register_core_api(module);
}
