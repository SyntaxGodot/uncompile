#include "uncompile/bindings.hpp"

namespace uncompile::python {

void register_core_api(pybind11::module_& module) {
    register_format_types(module);
    register_binary_reader(module);
    register_binary_detector(module);
    register_string_extractor(module);
    register_symbol_extractor(module);
}

} // namespace uncompile::python
