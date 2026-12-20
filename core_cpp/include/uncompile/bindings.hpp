#pragma once

#include <pybind11/pybind11.h>

namespace uncompile::python {

/// Register binary format and architecture enums.
void register_format_types(pybind11::module_& module);

/// Register binary reader interfaces.
void register_binary_reader(pybind11::module_& module);

/// Register binary detection interfaces.
void register_binary_detector(pybind11::module_& module);

/// Register string extraction interfaces.
void register_string_extractor(pybind11::module_& module);

/// Register normalized symbol extraction interfaces.
void register_symbol_extractor(pybind11::module_& module);

/// Register all public native APIs exposed to Python.
void register_core_api(pybind11::module_& module);

} // namespace uncompile::python
