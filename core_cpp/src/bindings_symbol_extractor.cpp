#include "uncompile/bindings.hpp"
#include "uncompile/symbol_extractor.hpp"

#include <pybind11/pybind11.h>

#include <cstddef>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace py = pybind11;

namespace uncompile::python {
namespace {

std::vector<std::byte> to_byte_buffer(const py::bytes& input) {
    const std::string raw = input;

    std::vector<std::byte> buffer;
    buffer.reserve(raw.size());

    for (const unsigned char byte : raw) {
        buffer.push_back(static_cast<std::byte>(byte));
    }

    return buffer;
}

py::dict symbol_to_dict(const ExtractedSymbol& symbol) {
    py::dict result;

    result["name"] = symbol.name;
    result["demangled_name"] = symbol.demangled_name;
    result["address"] = symbol.address;
    result["size"] = symbol.size;
    result["section_index"] = symbol.section_index;
    result["table_index"] = symbol.table_index;
    result["type"] = static_cast<int>(symbol.type);
    result["binding"] = static_cast<int>(symbol.binding);
    result["visibility"] = static_cast<int>(symbol.visibility);
    result["format"] = static_cast<int>(symbol.format);
    result["undefined"] = symbol.undefined;
    result["exported"] = symbol.exported;
    result["imported"] = symbol.imported;

    return result;
}

py::list convert_symbols(const std::vector<ExtractedSymbol>& symbols) {
    py::list result;

    for (const auto& symbol : symbols) {
        result.append(symbol_to_dict(symbol));
    }

    return result;
}

} // namespace

void register_symbol_extractor(py::module_& module) {
    module.def(
        "extract_elf_symbols",
        [](const py::bytes& input) {
            const auto buffer = to_byte_buffer(input);

            SymbolExtractor extractor;
            auto result = extractor.extract_elf(
                std::span<const std::byte>(buffer.data(), buffer.size())
            );

            if (!result.has_value()) {
                throw std::runtime_error(
                    "ELF symbol extraction failed: " +
                    result.error().message
                );
            }

            return convert_symbols(result.value());
        },
        py::arg("data"),
        "Extract normalized symbols from an ELF binary."
    );

    module.def(
        "extract_pe_symbols",
        [](const py::bytes& input) {
            const auto buffer = to_byte_buffer(input);

            SymbolExtractor extractor;
            auto result = extractor.extract_pe(
                std::span<const std::byte>(buffer.data(), buffer.size())
            );

            if (!result.has_value()) {
                throw std::runtime_error(
                    "PE symbol extraction failed: " +
                    result.error().message
                );
            }

            return convert_symbols(result.value());
        },
        py::arg("data"),
        "Extract exported symbols from a PE binary."
    );
}

} // namespace uncompile::python
