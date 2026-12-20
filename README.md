# uncompile

### AI-Assisted Binary Reverse Engineering & Software Reconstruction

<p align="center">
  <strong>Understand binaries. Recover structure. Reconstruct software.</strong>
</p>

<p align="center">
  Python 3.11+ · C++23 · CMake · pybind11 · Static Analysis · AI-Assisted Engineering
</p>

<p align="center">
  <em>An open-source research project for intelligent binary analysis and evidence-based software reconstruction.</em>
</p>

---

## 1. Introduction

**uncompile** is an open-source AI-assisted reverse-engineering platform designed to analyze compiled software, extract meaningful program information, and progressively reconstruct structured, human-readable software projects.

Its hybrid architecture combines:

- **Python** for orchestration, analysis pipelines, extensibility, AI integration, and project generation.
- **C++23** for performance-sensitive binary processing, parsing, and native analysis.
- **LLMs** for program interpretation, code explanation, reconstruction assistance, and iterative refinement.
- **Behavioral verification** for evaluating whether reconstructed programs preserve observable behavior.

The long-term vision is to transform binary reverse engineering from a collection of disconnected manual tasks into a unified, reproducible, and extensible engineering workflow.

> **A fundamental limitation:** Compiled binaries do not preserve all original source-code information. Variable names, comments, formatting, source-level abstractions, and other information may be permanently lost. `uncompile` therefore targets evidence-based reconstruction and measurable behavioral equivalence—not guaranteed recovery of the original source code.

---

## 2. Project Vision

Traditional reverse-engineering workflows often require separate tools for binary inspection, disassembly, decompilation, resource extraction, program analysis, and reconstruction.

`uncompile` aims to connect these capabilities through a unified pipeline.

```text
                 INPUT BINARY
                      |
                      v
             +------------------+
             | Binary Detection |
             +------------------+
                      |
                      v
             +------------------+
             | Binary Analysis  |
             +------------------+
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
      Metadata     Symbols     Strings
      Sections     Functions   Resources
          |           |           |
          +-----------+-----------+
                      |
                      v
             +------------------+
             | Program Analysis |
             +------------------+
                      |
                      v
             +------------------+
             | AI Interpretation|
             +------------------+
                      |
                      v
             +------------------+
             | Reconstruction   |
             +------------------+
                      |
                      v
             +------------------+
             | Build & Verify   |
             +------------------+
                      |
                      v
             RECONSTRUCTION REPORT
```

The system is intended to preserve the relationship between every reconstructed element and the evidence supporting it.

---

## 3. Core Objectives

| Objective | Description |
|---|---|
| Binary understanding | Identify executable formats, architectures, sections, and metadata. |
| Program analysis | Extract strings, symbols, functions, and structural information. |
| Resource recovery | Identify and extract embedded resources and assets. |
| Semantic interpretation | Use static analysis and AI to explain program behavior. |
| Source reconstruction | Generate organized, human-readable project representations. |
| Build reconstruction | Recover or generate appropriate project and build configurations. |
| Behavioral verification | Compare original and reconstructed program behavior under defined tests. |
| Reproducibility | Preserve hashes, provenance, analysis settings, and reconstruction reports. |

---

## 4. Technical Architecture

`uncompile` follows a hybrid architecture with clearly separated responsibilities.

### 4.1 Python orchestration layer

The Python layer coordinates the application.

Responsibilities:

- CLI and application configuration.
- Binary analysis pipelines.
- Resource extraction orchestration.
- Integration with external analysis tools.
- AI provider abstraction.
- Reconstruction workflows.
- Verification orchestration.
- Structured reports and logging.

### 4.2 C++23 native engine

The C++ engine handles performance-sensitive operations.

Responsibilities:

- Binary reading and validation.
- Format detection.
- PE and ELF parsing.
- String extraction.
- Symbol extraction.
- Native analysis primitives.
- Python interoperability through pybind11.

### 4.3 AI-assisted interpretation layer

The AI layer is designed to transform low-level analysis evidence into higher-level program understanding.

Planned capabilities:

- Function and code explanation.
- Semantic naming suggestions.
- Decompiled-code interpretation.
- Relationship discovery between functions.
- Source structure reconstruction.
- Documentation generation.
- Iterative refinement based on verification results.

AI-generated outputs must retain uncertainty and provenance. They must not be treated as verified facts merely because a model produced them.

### 4.4 Reconstruction and verification layer

The reconstruction engine will organize recovered information into a project structure.

The verification engine will evaluate:

- Whether generated code compiles.
- Whether test cases execute successfully.
- Whether observable outputs match.
- Whether reconstructed behavior differs from the original.
- Whether the reconstruction meets explicitly defined acceptance criteria.

Behavioral equivalence is always relative to the tested inputs, environment, and observable properties. Passing a limited test suite does not prove universal equivalence.

---

## 5. Supported Formats

The project targets multiple executable and packaged software formats.

| Format | Description | Initial implementation focus |
|---|---|---|
| PE | Windows executables and libraries | Header parsing, sections, exports, resources |
| ELF | Linux and Unix executables | Headers, segments, sections, symbols |
| APK | Android application packages | Archive inspection, DEX and resource inventory |
| Mach-O | macOS and Apple executable formats | Format detection and future parsing |
| WASM | WebAssembly modules | Format detection and metadata |
| ZIP | General-purpose archives | Safe inspection and extraction |
| UnityFS | Unity asset bundles | Header inspection and future asset parsing |
| Unreal PAK | Unreal Engine archives | Footer and index inspection |

**Support is incremental.** Detection, metadata parsing, resource extraction, disassembly, and reconstruction are separate capabilities. Supporting one does not automatically imply support for all the others.

---

## 6. Current Development Scope

The repository contains initial Python and C++ components. The following matrix distinguishes the existing implementation focus from capabilities that still require integration and validation.

| Component | Development status |
|---|---|
| Python package foundation | Initial implementation |
| Pydantic data models | Initial implementation |
| Binary format detection | Initial implementation |
| PE parser | Initial implementation; requires validation |
| ELF parser | Initial implementation; requires validation |
| String extraction | Initial implementation |
| Symbol extraction | Initial implementation |
| APK inspection | Initial implementation |
| ZIP extraction | Initial implementation |
| PE resource extraction | Initial implementation |
| ELF section extraction | Initial implementation |
| Embedded-file carving | Initial implementation |
| UnityFS inspection | Header-level implementation |
| Unreal PAK inspection | Initial implementation; format coverage requires validation |
| Python/C++ integration | Requires build validation |
| CLI | Integration pending |
| Decompilation integration | Planned |
| AI reconstruction | Planned |
| Project generation | Planned |
| Behavioral verification | Planned |

This is an evolving research prototype, not yet a validated end-to-end decompiler.

---

## 7. Technology Stack

| Layer | Technology |
|---|---|
| Primary language | Python 3.11+ |
| Native language | C++23 |
| Native build system | CMake 3.24+ |
| Python/C++ bindings | pybind11 |
| CLI framework | Typer |
| Data validation | Pydantic |
| Configuration | pydantic-settings |
| Testing | pytest and CTest |
| Native analysis | Custom parsers and external tools |
| AI integration | Provider abstraction; integrations planned |
| Version control | Git |

---

## 8. Repository Structure

```text
uncompile/
│
├── CMakeLists.txt
├── pyproject.toml
├── README.md
├── LICENSE
│
├── core_cpp/
│   ├── CMakeLists.txt
│   ├── include/
│   │   └── uncompile/
│   │       ├── binary_reader.hpp
│   │       ├── binary_format.hpp
│   │       ├── binary_detector.hpp
│   │       ├── pe_parser.hpp
│   │       ├── elf_parser.hpp
│   │       ├── string_extractor.hpp
│   │       ├── symbol_extractor.hpp
│   │       └── bindings.hpp
│   │
│   ├── src/
│   │   ├── binary_reader.cpp
│   │   ├── binary_detector.cpp
│   │   ├── pe_parser.cpp
│   │   ├── elf_parser.cpp
│   │   ├── string_extractor.cpp
│   │   ├── symbol_extractor.cpp
│   │   └── bindings.cpp
│   │
│   └── tests/
│
├── uncompile/
│   ├── __init__.py
│   ├── config.py
│   ├── models.py
│   │
│   ├── analysis/
│   ├── extraction/
│   ├── refactor/
│   ├── providers/
│   ├── verifier/
│   └── utils/
│
├── tests/
│   ├── python/
│   ├── integration/
│   └── fixtures/
│
├── examples/
├── scripts/
└── docs/
```

The tree represents the intended organization; individual files and capabilities will evolve as integration progresses.

---

## 9. Installation

### Prerequisites

- Python 3.11 or newer.
- C++23-compatible compiler.
- CMake 3.24 or newer.
- Git.
- Ninja (recommended).

On Windows, MSYS2 UCRT64 is one possible development environment. Ensure the compiler and CMake are installed and accessible through your terminal.

### 9.1 Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/uncompile.git
cd uncompile
```

Replace `YOUR_USERNAME` with the actual GitHub account or organization.

### 9.2 Create a virtual environment

```bash
python -m venv .venv
```

Activate it in Git Bash:

```bash
source .venv/Scripts/activate
```

On Linux or macOS:

```bash
source .venv/bin/activate
```

### 9.3 Install Python dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### 9.4 Configure the native build

```bash
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release
```

### 9.5 Compile

```bash
cmake --build build --config Release
```

### 9.6 Run tests

Python tests:

```bash
python -m pytest -q
```

Native tests:

```bash
ctest --test-dir build --output-on-failure
```

**Build verification:** These are the intended development commands. Successful installation, compilation, and testing must be confirmed against the current source tree and local toolchain.

---

## 10. Intended Usage

The planned command-line interface is designed around a small set of understandable operations.

```bash
uncompile info ./sample.exe
```

Inspect binary metadata.

```bash
uncompile analyze ./sample.exe
```

Run the analysis pipeline.

```bash
uncompile extract ./sample.apk
```

Inspect and extract supported resources.

```bash
uncompile reconstruct ./sample.exe
```

Generate a reconstruction project.

```bash
uncompile verify ./reconstructed-project
```

Evaluate the reconstructed project.

These commands describe the intended interface. They should not be considered available until their implementations are completed and tested.

---

## 11. Security and Responsible Use

Reverse engineering frequently involves malformed, untrusted, or potentially malicious files. Security must be part of the architecture rather than an afterthought.

The project follows these design principles:

- **Input validation:** Validate file signatures, offsets, lengths, and metadata.
- **Resource limits:** Bound memory use, file sizes, archive entries, and extraction sizes.
- **Path safety:** Prevent archive traversal and unsafe output paths.
- **Execution isolation:** Never execute untrusted binaries by default.
- **Sandboxing:** Isolate any required execution with filesystem, network, CPU, and memory restrictions.
- **AI safety:** Treat generated source code and analysis conclusions as untrusted until independently validated.
- **Provenance:** Record source hashes, tool versions, settings, and generated artifact hashes.
- **Authorization:** Analyze only software you own or are legally authorized to inspect.

A subprocess timeout or a Python path-validation helper alone does not constitute a secure sandbox.

---

## 12. Research and Innovation

Beyond practical tooling, `uncompile` aims to provide a foundation for research into AI-assisted program understanding and reconstruction.

Potential research directions include:

### 12.1 Evidence-aware reconstruction

Associate every reconstructed function, symbol, resource, and source structure with its supporting binary evidence.

### 12.2 Confidence-aware AI

Represent uncertainty explicitly and distinguish:

- Directly observed facts.
- Parser-derived information.
- Heuristic inferences.
- AI-generated hypotheses.
- Independently verified conclusions.

### 12.3 Hybrid program understanding

Combine static analysis, disassembly, control-flow information, symbol information, and language models.

### 12.4 Iterative reconstruction

Use compilation errors, test failures, and behavioral differences to guide successive reconstruction attempts.

### 12.5 Quantitative evaluation

Potential evaluation metrics:

| Metric | Purpose |
|---|---|
| Format detection accuracy | Measure correct binary classification |
| Metadata extraction accuracy | Evaluate recovered structural information |
| Symbol recovery rate | Measure symbol identification |
| Resource extraction accuracy | Evaluate extracted asset integrity |
| Compilation success rate | Measure buildability of generated projects |
| Behavioral agreement | Compare observable execution results |
| Reconstruction confidence | Evaluate confidence calibration |
| Runtime and memory | Measure efficiency |

Research claims should be supported by reproducible experiments and clearly defined datasets.

---

## 13. Development Roadmap

| Phase | Milestone | Status |
|---|---|---|
| 01 | Repository and architecture foundation | In progress |
| 02 | C++ binary processing engine | In progress |
| 03 | Python analysis pipeline | In progress |
| 04 | Resource extraction subsystem | In progress |
| 05 | Native extension and integration tests | Pending validation |
| 06 | Disassembly and decompilation integration | Planned |
| 07 | Function and control-flow analysis | Planned |
| 08 | AI-assisted semantic interpretation | Planned |
| 09 | Source and project reconstruction | Planned |
| 10 | Sandboxed behavioral verification | Planned |
| 11 | Benchmarking and research evaluation | Planned |
| 12 | Stable public release | Planned |

The immediate engineering priority is to validate the existing Python and C++ foundations before expanding the reconstruction layer.

---

## 14. Testing and Quality Standards

The project aims to adopt the following engineering standards:

- Unit tests for parsers and utilities.
- Malformed-input and boundary-condition tests.
- Regression fixtures for supported formats.
- Python/C++ integration tests.
- Deterministic analysis where practical.
- Static analysis and compiler warnings.
- Reproducible build instructions.
- Security-focused tests for archives and extraction.
- Explicit test contracts for behavioral comparisons.

Run the Python checks:

```bash
python -m compileall -q uncompile tests
python -m pytest -q
```

Run native checks:

```bash
cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

Tests must pass before a feature is described as validated.

---

## 15. Contributing

Contributions are welcome from developers, security researchers, reverse engineers, and researchers in program analysis and machine learning.

Potential contribution areas:

- Binary format parsers.
- Architecture support.
- Static analysis algorithms.
- Disassembly and decompilation integrations.
- Resource extraction.
- AI provider integrations.
- Reconstruction algorithms.
- Sandboxing and verification.
- Test fixtures and benchmarks.
- Documentation and reproducibility.

A good contribution should include:

1. A clear problem statement.
2. A focused implementation.
3. Tests covering expected behavior.
4. Documentation where relevant.
5. Security considerations for untrusted input.

---

## 16. License

The project should use an explicit open-source license before public distribution.

Add the selected license text in `LICENSE` and ensure third-party dependencies, tools, and datasets are compatible with the project's distribution terms.

---

## 17. Project Status

<em>Early development — research prototype.</em>

`uncompile` is under active architectural and implementation development. Its Python modules, native components, extraction capabilities, and tests require integration and end-to-end validation.

The project does not yet claim complete source recovery, universal format support, production-grade sandboxing, or verified behavioral equivalence.

---

## 18. Project Philosophy

The objective is not simply to decompile bytes into code.

It is to build a system that can:

- Explain what a binary contains.
- Identify how its components relate.
- Recover useful structural information.
- Distinguish facts from hypotheses.
- Generate understandable project representations.
- Measure how closely reconstructed software behaves like the original.

**Understand the binary. Reconstruct the structure. Verify the behavior.**

<p align="center">
  <strong>uncompile</strong><br>
  <em>Making compiled software more understandable.</em>
</p>