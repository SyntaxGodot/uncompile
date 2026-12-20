# uncompile

### AI-Assisted Binary Reverse Engineering & Project Reconstruction

\<p align="center">
&#x20; \<strong>From compiled binaries to structured, understandable software.\</strong>
\</p>

\<p align="center">
&#x20; Python · C++23 · Static Analysis · Binary Extraction · AI-Assisted Reconstruction
\</p>

---

## Overview

**uncompile** is an open-source AI-assisted reverse-engineering platform designed to analyze compiled software and help reconstruct structured, human-readable project representations.

It combines Python's flexibility for orchestration, analysis pipelines, and AI integration with C++23 for performance-sensitive binary processing.

The long-term objective is to transform supported binaries into organized reconstruction projects containing:

- Binary metadata and architecture information.
- Extracted strings, symbols, and sections.
- Recovered resources and assets.
- Function and control-flow analysis.
- AI-assisted source-code explanations and reconstruction.
- Generated project structures and build configurations.
- Behavioral verification between original and reconstructed programs.

> **Important:** Exact source-code recovery from a compiled binary is generally impossible. `uncompile` aims for evidence-based reconstruction and behavioral equivalence under explicit test conditions, not guaranteed recovery of the original source.

---

## Vision

Existing reverse-engineering workflows often require multiple disconnected tools and extensive manual work.

`uncompile` aims to provide a unified architecture that connects:

1. Binary identification and parsing.
2. Static analysis and metadata extraction.
3. Resource extraction.
4. Function and symbol analysis.
5. AI-assisted interpretation.
6. Project reconstruction.
7. Behavioral verification.

The project is designed to become extensible, reproducible, and suitable for research and practical reverse-engineering workflows.

---

## Architecture

```text
                    uncompile
                        |
          +-------------+-------------+
          |                           |
       Python                       C++23
          |                           |
   +------+-------+            +------+-------+
   |              |            |              |
 Analysis      Extraction   Binary Reader  Parsers
 Pipeline      Pipeline     PE / ELF       Detectors
   |              |            |              |
   +--------------+------------+--------------+
                  |
           Unified Analysis
                  |
        +---------+----------+
        |                    |
   AI Interpretation    Project Generation
        |                    |
        +---------+----------+
                  |
          Behavioral Verification
                  |
          Reconstruction Report
```

### Technology stack

| Component          | Technology                                       |
| ------------------ | ------------------------------------------------ |
| Main orchestration | Python 3.11+                                     |
| Native engine      | C++23                                            |
| Python/C++ bridge  | pybind11                                         |
| Build system       | CMake                                            |
| CLI                | Typer                                            |
| Data validation    | Pydantic                                         |
| Testing            | pytest / CTest                                   |
| AI providers       | OpenAI, Anthropic, Ollama (planned integrations) |
| Native analysis    | Custom parsers and external analysis tools       |
| Version control    | Git                                              |

---

## Supported Binary Formats

The intended format coverage includes:

| Format     | Purpose                           |
| ---------- | --------------------------------- |
| PE         | Windows executables and libraries |
| ELF        | Linux and Unix executables        |
| APK        | Android application packages      |
| Mach-O     | Apple executable formats          |
| WASM       | WebAssembly modules               |
| ZIP        | Archive and packaged resources    |
| UnityFS    | Unity game asset bundles          |
| Unreal PAK | Unreal Engine game archives       |

**Implementation status:** Detection, parsing, and extraction capabilities vary by format. A recognized file format does not imply complete reverse engineering or reconstruction support.

---

## Features

### 1. Binary analysis

- File format detection.
- Architecture identification.
- Metadata extraction.
- SHA-256 hashing.
- Section inspection.
- String extraction.
- Symbol extraction.

### 2. Resource extraction

- APK resource inventory.
- ZIP archive inspection.
- PE resource extraction.
- ELF section extraction.
- Embedded-file carving.
- UnityFS header inspection.
- Unreal PAK metadata inspection.

### 3. AI-assisted reconstruction

Planned capabilities include:

- Function explanation.
- Decompiled-code interpretation.
- Naming and documentation suggestions.
- Structural reconstruction.
- Generated source-code organization.
- Iterative reconstruction refinement.

### 4. Verification

The planned verification engine will:

- Compile reconstructed projects.
- Execute test cases in an isolated environment.
- Compare original and reconstructed behavior.
- Record differences.
- Generate structured verification reports.

---

## Repository Structure

```text
uncompile/
├── CMakeLists.txt
├── pyproject.toml
├── README.md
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
│   ├── src/
│   └── tests/
│
├── uncompile/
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

---

## Installation

### Requirements

- Python 3.11 or newer.
- C++23-compatible compiler.
- CMake 3.24 or newer.
- Git.
- Ninja (recommended).

On Windows, MSYS2 UCRT64 with GCC and CMake is one possible native toolchain.

### Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/uncompile.git
cd uncompile
```

Replace `YOUR_USERNAME` with the actual repository owner.

### Create a Python environment

```bash
python -m venv .venv
```

Activate it in Git Bash:

```bash
source .venv/Scripts/activate
```

### Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### Build the C++ engine

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

### Run tests

```bash
python -m pytest -q
```

Run native tests with:

```bash
ctest --test-dir build --output-on-failure
```

**Build status:** These commands describe the intended build workflow. Successful compilation and test execution must be confirmed against the current repository and toolchain.

---

## Usage

The intended CLI interface is:

```bash
uncompile analyze ./sample.exe
```

Other planned commands:

```bash
uncompile info ./sample.exe
uncompile extract ./sample.apk
uncompile reconstruct ./sample.exe
uncompile verify ./reconstructed-project
```

CLI commands should be considered planned until their implementations are available and tested.

---

## Security

Reverse engineering involves potentially malicious or malformed files. Security is a core design requirement.

`uncompile` should follow these principles:

- Analyze untrusted files with strict size and resource limits.
- Validate file offsets and lengths before reading.
- Prevent archive path traversal.
- Avoid executing untrusted binaries by default.
- Run any required execution inside an isolated sandbox.
- Restrict filesystem, network, CPU, and memory access.
- Never treat AI-generated code as automatically trustworthy.
- Preserve hashes and provenance for analysis artifacts.

Only analyze software that you own or are authorized to inspect.

---

## Development Roadmap

| Phase | Objective                              | Status             |
| ----- | -------------------------------------- | ------------------ |
| 1     | Repository and architecture foundation | In progress        |
| 2     | C++ binary parsing engine              | In progress        |
| 3     | Python analysis pipeline               | In progress        |
| 4     | Resource extraction                    | In progress        |
| 5     | Native Python integration              | Pending validation |
| 6     | Decompilation integration              | Planned            |
| 7     | AI reconstruction engine               | Planned            |
| 8     | Project generation                     | Planned            |
| 9     | Behavioral verification                | Planned            |
| 10    | Research evaluation and release        | Planned            |

---

## Research Directions

Potential research contributions include:

- Combining static binary analysis with LLM-based program understanding.
- Confidence-aware reconstruction of missing source structures.
- Cross-format binary analysis.
- Automated resource and asset identification.
- Behavioral equivalence testing.
- Iterative repair guided by execution traces.
- Evaluation metrics for reconstruction quality.

Possible evaluation dimensions:

- Structural similarity.
- Compilation success rate.
- Symbol and function recovery.
- Resource extraction accuracy.
- Behavioral equivalence.
- Reconstruction confidence.
- Analysis time and memory consumption.

---

## Contributing

Contributions are welcome.

Suggested contribution areas:

- Binary format parsers.
- Architecture support.
- Resource extraction.
- Analysis algorithms.
- Decompilation integrations.
- AI providers.
- Verification and sandboxing.
- Test fixtures and documentation.

Before submitting changes:

```bash
python -m compileall -q uncompile tests
python -m pytest -q
```

Native changes should also be checked with CMake and CTest.

---

## License

Choose and add an explicit open-source license before publishing the project. Do not assume that the repository is licensed merely because it is publicly accessible.

---

## Project Status

**Early development — research prototype.**

The repository contains initial Python and C++ components, extraction modules, data models, and test suites. The complete system has not yet been validated end-to-end.

Do not use it as a production-grade decompiler or assume that every advertised format is fully supported.

---

\<p align="center">   \<strong>uncompile\</strong>\<br>   Making compiled software more understandable. \</p>
