# Contributing to uncompile

Thank you for your interest in contributing to **uncompile**!

`uncompile` is an open-source research and engineering project focused on AI-assisted binary reverse engineering, program understanding, and evidence-based software reconstruction.

We welcome contributions from software engineers, reverse engineers, security researchers, systems programmers, and machine learning researchers.

This document explains how to contribute effectively.

---

## 1. Project Principles

All contributions should support the following principles:

1. **Correctness:** Binary analysis must be grounded in validated evidence.
2. **Security:** Untrusted input must never be treated as safe.
3. **Performance:** Native components should avoid unnecessary allocations and copying.
4. **Modularity:** Components should have clear interfaces and responsibilities.
5. **Reproducibility:** Analysis results should be traceable and repeatable.
6. **Transparency:** Distinguish observed facts, heuristics, and AI-generated hypotheses.
7. **Testability:** New functionality must include appropriate tests.
8. **Compatibility:** Public interfaces should evolve deliberately.

---

## 2. Areas for Contribution

### Binary analysis
- PE and ELF parsing.
- Mach-O and WebAssembly support.
- Architecture identification.
- Symbol and section analysis.
- Function boundary recovery.
- Control-flow analysis.

### Resource extraction
- Executable resources.
- Archive formats.
- Game asset formats.
- Embedded-file carving.
- Resource metadata and provenance.

### AI-assisted analysis
- Provider integrations.
- Prompt and context construction.
- Function explanation.
- Semantic reconstruction.
- Confidence estimation.
- Automated reconstruction refinement.

### Verification
- Build-system reconstruction.
- Sandboxed execution.
- Differential testing.
- Behavioral comparison.
- Regression testing.

### Infrastructure
- Python/C++ interoperability.
- CI pipelines.
- Build tooling.
- Documentation.
- Benchmarking.

---

## 3. Development Environment

Recommended requirements:

- Python 3.11+
- C++23-compatible compiler
- CMake 3.24+
- Git
- Ninja
- pytest

### Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/uncompile.git
cd uncompile
```

### Python environment

```bash
python -m venv .venv
```

Git Bash on Windows:

```bash
source .venv/Scripts/activate
```

Linux/macOS:

```bash
source .venv/bin/activate
```

### Install development dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### Configure the native build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
```

### Compile

```bash
cmake --build build --config Release
```

---

## 4. Repository Architecture

The project is organized into two principal implementation layers.

### Python

- `uncompile/analysis/`: binary analysis orchestration.
- `uncompile/extraction/`: resource extraction.
- `uncompile/refactor/`: reconstruction and refactoring.
- `uncompile/providers/`: AI provider integrations.
- `uncompile/verifier/`: build and behavioral verification.
- `uncompile/utils/`: shared utilities.

### C++

- `core_cpp/include/uncompile/`: public native interfaces.
- `core_cpp/src/`: implementations and Python bindings.
- `core_cpp/tests/`: native tests.

### Tests

- `tests/python/`: Python unit tests.
- `tests/integration/`: cross-component tests.
- `tests/fixtures/`: controlled test inputs.

Contributors should preserve this separation unless a strong architectural reason justifies a change.

---

## 5. Coding Standards

### Python

- Follow PEP 8.
- Use type annotations for public functions.
- Prefer small, focused functions.
- Use Pydantic models for structured application data.
- Avoid broad exception handling unless errors are intentionally translated.
- Document non-obvious behavior.
- Avoid breaking public APIs without discussion.

Example:

```python
def calculate_file_digest(data: bytes) -> str:
    """Return the SHA-256 digest of the supplied bytes."""
    import hashlib

    return hashlib.sha256(data).hexdigest()
```

### C++

- Use C++23.
- Prefer RAII and standard-library facilities.
- Avoid undefined behavior.
- Validate all binary offsets and lengths.
- Use explicit error types for expected failures.
- Keep public headers focused.
- Avoid unnecessary raw ownership and global state.

Example:

```cpp
#include <cstddef>
#include <span>

namespace uncompile {

bool is_valid_range(
    std::span<const std::byte> data,
    std::size_t offset,
    std::size_t length
) noexcept {
    return offset <= data.size()
        && length <= data.size() - offset;
}

}
```

---

## 6. Testing Requirements

Every new feature should include tests appropriate to its behavior.

### Python tests

```bash
python -m compileall -q uncompile tests
python -m pytest -q
```

### Native tests

```bash
cmake --build build --config Release
ctest --test-dir build --output-on-failure
```

### Test expectations

Tests should cover:

- Normal input.
- Empty input.
- Invalid input.
- Truncated input.
- Boundary conditions.
- Resource limits.
- Error handling.
- Regression cases.

Binary parser tests should use small, controlled fixtures rather than requiring proprietary executables.

Do not claim a test passes unless it has actually been executed.

---

## 7. Security Requirements

Security-sensitive contributions receive particular attention.

All parsers and extractors should:

- Validate input lengths before reading.
- Check integer arithmetic for overflow.
- Enforce configurable resource limits.
- Reject unsafe archive paths.
- Avoid unbounded allocations.
- Handle malformed files without crashing.
- Avoid executing input binaries.
- Preserve the original input.

Any feature that executes a reconstructed or original binary must use an appropriately isolated execution environment.

AI-generated code and decompilation output must be treated as untrusted.

---

## 8. Git Workflow

Use focused branches for individual changes.

```bash
git switch -c feature/your-feature-name
```

Examples:

```text
feature/macho-parser
feature/control-flow-analysis
feature/ai-provider
fix/elf-section-validation
test/resource-extraction
docs/reconstruction-guide
```

### Commit conventions

Use descriptive commit messages:

```text
feat(analysis): add Mach-O detection
fix(parser): validate PE section boundaries
test(extraction): cover malformed APK entries
docs: improve installation instructions
refactor(core): simplify binary reader interface
```

Keep commits focused and avoid mixing unrelated changes.

---

## 9. Pull Request Guidelines

A pull request should include:

1. A concise description of the change.
2. The motivation and problem being solved.
3. The implementation approach.
4. Tests added or updated.
5. Test execution results.
6. Relevant security considerations.
7. Documentation changes, where applicable.

For substantial architectural changes, open an issue or discussion first.

Do not include:
- API keys or credentials.
- Proprietary binaries without permission.
- Large generated build directories.
- Unrelated formatting changes.
- Unverified claims about functionality.

---

## 10. Documentation

Public APIs and non-trivial algorithms should be documented.

When documenting analysis behavior, distinguish:

- What was directly observed.
- What was inferred by heuristics.
- What was generated by an AI model.
- What was independently verified.

This distinction is essential for trustworthy reverse-engineering results.

---

## 11. Research Contributions

Research-oriented contributions should provide:

- A clearly defined research question.
- Mathematical or algorithmic foundations where appropriate.
- Reproducible experimental settings.
- Baseline comparisons.
- Evaluation metrics.
- Limitations and failure cases.

We especially welcome work on confidence-aware reconstruction, program understanding, hybrid static analysis, and behavioral equivalence.

---

## 12. License

By submitting a contribution, you agree that your contribution will be distributed under the repository's applicable license, subject to the terms of that license.

Ensure you have the rights to contribute all submitted code and assets.

---

## 13. Questions and Discussions

For questions, proposed features, and architectural discussions, use the repository's GitHub Issues and Discussions when available.

Please provide reproducible examples when reporting bugs.

---

**Thank you for helping make uncompile more useful, reliable, and scientifically rigorous.**