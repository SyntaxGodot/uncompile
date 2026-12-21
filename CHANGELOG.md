# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Initial project architecture for a Python and C++ hybrid system.
- C++23 native binary-analysis core.
- Python package structure and configuration.
- Binary format detection for PE, ELF, Mach-O, WASM, and APK signatures.
- Preliminary PE and ELF metadata parsing.
- String and symbol extraction modules.
- Resource extraction modules for archives, APK, PE, and ELF.
- UnityFS and Unreal PAK inspection prototypes.
- Binary carving capabilities.
- Analysis pipeline and structured reporting.
- Python and C++ test suites.
- GitHub Actions workflows for Python and C++ CI.
- CodeQL security analysis configuration.
- Automated dependency update configuration.
- Issue and pull request templates.
- Contributor, security, and community policies.
- Academic citation metadata.

### Changed
- Root CMake configuration targets C++23.
- Python packaging includes development and analysis dependencies.
- Project documentation describes reconstruction limitations and security
  requirements.

### Security
- Added guidance for responsible vulnerability disclosure.
- Documented safe handling requirements for untrusted binaries and archives.

### Planned
- Complete native C++ and Python API integration.
- Resolve outstanding compilation and test compatibility issues.
- Implement complete analysis orchestration.
- Integrate Ghidra Headless or Rizin.
- Build control-flow graphs and call graphs.
- Add advanced function and type recovery.
- Integrate configurable AI providers.
- Implement structured source reconstruction.
- Add isolated behavioral verification.
- Introduce bounded automated repair.
- Publish reproducible benchmarks and research evaluations.

## [0.1.0] - Unreleased

Initial development milestone.

This version represents an early development snapshot. It is not a stable
release, and the listed capabilities should not be interpreted as proof
that all modules have been compiled, integrated, or validated.

[Unreleased]: https://github.com/SyntaxGodot/uncompile/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/SyntaxGodot/uncompile/releases/tag/v0.1.0
