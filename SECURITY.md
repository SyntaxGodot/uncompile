
# Security Policy

## Security Commitment

The uncompile project takes the security of its users, contributors, and
software supply chain seriously.

Because uncompile analyzes potentially untrusted executable files, security
is a fundamental design requirement.

We welcome responsible vulnerability reports that help improve the safety
and reliability of the project.

## Supported Versions

The project is currently under active development.

| Version | Security Updates |
|---|---|
| 0.1.x | Best effort |
| Earlier versions | Not guaranteed |

Security support may change as stable releases become available.

## Reporting a Vulnerability

Please do not disclose exploitable vulnerabilities through public GitHub
issues or public discussions.

Use GitHub's private vulnerability reporting feature when enabled for this
repository.

If private reporting is unavailable, contact the project maintainers through
a private channel established by the repository owner.

Before publishing this repository, maintainers should configure a verified
security contact and enable private vulnerability reporting.

A report should include:

- A concise description of the vulnerability.
- Affected versions, components, and configurations.
- Reproduction steps or a minimal proof of concept.
- Potential impact and attack prerequisites.
- Suggested mitigation, if known.

Avoid including real credentials, private data, or unrelated sensitive files.

## Response Process

Maintainers will make reasonable efforts to:

1. Acknowledge a valid report.
2. Reproduce and assess the reported issue.
3. Determine affected components and severity.
4. Develop and test an appropriate fix.
5. Coordinate disclosure with the reporter.
6. Publish a security advisory when appropriate.

Response times depend on severity, complexity, and maintainer availability.

## Security-Sensitive Components

The following areas require particular attention:

### Binary Parsing

- Validate all offsets, lengths, and integer arithmetic.
- Reject malformed or truncated structures safely.
- Apply explicit limits to input size and parsing complexity.
- Avoid unchecked memory access.

### Archive and Resource Extraction

- Prevent path traversal and unsafe destination paths.
- Enforce extraction limits and compression-ratio limits.
- Handle malformed archives without crashing.
- Treat archive metadata and filenames as untrusted input.

### External Tool Execution

- Avoid shell-based command construction.
- Validate executable paths and arguments.
- Apply timeouts and resource limits.
- Never assume subprocess execution is a security sandbox.

### AI Providers

- Do not expose API keys or credentials in logs.
- Treat binary-derived text as untrusted input.
- Do not allow model-generated commands to execute automatically.
- Validate generated source code before compilation or execution.

### Reconstruction and Verification

- Treat original binaries and reconstructed programs as potentially malicious.
- Run untrusted programs only in appropriately isolated environments.
- Restrict filesystem, network, process, and resource access.
- Never interpret behavioral equivalence as proof of safety.

## Responsible Use

uncompile is intended for authorized analysis, interoperability research,
software preservation, education, debugging, and security research.

Users are responsible for ensuring that their activities comply with
applicable laws, licenses, and authorization requirements.

## Secrets and Credentials

Never commit:

- API keys or access tokens.
- Private signing keys or certificates.
- Production credentials.
- Personal or confidential datasets.
- Sensitive binary samples without authorization.

Use environment variables or an appropriate secrets-management solution.

## Third-Party Dependencies

Dependencies should be reviewed for:

- Known security vulnerabilities.
- License compatibility.
- Maintenance status.
- Unnecessary permissions and capabilities.

Security updates should be incorporated and tested promptly.

## Scope and Limitations

This policy covers vulnerabilities in the uncompile project and its
maintained components.

It does not guarantee that third-party tools, external AI providers,
operating systems, or analyzed binaries are secure.

No security guarantee is implied by successful parsing, reconstruction,
compilation, or verification.

## Disclosure

Please coordinate public disclosure with maintainers.

We encourage responsible disclosure after a fix or mitigation is available,
while recognizing that disclosure timing should account for user safety
and applicable legal requirements.
