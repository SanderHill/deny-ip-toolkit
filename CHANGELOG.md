# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Optional loopback-only browser interface for permitted file/URL sources,
  overlap analysis, explicit deduplication choices, exports and JSON reports.

## [0.2.0] - 2026-09-28

### Added

- Deterministic CSV, JSON, ipset, nftables and conservative Synology Auto Block
  exports, selected through CLI, environment or runtime TOML configuration.
  Previous-output comparisons and safeguards work with tool-generated exports.

- Previous-output comparison with added/removed entries, exact IPv4/IPv6
  coverage counts, and optional per-family coverage-loss safeguards.

- Optional versioned JSON run reports with provenance, overlap findings,
  removal counts, warnings, failure status, and output SHA-256.

- Configurable limits for remote downloads, ZIP members, expanded archive
  sizes, and compression ratios.
- Streaming downloads and archive extraction to avoid unbounded in-memory
  reads.
- CI tests for Python 3.10 through 3.14, Ruff checks, Bandit scanning, CodeQL
  analysis, and automated dependency update checks.
- Default-deny protection for remote sources resolving to non-public networks,
  including redirect validation and an explicit trusted-network opt-in.
- Redaction of URL credentials, query values, and fragments in download errors.
- IPv4 and IPv6 CIDR parsing, canonicalization, deduplication, and deterministic
  output without network expansion.
- Versioned TOML source manifests with required licensing, allowed-use, and
  SHA-256 integrity metadata.
- Failure and recovery coverage for timeouts, interrupted downloads, blocked
  redirects, malformed or encrypted ZIP archives, and local read failures.
- Provenance-aware overlap reports and explicit modes for retaining CIDR ranges
  or their listed individual IP addresses, configurable through TOML, the CLI,
  or the environment.

- Complete runtime TOML settings, relative configuration paths, validated
  environment overrides, and explicit CLI overrides including disabling
  private-source access.

### Fixed

- Preserve significant IPv6 colons when parsing entries such as ::/0.

- Docker environment defaults no longer override explicit TOML settings.

- Reject truncated downloads whose body does not match the declared
  `Content-Length`.
- Reject corrupt `.zip` sources instead of treating them as plain text, and
  report local source and archive read failures consistently.

## [0.1.0] - 2026-09-21

### Added

- Local and HTTP(S) blocklist inputs.
- ZIP archive support with path-traversal protection.
- IPv4 and IPv6 validation, deduplication, and deterministic sorting.
- Atomic local output writes.
- Docker and Docker Compose examples.
- Synthetic unit tests, an MIT license, contribution guidance, and a security
  policy.

[Unreleased]: https://github.com/SanderHill/deny-ip-toolkit/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/SanderHill/deny-ip-toolkit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/SanderHill/deny-ip-toolkit/releases/tag/v0.1.0
