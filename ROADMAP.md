# Roadmap

Deny IP Toolkit aims to become a trustworthy, local-first pipeline for working
with blocklists whose terms permit the intended use. The roadmap is ordered by
risk reduction and user value, not by promised delivery dates.

## Now: harden untrusted input

- [x] Stream downloads and enforce configurable size limits.
- [x] Bound ZIP member count, expanded size, and compression ratio.
- [x] Redact credentials and query parameters from errors and logs.
- [x] Add opt-in controls for private-network and localhost sources.
- [x] Test redirects, timeouts, malformed archives, and failure recovery.

## Next: improve interoperability and provenance

- [x] Support IPv4 and IPv6 CIDR networks.
- [x] Add a source manifest with license, checksum, and provenance metadata.
- [x] Add configurable overlap discovery and IP/range deduplication modes.
- [x] Add a configuration file for Docker and scheduled use.
- [x] Support Synology Auto Block (individual IPv4), ipset, nftables, CSV, and JSON exports.
- [x] Produce a machine-readable run summary and content hashes.
- [x] Compare with previous output and optionally reject excessive coverage loss.

## Later: maintenance automation

- [x] Add continuous integration across supported Python versions.
- [x] Add static analysis, dependency updates, and security scanning.
- [x] Publish versioned container images and reproducible release artifacts.
- Add conditional downloads using ETag and Last-Modified metadata.

## Optional interface

- [x] Add a local-only web interface for analysis and explicit export choices.

Ideas and contributions are welcome through
[GitHub Issues](https://github.com/SanderHill/deny-ip-toolkit/issues).
