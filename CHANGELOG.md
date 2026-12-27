# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- RFC 9116 parser with line numbers, LF/CRLF handling, comments, BOM and
  UTF-8 checks, and OpenPGP cleartext-signed files (armor headers,
  dash-escaping, content outside the signature).
- Validator for required fields, RFC 3339 `Expires` (past, more than a year
  ahead, soon), single-occurrence fields, URI schemes, `Encryption`,
  `Preferred-Languages`, `CSAF`, `Canonical` against the retrieval URL, signed
  files without `Canonical`, unknown fields and field name case.
- HTTPS fetcher checking `/.well-known/security.txt` and the legacy
  `/security.txt`, status codes, `Content-Type`, HTML bodies, redirects
  (cross-host, to HTTP, loops) and body size.
- Optional signature verification through `python-gnupg` (`gpg` extra).
- `securitytxt check` with text and JSON output, `--strict` and exit codes.
- `securitytxt generate` from flags or a TOML file, with a default `Expires`.
- `securitytxt bulk` to check a list of domains concurrently, as CSV or JSON.

[Unreleased]: https://github.com/thanhan92f1/securitytxt/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/securitytxt/releases/tag/v0.1.0
