# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- CSP header extraction from files, standard input and raw `--policy` values,
  including folded lines, multiple headers and comma-separated policies.
- Policy parser with directive validation, duplicate handling and report-only
  detection.
- Checks for missing `default-src`, `script-src`, `frame-ancestors`,
  `base-uri`, `form-action` and `object-src` restrictions.
- Unsafe source checks for `'unsafe-inline'`, `'unsafe-eval'`,
  `'unsafe-hashes'`, wildcards, insecure HTTP sources, `data:`, `blob:`,
  `'none'` combinations and duplicate sources.
- Text and `--json` output, `--strict` mode, tests, CI, tag-driven release
  workflow and MIT license.
