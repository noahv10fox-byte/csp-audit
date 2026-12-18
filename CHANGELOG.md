# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added checks for `'wasm-unsafe-eval'` in script directives and `filesystem:`
  sources.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- CSP extraction from HTML `<meta http-equiv="Content-Security-Policy">` and
  `Content-Security-Policy-Report-Only` tags, including reversed attribute
  order and HTML entities.
- Known-directive validation with an `unknown-directive` finding for typos.
- `'strict-dynamic'` and nonce/hash aware `'unsafe-inline'` handling: the
  finding is downgraded to `low` with an explanation when modern browsers
  ignore `'unsafe-inline'`.
- `default-src` fallback for script and style context.
- Scheme-only `https:` (`scheme-source`), wildcard hosts such as `https://*`
  and weak nonce/hash format checks (`weak-nonce`, `weak-hash`).
- `csp_audit.__main__` so `python -m csp_audit` works.

### Changed

- Input is read as bytes and strict UTF-8; non-UTF-8 files and stdin now give
  a clean error with exit code 1.
- Missing files and directories report a clear error.

### Tests

- Added meta-tag, strict-dynamic, nonce downgrade, default-src fallback,
  unknown directive, wildcard host, weak nonce/hash, binary input and a
  300-case random fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Offline audit of Content-Security-Policy header dumps and raw policy strings.
- Checks for missing directives, wildcard and insecure sources, `unsafe-inline`
  and `unsafe-eval`, duplicate/invalid directives and report-only policies.
- Text and JSON output, `--policy`, stdin and `--strict` exit code.
- Tests, CI, tag-driven release workflow and MIT license.
