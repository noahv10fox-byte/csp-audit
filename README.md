# csp-audit

[![CI](https://github.com/noahv10fox-byte/csp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/csp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`csp-audit` reads Content-Security-Policy offline and reports weak or missing
protection: wildcard and scheme-only sources, `'unsafe-inline'` and
`'unsafe-eval'`, insecure HTTP sources, malformed or weak nonces and hashes,
unknown directive names, missing `default-src`, `object-src`, `base-uri`,
`frame-ancestors` and `form-action`, and report-only policies. It reads HTTP
header dumps, raw policy strings and CSP `<meta http-equiv>` tags in HTML.

## Installation

```sh
python -m pip install -e .
csp-audit --version
```

## Showcase

Input (`demo.headers`):

```text
HTTP/1.1 200 OK
Content-Security-Policy: default-src *; script-src 'nonce-abc' 'unsafe-inline' https://*; style-src 'unsafe-inline'; report-to csp
```

Run:

```console
$ csp-audit demo.headers
source: demo.headers
policies: 1
findings: 9
  [high] header[1] wildcard-source: wildcard host source https://* is allowed in script-src
  [high] header[1] wildcard-source: wildcard source '*' is allowed in default-src
  [medium] header[1] missing-base-uri: base-uri is not set
  [medium] header[1] missing-frame-ancestors: frame-ancestors is not set
  [medium] header[1] object-src-weak: object-src does not restrict plugins to 'none'
  [medium] header[1] unsafe-inline: 'unsafe-inline' is allowed in style-src
  [medium] header[1] weak-nonce: nonce in script-src is too short or not base64; use at least 16 base64 characters
  [low] header[1] missing-form-action: form-action is not set
  [low] header[1] unsafe-inline: 'unsafe-inline' is allowed in script-src but ignored when a nonce or hash is present
```

Other inputs:

```sh
csp-audit --policy "default-src 'none'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
csp-audit page.html                 # audits <meta http-equiv="Content-Security-Policy" ...>
csp-audit response.headers --json --strict
cat response.headers | csp-audit -
```

- Headers are matched case-insensitively and folded continuation lines are
  supported. Comma-separated values in one header are audited as separate
  policies.
- `--strict` exits with status 2 when there are findings, 0 when clean and 1
  on read or encoding errors. Without `--strict`, a valid input exits 0.
- JSON output contains `source`, `policies` (label, `report_only`,
  `directives`), `summary` (`policies`, `findings`, `high`, `medium`, `low`)
  and `findings` entries with `policy`, `severity`, `code` and `message`.
- Non-UTF-8 or binary input is reported as an error instead of being audited
  with replacement characters.

## Checks

- **Structure**: `empty-policy` (`high`), missing `default-src` (`medium`,
  `missing-default-src`), missing script protection when neither `script-src`,
  `script-src-elem` nor `default-src` exists (`high`, `missing-script-src`),
  missing `frame-ancestors` (`medium`), missing `base-uri` (`medium`), missing
  `form-action` (`low`) and weak `object-src` (`medium`, `object-src-weak`).
- **Directives**: invalid names (`low`, `invalid-directive`), unknown names
  such as typos (`low`, `unknown-directive`) and duplicate directives
  (`medium`, `duplicate-directive`, first one wins).
- **Sources**:
  - `'unsafe-inline'` in script directives, or in `default-src` when no
    `script-src`/`script-src-elem` is set, is `high`; in style directives it
    is `medium`; elsewhere `low`. With `'strict-dynamic'` or a nonce/hash in
    the same script directive it is downgraded to `low` because modern
    browsers ignore it there.
  - `'unsafe-eval'` is `high` in script context, else `low`;
    `'unsafe-hashes'` is `medium`.
  - `*` and wildcard hosts such as `https://*` are `high` in
    `default-src`/`script-src`/`script-src-elem`/`object-src`, else `medium`.
  - `http://` and bare `http:` are `medium` (`insecure-source`); bare `https:`
    is `medium` (`scheme-source`).
  - `data:` is `high` in `default-src`/`script-src`/`script-src-elem`/
    `object-src`, `medium` in `frame-src`; `blob:` is `medium` in
    `default-src`/`script-src`/`script-src-elem`.
  - `'none'` mixed with other sources (`medium`), repeated sources (`low`).
  - Nonces that are malformed or shorter than 16 base64 characters are
    `medium` (`weak-nonce`); SHA-256/SHA-384 hashes with a malformed form or
    wrong digest length are `medium` (`weak-hash`).
- **Report-only**: a report-only policy is `low` (`report-only`); when no
  enforced policy exists the audit is `high` (`no-enforced-policy`); no CSP at
  all is `high` (`missing-csp`).

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
csp-audit --policy "default-src 'self'" --format sarif > csp-audit.sarif

# Gate only on high findings, hide low findings from reports
csp-audit --policy "default-src 'self'" --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
csp-audit --policy "default-src 'self'" --write-baseline baseline.json
csp-audit --policy "default-src 'self'" --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
csp-audit --policy "default-src 'self'" --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a static policy review, not a browser simulation. It does not know
  which sources your application actually needs, so legitimate wildcards or
  `'unsafe-inline'` can be reported.
- Browser fallbacks are simplified: `script-src-attr`/`style-src-attr` are
  reported on their own, `frame-ancestors` is ignored by browsers in meta
  tags but this tool still audits it there, and `sandbox` tokens are not
  evaluated.
- The nonce/hash length checks are syntactic. They do not verify that a nonce
  is random, single-use or generated per response, and they do not verify
  hashes against real script content. SHA-512 hashes are parsed but not
  length-checked.
- Only the HTTP header lines and `<meta http-equiv>` tags are read. CSP can
  also arrive from an HTTP/2 trailer, `iframe csp` attributes, JavaScript or
  a reverse proxy; those are not parsed. A header split across several lines
  with a colon in a folded value can be misread.
- HTML parsing is regex-based: a `<meta>` tag broken across lines, or with
  unquoted values that contain `>`, may be missed or cut short. Comma splitting
  inside a header value does not account for commas inside URLs.
- The known directive list and source heuristics are fixed. New CSP features
  and vendor-specific directives are reported as unknown.
- Input is decoded as UTF-8 only. There is no size limit and no network
  access.

- - Baseline fingerprints cover the rule code and message; when a policy is
  supplied with `--policy`, the SARIF location is the source label `argument`.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
