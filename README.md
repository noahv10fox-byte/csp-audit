# csp-audit

[![CI](https://github.com/noahv10fox-byte/csp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/csp-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`csp-audit` audits Content-Security-Policy policies offline. It reads HTTP
headers from a file or standard input, or a raw policy value from
`--policy`, then reports missing directives, unsafe sources, duplicate
directives and report-only policies. It emits text or JSON and uses only the
Python standard library.

## Installation

```sh
python -m pip install -e .
csp-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

With a header file named `demo.headers`:

```http
HTTP/1.1 200 OK
Content-Type: text/html
Content-Security-Policy: default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' data: http://cdn.example.com; style-src 'unsafe-inline'
```

running the tool prints:

```text
$ csp-audit demo.headers
source: demo.headers
policies: 1
findings: 10
  [high] header[1] data-source: data: source is allowed in script-src
  [high] header[1] unsafe-eval: 'unsafe-eval' is allowed in script-src
  [high] header[1] unsafe-inline: 'unsafe-inline' is allowed in script-src
  [high] header[1] wildcard-source: wildcard source '*' is allowed in default-src
  [medium] header[1] insecure-source: insecure source http://cdn.example.com is allowed in script-src
  [medium] header[1] missing-base-uri: base-uri is not set
  [medium] header[1] missing-frame-ancestors: frame-ancestors is not set
  [medium] header[1] object-src-weak: object-src does not restrict plugins to 'none'
  [medium] header[1] unsafe-inline: 'unsafe-inline' is allowed in style-src
  [low] header[1] missing-form-action: form-action is not set
```

Audit a raw policy value:

```sh
csp-audit --policy "default-src 'none'; script-src 'self'"
```

Read headers from standard input:

```sh
curl -sI https://example.com | csp-audit -
```

Emit JSON:

```sh
csp-audit demo.headers --json
```

The JSON object contains `source`, `policies` (label, report-only flag and
directives), a `summary` and a flat `findings` list.

Use `--strict` to return exit status 2 when the audit has findings:

```sh
csp-audit demo.headers --strict
```

## What is checked

- **Header extraction**: case-insensitive `Content-Security-Policy` and
  `Content-Security-Policy-Report-Only` lines. Folded continuation lines are
  joined. Comma-separated policy values become separate policies, each audited
  and labelled `header[1]`, `header[2]` and so on.
- **Missing or empty policy**: no CSP header is `missing-csp` (high); a policy
  with no valid directives is `empty-policy` (high). If only report-only
  headers are present, the audit adds `no-enforced-policy` (high).
- **Directive parsing**: directives separated by `;`, names normalized to
  lowercase, sources kept as written. Invalid directive names are
  `invalid-directive` (low); repeated directives are `duplicate-directive`
  (medium) and the first occurrence is kept.
- **Missing directives**:
  - `default-src` (medium)
  - `script-src` when there is no `default-src` fallback (high)
  - `frame-ancestors` (medium)
  - `base-uri` (medium)
  - `form-action` (low)
  - `object-src` (medium) when the effective object policy, `object-src` or
    its `default-src` fallback, does not include `'none'`
- **Unsafe sources**:
  - `'unsafe-inline'`: high in script and default directives, medium in style
    directives, low elsewhere.
  - `'unsafe-eval'`: high in script and default directives, low elsewhere.
  - `'unsafe-hashes'`: medium.
  - `*`: high in `default-src`, `script-src*` and `object-src`, medium in
    other directives.
  - `http:` or `http://...`: medium.
  - `data:`: high in `default-src`, `script-src*` and `object-src`, medium in
    `frame-src`.
  - `blob:`: medium in `default-src` and `script-src*`.
  - `'none'` combined with other sources: medium.
  - Repeated source in one directive: low.
- **Report-only policies**: low finding per policy. Policies are sorted by
  severity (high, medium, low), then policy label, code and message.

## Limits

- This is a static policy text audit. It does not send HTTP requests, fetch
  pages, parse HTML `<meta http-equiv="Content-Security-Policy">` tags, or
  verify browser enforcement.
- Each header value is audited on its own. With several policies the browser
  enforces their intersection, but this tool does not calculate the combined
  effect and can report a missing directive in one policy that another policy
  covers.
- Nonces, hashes and `'strict-dynamic'` are not evaluated. For example,
  `'unsafe-inline'` is still reported when a nonce or hash is present, even
  though current browsers ignore it in that case.
- Source expressions are checked with simple string patterns. Host paths,
  redirects, wildcard hosts such as `*.example.com`, ports, schemes other than
  `http:` and malformed source grammar are not validated.
- Header values are split on commas as policy separators. A comma inside an
  unusual source value is not supported.
- Header folding accepts lines that start with a space or tab. It does not
  parse HTTP/2 or HTTP/3 header frames, chunked bodies or non-UTF-8 encodings,
  and it reads the whole input into memory.
- Missing `upgrade-insecure-requests`, `report-uri`, `report-to`, `sandbox`
  and Trusted Types directives are not scored.
- `--strict` returns status 2 for any finding, including low-severity ones.
  It returns 0 when the audit has no findings and 1 for input errors.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
