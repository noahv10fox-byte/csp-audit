"""Content-Security-Policy parsing and audit checks."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass

SEVERITY_RANK: dict[str, int] = {"high": 0, "medium": 1, "low": 2}
DIRECTIVE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
NONCE_RE = re.compile(r"^[A-Za-z0-9+/_-]+=*$")
META_TAG_RE = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
ATTR_RE = re.compile(r"""([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
WILDCARD_HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]*://\*$")
HASH_RE = re.compile(r"^'(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+=*)'$")
SCRIPT_DIRECTIVES = {"default-src", "script-src", "script-src-elem", "script-src-attr"}
STYLE_DIRECTIVES = {"style-src", "style-src-elem", "style-src-attr"}
WILDCARD_HIGH = {"default-src", "script-src", "script-src-elem", "object-src"}
DATA_HIGH = {"default-src", "script-src", "script-src-elem", "object-src"}
CSP_HEADERS = {
    "content-security-policy": False,
    "content-security-policy-report-only": True,
}
KNOWN_DIRECTIVES = frozenset(
    {
        "base-uri",
        "block-all-mixed-content",
        "child-src",
        "connect-src",
        "default-src",
        "disown-opener",
        "font-src",
        "form-action",
        "frame-ancestors",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "navigate-to",
        "object-src",
        "plugin-types",
        "prefetch-src",
        "referrer",
        "reflected-xss",
        "report-to",
        "report-uri",
        "require-sri-for",
        "require-trusted-types-for",
        "sandbox",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "trusted-types",
        "upgrade-insecure-requests",
        "worker-src",
    }
)


@dataclass(frozen=True)
class Policy:
    label: str
    report_only: bool
    directives: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class Finding:
    policy: str
    severity: str
    code: str
    message: str


@dataclass(frozen=True)
class AuditResult:
    source: str
    policies: tuple[Policy, ...]
    findings: tuple[Finding, ...]


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (SEVERITY_RANK[item.severity], item.policy, item.code, item.message),
    )


def _extract_meta_policies(text: str) -> list[tuple[bool, str]]:
    policies: list[tuple[bool, str]] = []
    for tag_match in META_TAG_RE.finditer(text):
        tag = tag_match.group(0)
        attrs: dict[str, str] = {}
        for attr in ATTR_RE.finditer(tag):
            name = attr.group(1).lower()
            value = next(
                (group for group in attr.groups()[1:] if group is not None),
                "",
            )
            attrs[name] = value
        equiv = attrs.get("http-equiv", "").strip().lower()
        if equiv not in CSP_HEADERS:
            continue
        content = attrs.get("content")
        if content is None:
            continue
        policies.append((CSP_HEADERS[equiv], html.unescape(content).strip()))
    return policies


def extract_policies(text: str) -> list[tuple[bool, str]]:
    """Extract CSP header and meta-tag values from text."""
    lines: list[str] = []
    for raw in text.splitlines():
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += " " + raw.strip()
        else:
            lines.append(raw.rstrip("\r"))
    policies: list[tuple[bool, str]] = []
    for line in lines:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        if key not in CSP_HEADERS:
            continue
        report_only = CSP_HEADERS[key]
        for part in value.split(","):
            policies.append((report_only, part.strip()))
    policies.extend(_extract_meta_policies(text))
    return policies


def _parse_policy(label: str, raw: str) -> tuple[dict[str, tuple[str, ...]], list[Finding]]:
    directives: dict[str, tuple[str, ...]] = {}
    findings: list[Finding] = []
    for segment in raw.split(";"):
        part = segment.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        if not DIRECTIVE_RE.fullmatch(name):
            findings.append(
                Finding(
                    label,
                    "low",
                    "invalid-directive",
                    f"invalid directive name: {tokens[0]!r}",
                )
            )
            continue
        if name not in KNOWN_DIRECTIVES:
            findings.append(
                Finding(
                    label,
                    "low",
                    "unknown-directive",
                    f"unknown directive {name}; browsers ignore it",
                )
            )
        if name in directives:
            findings.append(
                Finding(
                    label,
                    "medium",
                    "duplicate-directive",
                    f"duplicate directive {name} is ignored after the first occurrence",
                )
            )
            continue
        directives[name] = tuple(tokens[1:])
    return directives, findings


def _source_findings(label: str, directives: dict[str, tuple[str, ...]]) -> list[Finding]:
    findings: list[Finding] = []

    def add(severity: str, code: str, message: str) -> None:
        findings.append(Finding(label, severity, code, message))

    has_script_src = "script-src" in directives or "script-src-elem" in directives
    has_style_src = "style-src" in directives or "style-src-elem" in directives

    for name, sources in directives.items():
        lowered = [source.lower() for source in sources]
        effective_script = name in SCRIPT_DIRECTIVES and (
            name != "default-src" or not has_script_src
        )
        effective_style = name in STYLE_DIRECTIVES and (name != "default-src" or not has_style_src)
        strict_dynamic = "'strict-dynamic'" in lowered
        script_allowlisted = any(
            source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for source in lowered
        )
        if "'none'" in lowered and len(lowered) > 1:
            add("medium", "none-with-sources", f"{name} combines 'none' with other sources")
        seen: set[str] = set()
        for source in lowered:
            if source in seen:
                add("low", "duplicate-source", f"{name} repeats source {source}")
                continue
            seen.add(source)
            if source == "'unsafe-inline'":
                if strict_dynamic and effective_script:
                    add(
                        "low",
                        "unsafe-inline",
                        f"'unsafe-inline' is allowed in {name} but ignored by browsers "
                        "that support 'strict-dynamic'",
                    )
                elif script_allowlisted and effective_script:
                    add(
                        "low",
                        "unsafe-inline",
                        f"'unsafe-inline' is allowed in {name} but ignored when a nonce or "
                        "hash is present",
                    )
                elif effective_script:
                    severity = "high"
                    add(severity, "unsafe-inline", f"'unsafe-inline' is allowed in {name}")
                elif effective_style:
                    add("medium", "unsafe-inline", f"'unsafe-inline' is allowed in {name}")
                else:
                    add("low", "unsafe-inline", f"'unsafe-inline' is allowed in {name}")
            elif source == "'unsafe-eval'":
                severity = "high" if effective_script else "low"
                add(severity, "unsafe-eval", f"'unsafe-eval' is allowed in {name}")
            elif source == "'unsafe-hashes'":
                add("medium", "unsafe-hashes", f"'unsafe-hashes' is allowed in {name}")
            elif source == "*":
                severity = "high" if name in WILDCARD_HIGH else "medium"
                add(severity, "wildcard-source", f"wildcard source '*' is allowed in {name}")
            elif WILDCARD_HOST_RE.fullmatch(source):
                severity = "high" if name in WILDCARD_HIGH else "medium"
                add(
                    severity,
                    "wildcard-source",
                    f"wildcard host source {source} is allowed in {name}",
                )
            elif source == "http:" or source.startswith("http://"):
                add("medium", "insecure-source", f"insecure source {source} is allowed in {name}")
            elif source == "https:":
                add(
                    "medium",
                    "scheme-source",
                    f"scheme-only source https: allows any HTTPS host in {name}",
                )
            elif source == "data:":
                if name in DATA_HIGH:
                    add("high", "data-source", f"data: source is allowed in {name}")
                elif name == "frame-src":
                    add("medium", "data-source", f"data: source is allowed in {name}")
            elif source == "blob:" and name in {"default-src", "script-src", "script-src-elem"}:
                add("medium", "blob-source", f"blob: source is allowed in {name}")
            elif source == "'wasm-unsafe-eval'" and effective_script:
                add("medium", "wasm-unsafe-eval", f"'wasm-unsafe-eval' is allowed in {name}")
            elif source.startswith("filesystem:"):
                add(
                    "medium",
                    "filesystem-source",
                    f"filesystem: source {source} is allowed in {name}",
                )
            elif source.startswith("'nonce-"):
                body = source[7:]
                if not source.endswith("'") or not body:
                    add(
                        "medium",
                        "weak-nonce",
                        f"malformed nonce source {source} in {name}",
                    )
                elif not NONCE_RE.fullmatch(body[:-1]) or len(body[:-1].rstrip("=")) < 16:
                    add(
                        "medium",
                        "weak-nonce",
                        f"nonce in {name} is too short or not base64; use at least 16 "
                        "base64 characters",
                    )
            elif source.startswith("'sha256-") or source.startswith("'sha384-"):
                match = HASH_RE.fullmatch(source)
                if match is None:
                    add(
                        "medium",
                        "weak-hash",
                        f"malformed hash source {source} in {name}",
                    )
                else:
                    algorithm, digest = match.group(1), match.group(2).rstrip("=")
                    expected = {"sha256": 43, "sha384": 64}[algorithm]
                    if len(digest) != expected:
                        add(
                            "medium",
                            "weak-hash",
                            f"{algorithm} hash in {name} has an invalid length",
                        )
    return findings


def audit_policy(label: str, report_only: bool, raw: str) -> tuple[Policy, list[Finding]]:
    """Audit one CSP policy string."""
    directives, findings = _parse_policy(label, raw)
    if report_only:
        findings.append(
            Finding(label, "low", "report-only", "policy is report-only and is not enforced")
        )
    if not directives:
        findings.append(Finding(label, "high", "empty-policy", "policy has no valid directives"))
        return Policy(label=label, report_only=report_only, directives=directives), _sort_findings(
            findings
        )
    if "default-src" not in directives:
        findings.append(Finding(label, "medium", "missing-default-src", "default-src is not set"))
    if (
        "script-src" not in directives
        and "script-src-elem" not in directives
        and "default-src" not in directives
    ):
        findings.append(
            Finding(
                label,
                "high",
                "missing-script-src",
                "script-src is not set and there is no default-src fallback",
            )
        )
    if "frame-ancestors" not in directives:
        findings.append(
            Finding(label, "medium", "missing-frame-ancestors", "frame-ancestors is not set")
        )
    if "base-uri" not in directives:
        findings.append(Finding(label, "medium", "missing-base-uri", "base-uri is not set"))
    if "form-action" not in directives:
        findings.append(Finding(label, "low", "missing-form-action", "form-action is not set"))
    object_sources = directives.get("object-src", directives.get("default-src"))
    if object_sources is None or "'none'" not in {source.lower() for source in object_sources}:
        findings.append(
            Finding(
                label,
                "medium",
                "object-src-weak",
                "object-src does not restrict plugins to 'none'",
            )
        )
    findings.extend(_source_findings(label, directives))
    return Policy(label=label, report_only=report_only, directives=directives), _sort_findings(
        findings
    )


def audit_text(text: str, source: str) -> AuditResult:
    """Audit CSP headers and meta tags found in text."""
    extracted = extract_policies(text)
    if not extracted:
        missing = [
            Finding("headers", "high", "missing-csp", "no Content-Security-Policy header found")
        ]
        return AuditResult(source=source, policies=(), findings=tuple(missing))
    policies: list[Policy] = []
    findings: list[Finding] = []
    for index, (report_only, raw) in enumerate(extracted, start=1):
        policy, policy_findings = audit_policy(f"header[{index}]", report_only, raw)
        policies.append(policy)
        findings.extend(policy_findings)
    if not any(not report_only for report_only, _ in extracted):
        findings.append(
            Finding(
                "headers",
                "high",
                "no-enforced-policy",
                "no enforced Content-Security-Policy header found",
            )
        )
    return AuditResult(
        source=source, policies=tuple(policies), findings=tuple(_sort_findings(findings))
    )


def audit_argument(raw: str) -> AuditResult:
    """Audit a raw policy string supplied on the command line."""
    policy, findings = audit_policy("argument", False, raw)
    return AuditResult(
        source="argument",
        policies=(policy,),
        findings=tuple(_sort_findings(findings)),
    )
