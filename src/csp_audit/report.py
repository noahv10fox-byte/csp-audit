"""Human-readable and JSON reports for csp-audit."""

from __future__ import annotations

from typing import Any

from .core import AuditResult, Finding


def _severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    return {
        "high": sum(1 for finding in findings if finding.severity == "high"),
        "medium": sum(1 for finding in findings if finding.severity == "medium"),
        "low": sum(1 for finding in findings if finding.severity == "low"),
    }


def render_text(result: AuditResult) -> str:
    lines = [
        f"source: {result.source}",
        f"policies: {len(result.policies)}",
        f"findings: {len(result.findings)}",
    ]
    for finding in result.findings:
        lines.append(f"  [{finding.severity}] {finding.policy} {finding.code}: {finding.message}")
    return "\n".join(lines)


def report_to_dict(result: AuditResult) -> dict[str, Any]:
    return {
        "source": result.source,
        "policies": [
            {
                "label": policy.label,
                "report_only": policy.report_only,
                "directives": {name: list(sources) for name, sources in policy.directives.items()},
            }
            for policy in result.policies
        ],
        "summary": {
            "policies": len(result.policies),
            "findings": len(result.findings),
            **_severity_counts(result.findings),
        },
        "findings": [
            {
                "policy": finding.policy,
                "severity": finding.severity,
                "code": finding.code,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }
